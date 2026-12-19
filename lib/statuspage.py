"""The status page: one static HTML file, rewritten after every run.

It is drawn from the same database as the plain-text snapshot and it loads
nothing: no fonts, no images, no network. A Content-Security-Policy tag pins
the one style block and the one small script by hash, so text that somehow
slipped past escaping still could not run or fetch anything.

Every string that comes out of the database is cleaned and escaped on its way
into the page, because finding titles and evidence are written by other
people.

    collect(env)   reads the ledger into a plain dict
    render(data)   turns that dict into HTML and touches nothing else
    write(env)     puts the file in place, owner-only, in one step

An event closes the moment its alert is delivered, so a list of strictly open
findings would go calm right after the bell rang. The page therefore keeps an
urgent or high event listed as "told, no answer yet" until the owner answers
it (ack, false-alarm, ignore) or a week passes.

The look is an annunciator panel: every check is a small lamp, dark while it
sees clearly, lit when it has something to say. Colors, with their sources:
    ground  #e4e9e5  the gray-green face of an instrument panel
    ink     #15201c  engraved legend black, tinted toward the panel
    lens    #a8b6af  an unlit lamp: a check that is seeing
    lit     the ink  a lit lamp: a check with a finding
    warn    #bd2c17  the red of a master warning lamp; urgent only
"""
import base64
import bisect
import functools
import hashlib
import html
import json
import os
import re
import time

from . import APP, RANK, VERSION, config, deliver, engine, registry, state
from .sanitize import clean

WAIT_DAYS = deliver.WAIT_DAYS
URGENT_PER_WEEK = 1    # the attention budget, from the design goal
NEW_PER_DAY = 5
TIMELINE_DAYS = 30
STALE_PAGE_SECONDS = 3600
AREAS = ("mac", "browser", "agent", "agents", "secrets", "repos", "github", "vercel", "supabase", "sites", "dns",
         "mail", "bait", "self")
SEEING = ("ok", "finding", "urgent")
DARK = ("blind", "partial", "stale")


# ------------------------------------------------------------------ collect

class _Awake(object):
    """Just enough of an Env for engine.stale()."""

    def __init__(self, boot, awake):
        self.boot, self.awake = boot, awake


def _config_errors(env, given):
    if given is not None:
        return [str(e) for e in given]
    known = getattr(env, "config_errors", None)
    if known is not None:
        return [str(e) for e in known]
    # status.write() does not pass its config errors on, and a page that says
    # "all quiet" while nothing runs would be the worst lie it could tell.
    try:
        return [str(e) for e in config.load(env.paths.config, registry.SECTIONS, registry.CHECKS)[1]]
    except Exception:
        return []


def _evidence(row):
    try:
        pairs = json.loads(row["evidence"] or "[]")
    except ValueError:
        return []
    return [[str(p[0]), str(p[1])] for p in pairs if isinstance(p, (list, tuple)) and len(p) == 2]


def _member_state(row):
    return "told" if row["status"] == "closed" else row["status"]


def _items(env):
    """Open findings, plus told events still waiting for an answer, grouped
    into incidents and sorted most severe first."""
    db, now = env.db, env.now()
    rows = db.execute("SELECT * FROM findings WHERE status IN ('open','acked','snoozed') "
                      "AND collapsed_into IS NULL").fetchall()
    rows += deliver.waiting_for_answer(db, now)
    rows.sort(key=lambda r: (RANK.get(r["severity"], 2), r["opened"], r["id"]))
    items = []
    for title, members in deliver.group_items(db, rows):
        lead = members[0]
        states = [_member_state(m) for m in members]
        told = [m["closed_at"] for m in members if m["status"] == "closed" and m["closed_at"]]
        snooze = [m["snooze_until"] for m in members if m["status"] == "snoozed" and m["snooze_until"]]
        items.append({
            "severity": min((m["severity"] for m in members), key=lambda s: RANK.get(s, 2)),
            "title": title or lead["title"],
            "incident": bool(title),
            "state": next(s for s in ("open", "told", "acked", "snoozed") if s in states),
            "opened": min(m["opened"] for m in members),
            "told_at": max(told) if told else None,
            "snooze_until": max(snooze) if snooze else None,
            "check_id": lead["check_id"],
            "detail": lead["detail"] or "",
            "evidence": _evidence(lead)[:3],
            "advice": deliver.advice_for(lead) or "",
            "members": [{"id": m["id"], "title": m["title"], "severity": m["severity"], "check_id": m["check_id"],
                         "kind": m["kind"], "state": _member_state(m)} for m in members],
        })
    items.sort(key=lambda i: (RANK.get(i["severity"], 2), i["opened"]))
    return items


def _checks(env, items):
    db, now = env.db, env.now()
    rows = dict((r["check_id"], r) for r in db.execute("SELECT * FROM checks"))
    # An Env opened from the command line never learned the boot time. The
    # last scheduled run wrote it down.
    boot = env.boot or int(state.meta_get(db, "boot", "0") or 0)
    clock = _Awake(boot, env.awake)
    lit = {}
    for it in items:
        needs = it["state"] in ("open", "told")
        for m in it["members"]:
            n, urgent = lit.get(m["check_id"], (0, False))
            lit[m["check_id"]] = (n + 1, urgent or (needs and m["severity"] == "urgent"))
    out = []
    for cid in sorted(set(rows) | set(registry.CHECKS)):
        chk, row = registry.CHECKS.get(cid), rows.get(cid)
        n, urgent = lit.get(cid, (0, False))
        if chk is not None and not engine.enabled(env.cfg, chk):
            st = "off"
        elif urgent:
            st = "urgent"
        elif row is None or row["last_run"] is None:
            st = "new"
        elif row["state"] == "blind":
            st = "blind"
        elif row["state"] == "partial":
            st = "partial"
        elif (engine.stale(clock, chk, row) if chk is not None else now - row["last_run"] > 8 * 86400):
            st = "stale"
        else:
            st = "finding" if n else "ok"
        out.append({
            "id": cid, "area": cid.split(".", 1)[0], "title": chk.title if chk is not None else cid,
            "every": chk.every if chk is not None else "", "state": st, "open": n,
            "reason": (row["reason"] or "") if row is not None else "",
            "last_run": row["last_run"] if row is not None else None,
            "last_ok": row["last_ok"] if row is not None else None,
            "blind_since": row["blind_since"] if row is not None else None,
        })
    return out


def _timeline(db, now):
    lt = time.localtime(now)
    starts = [int(time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday - i, 0, 0, 0, 0, 0, -1)))
              for i in range(TIMELINE_DAYS - 1, -1, -1)]
    days = [{"start": s, "urgent": 0, "high": 0, "note": 0} for s in starts]
    for r in db.execute("SELECT severity, at FROM raised WHERE at >= ? AND at <= ?", (starts[0], now)):
        i = bisect.bisect_right(starts, r["at"]) - 1
        if 0 <= i < len(days) and r["severity"] in RANK:
            days[i][r["severity"]] += 1
    return days


def _deliveries(db):
    """The last messages, one entry per message with its channels, and the
    channels that are failing right now."""
    groups, order = {}, []
    for r in db.execute("SELECT * FROM deliveries ORDER BY id DESC LIMIT 80"):
        k = (r["created"], r["kind"], r["subject"])
        if k not in groups:
            if len(order) >= 8:
                continue
            groups[k] = []
            order.append(k)
        if r["delivered_at"]:
            st = "sent"
        elif r["gave_up"]:
            st = "gave up"
        elif r["attempts"]:
            st = "retrying"
        else:
            st = "queued"
        groups[k].append({"channel": r["channel"], "state": st, "attempts": r["attempts"],
                          "error": r["last_error"] or ""})
    recent = [{"created": k[0], "kind": k[1], "subject": k[2], "channels": sorted(groups[k], key=lambda c: c["channel"])}
              for k in order]
    failing = {}
    for r in db.execute("SELECT * FROM deliveries WHERE delivered_at IS NULL AND attempts > 0 ORDER BY id"):
        f = failing.setdefault(r["channel"], {"channel": r["channel"], "waiting": 0, "gave_up": 0, "tries": 0,
                                              "since": None, "error": ""})
        if r["gave_up"]:
            f["gave_up"] += 1
        else:
            f["waiting"] += 1
            f["tries"] = max(f["tries"], r["attempts"])
            f["since"] = r["created"] if f["since"] is None else min(f["since"], r["created"])
        f["error"] = r["last_error"] or f["error"]
    return recent, [failing[k] for k in sorted(failing)]


def _closed(db, now, shown_ids):
    """What left the list in the last week, and how."""
    rows = db.execute("SELECT * FROM findings WHERE status='closed' AND closed_at >= ? AND collapsed_into IS NULL "
                      "ORDER BY closed_at DESC, id DESC", (now - 7 * 86400,)).fetchall()
    rows = [r for r in rows if r["id"] not in shown_ids]
    words = {"ack": "acknowledged", "false": "marked false", "ignore": "ignored"}
    out = []
    for title, members in deliver.group_items(db, rows):
        lead = members[0]
        v = db.execute("SELECT verdict FROM verdicts WHERE fp=? AND at >= ? ORDER BY id DESC LIMIT 1",
                       (lead["fp"], lead["opened"])).fetchone()
        if v:
            how = words.get(v["verdict"], "closed")
        elif lead["kind"] == "condition":
            how = "cleared by itself"
        else:
            how = "reported"
        out.append({"id": lead["id"], "title": title or lead["title"], "severity": lead["severity"],
                    "closed_at": lead["closed_at"], "how": how, "count": len(members)})
    return out


def collect(env, config_errors=None):
    """Everything the page shows, as plain data."""
    db, now = env.db, env.now()
    items = _items(env)
    checks = _checks(env, items)
    days = _timeline(db, now)
    week = now - 7 * 86400
    recent, failing = _deliveries(db)
    shown = set(m["id"] for it in items for m in it["members"])
    need = dict((s, 0) for s in RANK)
    listed = dict((s, 0) for s in RANK)
    for it in items:
        listed[it["severity"]] += 1
        if it["state"] in ("open", "told"):
            need[it["severity"]] += 1
    noise = []
    for cid, (n, false_n) in deliver.noise_scores(db, now).items():
        noise.append({"check_id": cid, "raised": n, "false": false_n, "mostly_false": n >= 5 and false_n * 2 > n})
    noise.sort(key=lambda r: (-r["raised"], -r["false"], r["check_id"]))
    rules = db.execute("SELECT COUNT(*) n, COALESCE(SUM(hits),0) h FROM ignores WHERE expires IS NULL OR expires > ?",
                       (now,)).fetchone()
    last = db.execute("SELECT * FROM runs WHERE finished IS NOT NULL ORDER BY id DESC LIMIT 1").fetchone()
    return {
        "app": APP, "version": VERSION, "now": now,
        "demo": state.meta_get(db, "demo") == "1",
        "config_errors": _config_errors(env, config_errors),
        "last_run": ({"started": last["started"], "finished": last["finished"], "trigger": last["trigger"] or "",
                      "summary": last["summary"] or ""} if last else None),
        "sweeps": [r[0] for r in db.execute("SELECT started FROM runs WHERE started >= ? AND started <= ? "
                                            "ORDER BY started", (now - 86400, now))],
        "checks": checks,
        "items": items,
        "need": need,
        "listed": listed,
        "last_raised": db.execute("SELECT MAX(at) FROM raised").fetchone()[0],
        "timeline": days,
        "budget": {
            "urgent_week": db.execute("SELECT COUNT(*) FROM raised WHERE severity='urgent' AND at >= ?",
                                      (week,)).fetchone()[0],
            "urgent_target": URGENT_PER_WEEK,
            "per_day": db.execute("SELECT COUNT(*) FROM raised WHERE at >= ?", (week,)).fetchone()[0] / 7.0,
            "per_day_target": NEW_PER_DAY,
            "today": sum(days[-1][s] for s in RANK),
        },
        "noise": noise,
        "ignores": {"rules": rules["n"], "hits": rules["h"]},
        "deliveries": recent,
        "failing": failing,
        "closed": _closed(db, now, shown),
    }


# ------------------------------------------------------------------- words

@functools.lru_cache(maxsize=4096)
def _short(text, limit):
    return html.escape(clean(text, limit), quote=True)


def _e(text, limit=300):
    """Clean, then escape. Everything from the database goes through here."""
    text = "" if text is None else str(text)
    if len(text) <= 160:
        return _short(text, limit)   # check ids and titles come round on every page
    return html.escape(clean(text, limit), quote=True)


def _pl(n, word):
    return word if n == 1 else word + "s"


def _age(seconds):
    seconds = max(0, int(seconds))
    if seconds < 90:
        return "1 min"
    if seconds < 3600:
        return "%d min" % (seconds // 60)
    if seconds < 2 * 86400:
        return "%d h" % (seconds // 3600)
    return "%d d" % (seconds // 86400)


def _age_words(seconds):
    seconds = max(0, int(seconds))
    if seconds < 3600:
        n, unit = max(1, seconds // 60), "minute"
    elif seconds < 2 * 86400:
        n, unit = seconds // 3600, "hour"
    else:
        n, unit = seconds // 86400, "day"
    return "%d %s" % (n, _pl(n, unit))


def _hm(ts):
    return time.strftime("%H:%M", time.localtime(ts))


def _dm(ts):
    lt = time.localtime(ts)
    return "%d %s" % (lt.tm_mday, time.strftime("%b", lt))


def _date(ts):
    lt = time.localtime(ts)
    return "%s %d %s" % (time.strftime("%a", lt), lt.tm_mday, time.strftime("%b %Y", lt))


def _stamp(ts, now):
    """A short time for a table row: today 14:03, this week Wed 16:47, older 5 Jan."""
    a, b = time.localtime(ts), time.localtime(now)
    if (a.tm_year, a.tm_yday) == (b.tm_year, b.tm_yday):
        return _hm(ts)
    if 0 <= now - ts < 6 * 86400:
        return "%s %s" % (time.strftime("%a", a), _hm(ts))
    return _dm(ts)


def _slug(check_id):
    return "w-" + re.sub(r"[^A-Za-z0-9_]+", "-", str(check_id))


def _area_key(area):
    return (AREAS.index(area), "") if area in AREAS else (len(AREAS), area)


def _headline(data):
    """(lamp word, mood, one sentence). The mood picks the lamp's color."""
    live = [c for c in data["checks"] if c["state"] != "off"]
    total = len(live)
    seeing = sum(1 for c in live if c["state"] in SEEING)
    dark = sum(1 for c in live if c["state"] in DARK)
    u, h = data["need"]["urgent"], data["need"]["high"]
    if data["config_errors"]:
        return "Stopped", "urgent", "Nothing is being checked until the config file is fixed."
    if not data["items"] and not any(c["last_run"] for c in live):
        return "Waiting", "quiet", "Nothing has run yet, so the first sweep will fill this page."
    silent = "%d of %d checks %s not reporting" % (dark, total, "is" if dark == 1 else "are")
    if u:
        s = "%d urgent %s %s you" % (u, _pl(u, "item"), "needs" if u == 1 else "need")
        if h:
            s += ", %d more to check today" % h
        if dark:
            s += ", and " + silent
        return "Urgent", "urgent", s + "."
    if h:
        s = "Nothing urgent, %d %s to check today" % (h, _pl(h, "item"))
        if dark:
            s += ", and " + silent
        return "Look", "look", s + "."
    if dark:
        return "Look", "look", "Nothing needs you, but %s." % silent
    tail = "nothing needs you" if data["items"] else "nothing is open"
    if total == 1 and seeing == 1:
        return "Quiet", "quiet", "The one check is seeing and %s." % tail
    if seeing == total:
        return "Quiet", "quiet", "All %d checks are seeing and %s." % (total, tail)
    return "Quiet", "quiet", "%d of %d checks are seeing and %s." % (seeing, total, tail)


def _check_words(c, now):
    """One plain sentence about a check, for the hover title."""
    good = ("Last good run %s ago." % _age_words(now - c["last_ok"])) if c["last_ok"] else "No good run yet."
    since = (" since %s" % _stamp(c["blind_since"], now)) if c["blind_since"] else ""
    st = c["state"]
    if st == "off":
        return "Switched off in the config."
    if st == "new":
        return "Has not run yet."
    if st == "urgent":
        return "Has an urgent finding. %s" % good
    if st == "finding":
        return "Seeing, with %d listed %s. %s" % (c["open"], _pl(c["open"], "finding"), good)
    if st == "blind":
        return "Blind%s: %s. %s" % (since, c["reason"] or "no reason recorded", good)
    if st == "partial":
        return "Partly blind%s: %s. %s" % (since, c["reason"] or "no reason recorded", good)
    if st == "stale":
        return "Stale. %s" % good
    return "Seeing. %s" % good


def _check_note(c, now):
    """The second line under a check in the list, when there is one."""
    since = (" since %s" % _stamp(c["blind_since"], now)) if c["blind_since"] else ""
    st = c["state"]
    if st == "urgent":
        return "has an urgent finding"
    if st == "finding":
        return "%d listed %s" % (c["open"], _pl(c["open"], "finding"))
    if st == "blind":
        return "blind%s: %s" % (since, c["reason"] or "no reason recorded")
    if st == "partial":
        return "partly blind%s: %s" % (since, c["reason"] or "no reason recorded")
    if st == "stale":
        return "stale: too long without a good run"
    if st == "off":
        return "switched off in the config"
    if st == "new":
        return "has not run yet"
    return ""


def _item_state(it, now):
    """(words, whether it is waiting on the owner)."""
    age = _age(now - it["opened"])
    if it["state"] == "told":
        verb = "alerted" if it["severity"] == "urgent" else "reported"
        told = _age(now - (it["told_at"] or it["opened"]))
        if told == age:
            return "%s %s ago, no answer yet" % (verb, told), True
        return "raised %s ago, %s %s ago, no answer yet" % (age, verb, told), True
    if it["state"] == "acked":
        return "open for %s, acknowledged" % age, False
    if it["state"] == "snoozed":
        until = (" until %s" % _dm(it["snooze_until"])) if it["snooze_until"] else ""
        return "open for %s, snoozed%s" % (age, until), False
    return "open for %s" % age, False


# -------------------------------------------------------------------- page

CSS = """
:root{--ground:#e4e9e5;--wash:#eef2ef;--rule:#bcc8c1;--lens:#a8b6af;--ink:#15201c;--ink2:#495853;--ink3:#72807a;
--lit:#15201c;--warn:#bd2c17;--onwarn:#fff6f2;
--sans:system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
--mono:ui-monospace,"SF Mono",SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace}
@media (prefers-color-scheme:dark){:root{--ground:#1a2421;--wash:#222e2b;--rule:#33423d;--lens:#40524c;
--ink:#dde6e1;--ink2:#9dada6;--ink3:#73827c;--lit:#f0f5f2;--warn:#ff6b58;--onwarn:#230b07}}
*{box-sizing:border-box}
html{font-size:clamp(13.5px,6.29px + .536vw,21px);-webkit-text-size-adjust:100%}
body{margin:0;background:var(--ground);color:var(--ink);font:400 1rem/1.45 var(--sans);
font-variant-numeric:tabular-nums lining-nums;-webkit-font-smoothing:antialiased;border-top:.38rem solid var(--lens)}
body.is-look{border-top-color:var(--lit)}
body.is-urgent{border-top-color:var(--warn)}
h1,h2,h3,h4,p,ul,dl,dd{margin:0}
ul{padding:0;list-style:none}
a{color:inherit}
code,.m{font-family:var(--mono);font-size:.92em;letter-spacing:-.01em}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
.page{max-width:132rem;margin:0 auto;padding:0 clamp(1rem,3.2vw,3.4rem) 2.4rem}
.old{background:var(--lit);color:var(--ground);padding:.55rem clamp(1rem,3.2vw,3.4rem);font-weight:560;font-size:.95rem}
.old[hidden]{display:none}

.top{padding:1rem 0 0}
.plate{display:flex;align-items:baseline;gap:.9rem;flex-wrap:wrap}
.plate .name{font-weight:640;letter-spacing:-.012em}
.plate .ver{color:var(--ink2);font-family:var(--mono);font-size:.8rem}
.plate .demo{font-variant-caps:all-small-caps;letter-spacing:.08em;border:1px solid var(--ink3);border-radius:.2rem;
padding:0 .42rem .06rem;color:var(--ink2);font-size:.92rem;line-height:1.25}
.plate time{margin-left:auto;display:flex;gap:.8rem;align-items:baseline;color:var(--ink2);font-size:.92rem}
.plate time b{font:560 1.5rem/1 var(--mono);color:var(--ink);letter-spacing:-.04em}
.say{display:flex;gap:1.15rem;align-items:flex-start;margin:1rem 0 1.15rem}
.lamp{flex:none;min-width:6.6rem;margin-top:.12rem;padding:.42rem .8rem .56rem;border:.1rem solid var(--ink3);
border-radius:.22rem;text-align:center;font-variant-caps:all-small-caps;letter-spacing:.11em;font-weight:640;
font-size:1.12rem;line-height:1.15;color:var(--ink3)}
.is-look .lamp{background:var(--lit);border-color:var(--lit);color:var(--ground)}
.is-urgent .lamp{background:var(--warn);border-color:var(--warn);color:var(--onwarn)}
h1{font-size:1.95rem;line-height:1.17;font-weight:620;letter-spacing:-.021em;max-width:48ch;text-wrap:balance}
.stop{border:.1rem solid var(--warn);border-radius:.22rem;padding:.7rem .9rem .8rem;margin:0 0 1.2rem;font-size:.92rem}
.stop li{font-family:var(--mono);font-size:.92em;margin-top:.25rem;overflow-wrap:anywhere}
.trace{display:grid;grid-template-columns:auto minmax(0,1fr) auto;gap:.1rem 1rem;align-items:center;
color:var(--ink2);font-size:.84rem;padding-bottom:.85rem}
.trace svg{display:block;width:100%;height:.72rem}
.tk{fill:var(--ink2)}
.bl{stroke:var(--rule);stroke-width:1;vector-effect:non-scaling-stroke}

.main{display:grid;grid-template-columns:minmax(0,7fr) minmax(0,5fr);column-gap:3.2rem;align-items:start}
.col{min-width:0;grid-row:1}
.col.a{grid-column:1}.col.b{grid-column:2}
.sec{border-top:1px solid var(--ink);padding:.62rem 0 1.9rem;min-width:0}
h2{display:flex;flex-wrap:wrap;align-items:baseline;gap:.1rem 1rem;margin-bottom:.85rem;font-variant-caps:all-small-caps;
letter-spacing:.075em;font-weight:620;font-size:1.08rem;line-height:1.2}
h2 span{margin-left:auto;font-variant-caps:normal;letter-spacing:0;font-weight:400;font-size:.84rem;color:var(--ink2)}

.area{display:grid;grid-template-columns:5.2rem 1.6rem minmax(0,1fr) auto;gap:0 .7rem;align-items:start;padding:.3rem 0}
.area h3{font-variant-caps:all-small-caps;letter-spacing:.075em;font-weight:520;font-size:1.02rem;line-height:1.35rem}
.area .k{font:400 .78rem/1.35rem var(--mono);color:var(--ink3);text-align:right}
.area .w{font-size:.82rem;line-height:1.35rem;color:var(--ink2);white-space:nowrap;text-align:right}
.area .w.u{color:var(--warn);font-weight:600}
.cells{display:flex;flex-wrap:wrap;gap:.3rem;max-width:26.1rem}
.c{display:block;flex:none;width:1.35rem;height:1.35rem;border-radius:.17rem;background:var(--lens)}
a.c{transition:transform 90ms cubic-bezier(.2,.8,.2,1)}
a.c:hover{transform:scale(1.16)}
a.c:focus-visible{outline:.14rem solid var(--ink);outline-offset:.14rem}
.s-finding{background:var(--lit)}
.s-urgent{background:var(--warn);box-shadow:0 0 0 .1rem var(--ground),0 0 0 .2rem var(--warn)}
.s-blind{background:linear-gradient(to top right,transparent calc(50% - .08rem),var(--ink) calc(50% - .08rem),
var(--ink) calc(50% + .08rem),transparent calc(50% + .08rem));box-shadow:inset 0 0 0 .1rem var(--ink)}
.s-partial{background:linear-gradient(135deg,var(--ink) 50%,transparent 50%);box-shadow:inset 0 0 0 .1rem var(--ink)}
.s-stale{background:none;border:.1rem dashed var(--ink2)}
.s-off{background:none;box-shadow:inset 0 0 0 1px var(--rule)}
.s-new{background:none;box-shadow:inset 0 0 0 .1rem var(--lens)}
.legend{display:flex;flex-wrap:wrap;gap:.3rem 1.25rem;margin-top:.85rem;padding-top:.7rem;border-top:1px solid var(--rule);
font-size:.84rem;color:var(--ink2)}
.legend li{display:flex;align-items:center;gap:.42rem}
.legend .c{width:.74rem;height:.74rem;border-radius:.1rem}
.legend .s-urgent{box-shadow:none}
.legend b{font-weight:560;color:var(--ink)}
.legend .z,.legend .z b{color:var(--ink3)}
.index{columns:2;column-gap:2.6rem;margin-top:.95rem;font-size:.84rem;line-height:1.35}
.index h3{font-variant-caps:all-small-caps;letter-spacing:.075em;font-weight:520;font-size:1.2em;line-height:1.2;
color:var(--ink2);border-bottom:1px solid var(--rule);padding:.7rem 0 .2rem;margin-bottom:.22rem;break-after:avoid}
.index h3:first-child{padding-top:0}
.index li{display:grid;grid-template-columns:.7rem minmax(0,1fr) auto;gap:0 .6rem;align-items:baseline;
padding:.19rem .35rem;margin:0 -.35rem;break-inside:avoid;border-radius:.15rem}
.index .c{width:.66rem;height:.66rem;border-radius:.09rem;align-self:center}
.index .s-urgent{box-shadow:none}
.index .t{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.index .a{font-family:var(--mono);font-size:.92em;color:var(--ink2);white-space:nowrap;text-align:right}
.index .y,.index .i{grid-column:2/-1;padding-bottom:.08rem;overflow-wrap:anywhere;color:var(--ink2)}
.index .i{display:none}
.index li:target{background:var(--wash);box-shadow:inset 0 0 0 1px var(--ink)}
.index li:target .i{display:block}
.hint{font-size:.8rem;color:var(--ink2);margin-top:1.1rem}

.grp{font-variant-caps:all-small-caps;letter-spacing:.075em;font-weight:520;font-size:.98rem;color:var(--ink2);
border-top:1px solid var(--rule);margin-top:.5rem;padding:.42rem 0 .1rem}
h2+.grp{border-top:0;margin-top:0;padding-top:0}
.it{padding:.42rem 0 .78rem}
.it+.it{border-top:1px dotted var(--rule)}
.it.u{border-left:.26rem solid var(--warn);padding-left:.9rem;margin-left:-1.16rem}
.it h4{font-size:1.05rem;line-height:1.28;font-weight:620;letter-spacing:-.01em}
.meta{display:flex;flex-wrap:wrap;gap:.05rem .95rem;font-size:.82rem;color:var(--ink2);margin-top:.18rem}
.meta .m{color:var(--ink)}
a.m{text-decoration:none;border-bottom:1px dotted var(--ink3)}
a.m:hover{border-bottom-style:solid}
a.m:focus-visible{outline:.12rem solid var(--ink);outline-offset:.12rem}
.meta .wt{color:var(--ink);font-weight:580}
.u .meta .wt{color:var(--warn)}
.mem{margin:.5rem 0 .15rem;font-size:.9rem}
.mem li{display:grid;grid-template-columns:2.7rem minmax(0,1fr) auto;gap:0 .5rem;padding:.1rem 0}
.mem .m{color:var(--ink2);align-self:start}
.det{font-size:.9rem;margin-top:.36rem}
.ev{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:.12rem .9rem;margin-top:.42rem;font-size:.82rem}
.ev dt{color:var(--ink2)}
.ev dd{font-family:var(--mono);font-size:.94em;overflow-wrap:anywhere}
.adv{font-size:.86rem;margin-top:.42rem;color:var(--ink2);max-width:62ch}
.adv b{font-weight:580;color:var(--ink)}
.none{color:var(--ink2);font-size:.92rem;max-width:46ch}
.none b{display:block;color:var(--ink);font-weight:600;font-size:1.05rem;margin-bottom:.12rem}

.plot{position:relative;margin-left:1.5rem}
.plot svg{display:block;width:100%;height:6.4rem}
.plot .y{position:absolute;right:100%;margin-right:.4rem;font:400 .76rem/1 var(--mono);color:var(--ink3);
transform:translateY(-50%)}
.plot .y1{top:6%}.plot .y0{top:92%}
.b-n{fill:var(--lens)}.b-h{fill:var(--lit)}.b-u{fill:var(--warn)}.b-0{fill:var(--rule)}
.ax{stroke:var(--ink2);stroke-width:1;vector-effect:non-scaling-stroke}
.tg{stroke:var(--ink2);stroke-width:1;stroke-dasharray:3 3;vector-effect:non-scaling-stroke}
.xs{display:flex;justify-content:space-between;margin:.2rem 0 0 1.5rem;font-size:.78rem;color:var(--ink2)}
.key{display:flex;flex-wrap:wrap;gap:.15rem 1.1rem;font-size:.8rem;color:var(--ink2);margin-top:.55rem}
.key i{display:inline-block;width:.62rem;height:.62rem;margin-right:.36rem;border-radius:.08rem}
.key .k-u{background:var(--warn)}.key .k-h{background:var(--lit)}.key .k-n{background:var(--lens)}
.key .ln{width:1.1rem;height:0;border-top:1px dashed var(--ink2);vertical-align:.22rem;border-radius:0}

.g{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:.1rem 1rem;align-items:baseline;padding:.1rem 0 .7rem}
.g+.g{border-top:1px dotted var(--rule);padding-top:.6rem}
.g .l{font-size:.94rem}
.g .v{font:560 1.4rem/1 var(--mono);letter-spacing:-.04em;text-align:right}
.g svg{grid-column:1/-1;display:block;width:100%;height:.56rem;margin:.36rem 0 .22rem}
.g .s{grid-column:1/-1;font-size:.8rem;color:var(--ink2)}
.g .s b{color:var(--ink);font-weight:580}
.tr{fill:var(--rule)}.fl{fill:var(--ink2)}.fl.ov{fill:var(--lit)}
.tt{stroke:var(--ink);stroke-width:2;vector-effect:non-scaling-stroke}

table{border-collapse:collapse;width:100%;font-size:.86rem}
th{font-variant-caps:all-small-caps;letter-spacing:.06em;font-weight:500;font-size:.96rem;color:var(--ink2);
text-align:left;padding:0 .7rem .28rem 0;border-bottom:1px solid var(--rule)}
td{padding:.34rem .7rem .34rem 0;vertical-align:top;border-bottom:1px dotted var(--rule)}
tr:last-child td{border-bottom:0}
th:last-child,td:last-child{padding-right:0}
.num{text-align:right;font-family:var(--mono)}
td.bar{width:36%;vertical-align:middle}
td.bar svg{display:block;width:100%;height:.5rem}
.nr{fill:var(--lens)}.nf{fill:var(--lit)}
td.fl2{color:var(--ink2);font-size:.94em;padding-top:0}
td.wh{white-space:nowrap;font-family:var(--mono);font-size:.92em;color:var(--ink2)}
td.kd{font-variant-caps:all-small-caps;letter-spacing:.06em;white-space:nowrap;font-size:1.04em;line-height:1.2}
td.kd.u{color:var(--warn);font-weight:600}
td.how{white-space:nowrap;color:var(--ink2)}
.ch{display:flex;flex-wrap:wrap;gap:0 .9rem;color:var(--ink2);font-size:.94em;margin-top:.12rem}
.ch .bad{color:var(--ink);font-weight:600}
.note{font-size:.84rem;color:var(--ink2);margin-top:.7rem;max-width:62ch}
.note b{color:var(--ink);font-weight:580}
.note+table,table+.note{margin-top:.7rem}

.foot{border-top:1px solid var(--ink);padding-top:1.05rem;display:grid;
grid-template-columns:minmax(0,7fr) minmax(0,5fr);column-gap:3.2rem;align-items:start}
.creed{font-size:1.5rem;line-height:1.2;font-weight:620;letter-spacing:-.02em}
.fine{font-size:.82rem;color:var(--ink2);margin-top:.5rem;max-width:56ch}
.cmds{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:.16rem 1rem;font-size:.84rem}
.cmds dt{font-family:var(--mono);font-size:.94em}
.cmds dd{color:var(--ink2)}

@media (max-width:980px){.main{display:flex;flex-direction:column}.col{display:contents}
#open{order:1}#field{order:2}#days{order:3}#budget{order:4}#noise{order:5}#deliveries{order:6}#closed{order:7}
.foot{display:block}.cmds{margin-top:1.1rem}.it.u{margin-left:0}}
@media (max-width:640px){html{font-size:15px}h1{font-size:1.42rem}.say{flex-direction:column;gap:.6rem}
.lamp{margin:0}.plate time{margin-left:0;width:100%}.trace{grid-template-columns:minmax(0,1fr)}.index{columns:1}
.area{grid-template-columns:minmax(0,1fr) auto;row-gap:.25rem}.area .cells,.area .w{grid-column:1/-1}
.area .w{text-align:left;white-space:normal}.area .w:empty{display:none}td.wh,td.how{white-space:normal}
.index .t{white-space:normal}td.bar{display:none}
.mem li{grid-template-columns:2.7rem minmax(0,1fr)}.mem li .m+span+.m{grid-column:2}}
@media (prefers-reduced-motion:reduce){a.c{transition:none}a.c:hover{transform:none}}
@media print{body{border-top:0}.page{padding-bottom:0}}
"""

# The one script. A static page cannot know how old it is, and a calm page
# from last week is the most dangerous thing this tool could show.
JS = """
(function(){var d=document,r=d.documentElement,w=+r.getAttribute("data-written"),m=+r.getAttribute("data-max");
if(!w||!m)return;var a=Math.floor(Date.now()/1000-w);if(a<m)return;
var h=Math.floor(a/3600),t=h<48?h+(h==1?" hour":" hours"):Math.floor(h/24)+" days",e=d.getElementById("old");
e.textContent="This page was written "+t+" ago. If the Mac has been awake since then, the monitor has stopped.";
e.hidden=false;})();
"""


def _hash(text):
    return "'sha256-%s'" % base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode("ascii")


CSP = ("default-src 'none'; style-src %s; script-src %s; img-src 'none'; connect-src 'none'; font-src 'none'; "
       "media-src 'none'; object-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'"
       % (_hash(CSS), _hash(JS)))

LEGEND = (("ok", "seeing"), ("finding", "has a finding"), ("urgent", "urgent finding"), ("partial", "partly blind"),
          ("blind", "blind"), ("stale", "stale"), ("new", "not run yet"), ("off", "switched off"))
HEADS = (("urgent", "Urgent"), ("high", "Look at these"), ("note", "For the record"))
KIND_WORD = {"urgent": "urgent", "daily": "daily", "weekly": "weekly", "self": "monitor"}
EVERY_WORD = {"quick": "every sweep", "hourly": "hourly", "daily": "daily", "weekly": "weekly"}


def _n(x):
    """A number for an SVG attribute."""
    return ("%.2f" % x).rstrip("0").rstrip(".")


def _top(data, lamp, sentence):
    now = data["now"]
    out = ['<header class="top">\n<div class="plate"><span class="name">%s</span><span class="ver">%s</span>'
           % (_e(data["app"], 60), _e(data["version"], 20))]
    if data.get("demo"):
        out.append('<span class="demo">demo data</span>')
    out.append('<time datetime="%s">%s <b>%s</b></time></div>\n'
               % (time.strftime("%Y-%m-%dT%H:%M", time.localtime(now)), _date(now), _hm(now)))
    out.append('<div class="say"><span class="lamp">%s</span><h1>%s</h1></div>\n' % (lamp, html.escape(sentence)))
    if data["config_errors"]:
        out.append('<div class="stop"><b>The config file has %d %s.</b> Every check waits until it is fixed.<ul>'
                   % (len(data["config_errors"]), _pl(len(data["config_errors"]), "error")))
        out.extend("<li>%s</li>" % _e(err, 240) for err in data["config_errors"][:12])
        out.append("</ul></div>\n")
    ticks = []
    for ts in data["sweeps"]:
        x = (ts - (now - 86400)) / 86400.0 * 960
        ticks.append('<rect class="tk" x="%s" y="0" width="4" height="10"/>' % _n(min(max(x - 2, 0), 956)))
    last = data["last_run"]
    if last:
        words = "Last sweep %s" % _stamp(last["started"], now)
        if last["summary"]:
            words += ": %s" % _e(last["summary"], 80)
    else:
        words = "No sweep has finished yet"
    out.append('<div class="trace"><span>Sweeps, last 24 hours</span>'
               '<svg viewBox="0 0 960 10" preserveAspectRatio="none" role="img" aria-label="%d sweeps in the last '
               '24 hours"><line class="bl" x1="0" x2="960" y1="9.5" y2="9.5"/>%s</svg><span>%s.</span></div>\n</header>\n'
               % (len(data["sweeps"]), "".join(ticks), words))
    return "".join(out)


def _field(data):
    now, checks = data["now"], data["checks"]
    live = [c for c in checks if c["state"] != "off"]
    out = ['<section class="sec" id="field"><h2>Checks <span>%d switched on, one lamp each</span></h2>\n' % len(live)]
    if not checks:
        out.append('<p class="none"><b>No checks are registered.</b>Each check gets one lamp here, grouped by what '
                   'it watches, as soon as the first module loads.</p></section>\n')
        return "".join(out)
    areas = {}
    for c in checks:
        areas.setdefault(c["area"], []).append(c)
    out.append('<div class="areas">\n')
    for area in sorted(areas, key=_area_key):
        group = areas[area]
        bits, urgent = [], False
        for st, word in (("urgent", "urgent"), ("finding", "with a finding"), ("blind", "blind"),
                         ("partial", "partly blind"), ("stale", "stale")):
            n = sum(1 for c in group if c["state"] == st)
            if n:
                bits.append("%d %s" % (n, word))
                urgent = urgent or st == "urgent"
        cells = []
        for c in group:
            tip = _e("%s: %s. %s" % (c["id"], c["title"], _check_words(c, now)), 400)
            cells.append('<a class="c s-%s" href="#%s" title="%s" aria-label="%s"></a>'
                         % (c["state"], _slug(c["id"]), tip, tip))
        out.append('<div class="area"><h3>%s</h3><span class="k">%d</span><div class="cells">%s</div>'
                   '<span class="w%s">%s</span></div>\n'
                   % (_e(area, 30), len(group), "".join(cells), " u" if urgent else "", ", ".join(bits)))
    out.append("</div>\n<ul class=\"legend\">")
    for st, word in LEGEND:
        n = sum(1 for c in checks if c["state"] == st)
        if n == 0 and st in ("new", "off"):
            continue
        out.append('<li%s><i class="c s-%s"></i>%s <b>%d</b></li>' % (' class="z"' if n == 0 else "", st, word, n))
    out.append("</ul>\n<div class=\"index\">\n")
    area = None
    for c in sorted(checks, key=lambda c: (_area_key(c["area"]), c["id"])):
        if c["area"] != area:
            out.append('%s<h3>%s<span class="sr"> checks, as a list</span></h3>\n<ul>\n'
                       % ("</ul>\n" if area is not None else "", _e(c["area"], 30)))
            area = c["area"]
        if c["state"] == "off":
            age = "off"
        elif c["last_ok"]:
            age = "%s ago" % _age(now - c["last_ok"])
        else:
            age = "not yet"
        note = "" if c["state"] == "new" else _check_note(c, now)
        out.append('<li id="%s"><i class="c s-%s"></i><span class="t">%s%s</span>'
                   '<span class="a"><span class="sr">last good run </span>%s</span>%s'
                   '<span class="i"><code>%s</code>%s</span></li>\n'
                   % (_slug(c["id"]), c["state"], _e(c["title"], 90), 
                      '<span class="sr">, seeing</span>' if c["state"] == "ok" else "",
                      age, '<span class="y">%s</span>' % _e(note, 320) if note else "", _e(c["id"], 60),
                      ", runs %s" % _e(EVERY_WORD.get(c["every"], c["every"]), 20) if c["every"] else ""))
    out.append('</ul>\n</div>\n<p class="hint">Each row ends with the check\'s last good run. Hover a lamp for the same '
               "in a sentence, or select one to mark its row and show its id.</p></section>\n")
    return "".join(out)


def _check_ref(check_id, known):
    """A check id in data type: a link to its row when the check is on the page."""
    if check_id in known:
        return '<a class="m" href="#%s">%s</a>' % (_slug(check_id), _e(check_id, 60))
    return '<span class="m">%s</span>' % _e(check_id, 60)


def _open(data):
    now, items = data["now"], data["items"]
    known = set(c["id"] for c in data["checks"])
    n = data["listed"]
    out = ['<section class="sec" id="open"><h2>Open <span>%d urgent, %d to check, %d %s</span></h2>\n'
           % (n["urgent"], n["high"], n["note"], _pl(n["note"], "note"))]
    if not items:
        if data["last_raised"]:
            tail = "The last one was raised %s ago." % _age_words(now - data["last_raised"])
        else:
            tail = "None has been raised yet."
        out.append('<p class="none"><b>Nothing is open.</b>A finding lands here with its evidence and stays until '
                   "it is answered or clears. %s</p></section>\n" % tail)
        return "".join(out)
    for sev, head in HEADS:
        group = [it for it in items if it["severity"] == sev]
        if not group:
            continue
        out.append('<h3 class="grp">%s</h3>\n' % head)
        for it in group:
            words, waiting = _item_state(it, now)
            out.append('<article class="it%s"><h4>%s</h4>' % (" u" if sev == "urgent" else "", _e(it["title"], 220)))
            meta = []
            if not it["incident"]:
                m = it["members"][0]
                meta.append('<span class="m">#%d</span>%s' % (m["id"], _check_ref(m["check_id"], known)))
            meta.append('<span%s>%s</span>' % (' class="wt"' if waiting else "", words))
            out.append('<p class="meta">%s</p>' % "".join(meta))
            if it["incident"]:
                out.append('<ul class="mem">')
                for m in it["members"]:
                    out.append('<li><span class="m">#%d</span><span>%s</span>%s</li>'
                               % (m["id"], _e(m["title"], 180), _check_ref(m["check_id"], known)))
                out.append("</ul>")
            if it["detail"]:
                out.append('<p class="det">%s</p>' % _e(it["detail"], 600))
            if it["evidence"]:
                out.append('<dl class="ev">')
                for label, value in it["evidence"]:
                    out.append("<dt>%s</dt><dd>%s</dd>" % (_e(label, 40), _e(value, 300)))
                out.append("</dl>")
            if it["advice"]:
                out.append('<p class="adv"><b>Advice</b> %s</p>' % _e(it["advice"], 240))
            out.append("</article>\n")
    out.append("</section>\n")
    return "".join(out)


def _days(data):
    days, now = data["timeline"], data["now"]
    target = data["budget"]["per_day_target"]
    totals = dict((s, sum(d[s] for d in days)) for s in RANK)
    raised = sum(totals.values())
    top = max([target + 1] + [d["urgent"] + d["high"] + d["note"] for d in days])
    unit = 86.0 / top
    marks = ['<line class="tg" x1="0" x2="%d" y1="%s" y2="%s"/>' % (len(days) * 10, _n(92 - target * unit),
                                                                     _n(92 - target * unit))]
    for i, d in enumerate(days):
        x, y = i * 10 + 1.3, 92.0
        n = d["urgent"] + d["high"] + d["note"]
        tip = "%s: %s" % (_dm(d["start"]), "%d urgent, %d to check, %d %s" % (d["urgent"], d["high"], d["note"],
                                                                           _pl(d["note"], "note")) if n else "nothing")
        marks.append("<g><title>%s</title>" % html.escape(tip))
        if not n:
            marks.append('<rect class="b-0" x="%s" y="90.5" width="7.4" height="1.5"/>' % _n(x))
        for sev, cls in (("note", "b-n"), ("high", "b-h"), ("urgent", "b-u")):
            if d[sev]:
                h = d[sev] * unit
                y -= h
                marks.append('<rect class="%s" x="%s" y="%s" width="7.4" height="%s"/>' % (cls, _n(x), _n(y), _n(h)))
        marks.append("</g>")
        if time.localtime(d["start"]).tm_wday == 0:
            marks.append('<line class="ax" x1="%s" x2="%s" y1="92" y2="100"/>' % (_n(i * 10 + 0.15), _n(i * 10 + 0.15)))
    marks.append('<line class="ax" x1="0" x2="%d" y1="92" y2="92"/>' % (len(days) * 10))
    out = ['<section class="sec" id="days"><h2>Thirty days <span>%d raised: %d urgent, %d to check, %d %s</span></h2>\n'
           % (raised, totals["urgent"], totals["high"], totals["note"], _pl(totals["note"], "note"))]
    out.append('<div class="plot"><span class="y y1">%d</span><span class="y y0">0</span>'
               '<svg viewBox="0 0 %d 100" preserveAspectRatio="none" role="img" aria-label="Findings raised per day '
               'over %d days: %d in all">%s</svg></div>\n' % (top, len(days) * 10, len(days), raised, "".join(marks)))
    out.append('<div class="xs"><span>%s</span><span>weeks start at the ticks</span><span>today</span></div>\n'
               % _dm(days[0]["start"]))
    out.append('<p class="key"><span><i class="k-u"></i>urgent</span><span><i class="k-h"></i>to check</span>'
               '<span><i class="k-n"></i>notes</span><span><i class="ln"></i>the target, %d new a day</span></p>\n'
               % target)
    if not raised:
        out.append('<p class="note">Nothing was raised in these %d days.</p>\n' % len(days))
    out.append("</section>\n")
    return "".join(out)


def _gauge(label, value, shown, target, sub):
    """One budget line: a scale twice the target wide, with a mark at the target."""
    full = 2.0 * target
    over = value > target
    width = min(value, full) / full * 300
    return ('<div class="g"><span class="l">%s</span><span class="v">%s</span>'
            '<svg viewBox="0 0 300 10" preserveAspectRatio="none" role="img" aria-label="%s of a target of %d">'
            '<rect class="tr" x="0" y="3" width="300" height="4"/><rect class="fl%s" x="0" y="1" width="%s" height="8"/>'
            '<line class="tt" x1="150" x2="150" y1="0" y2="10"/></svg>'
            '<span class="s">%s Target: %d or fewer. %s</span></div>\n'
            % (label, shown, shown, target, " ov" if over else "", _n(width),
               "<b>Over the target.</b>" if over else "Within the target.", target, sub))


def _budget(data):
    b = data["budget"]
    out = ['<section class="sec" id="budget"><h2>Attention budget <span>what it may ask of you</span></h2>\n']
    out.append(_gauge("Urgent findings, last 7 days", b["urgent_week"], "%d" % b["urgent_week"], b["urgent_target"],
                      "Counted per finding, as the weekly email does."))
    out.append(_gauge("New items a day, 7-day average", b["per_day"], "%.1f" % b["per_day"], b["per_day_target"],
                      "%d raised today." % b["today"]))
    out.append("</section>\n")
    return "".join(out)


def _noise(data):
    rows, rules = data["noise"], data["ignores"]
    out = ['<section class="sec" id="noise"><h2>Noise score <span>four weeks, per check</span></h2>\n']
    if not rows:
        out.append('<p class="none"><b>Nothing to score yet.</b>Each check is scored on what it raised and how much '
                   "of that you marked false.</p>\n")
    else:
        top = float(max(r["raised"] for r in rows) or 1)
        out.append('<table><thead><tr><th scope="col">Check</th><th scope="col" class="num">Raised</th>'
                   '<th scope="col" class="num">Marked false</th><th scope="col"><span class="sr">Share</span></th>'
                   "</tr></thead><tbody>\n")
        for r in rows[:10]:
            out.append('<tr><td><code>%s</code></td><td class="num">%d</td><td class="num">%d</td><td class="bar">'
                       '<svg viewBox="0 0 100 10" preserveAspectRatio="none" aria-hidden="true">'
                       '<rect class="nr" x="0" y="1" width="%s" height="8"/><rect class="nf" x="0" y="1" width="%s" '
                       'height="8"/></svg></td></tr>\n'
                       % (_e(r["check_id"], 60), r["raised"], r["false"], _n(r["raised"] / top * 100),
                          _n(min(r["false"], r["raised"]) / top * 100)))
            if r["mostly_false"]:
                out.append('<tr><td class="fl2" colspan="4">Most of these were marked false. Consider '
                           "<code>checks.%s.max_severity</code> in the config.</td></tr>\n" % _e(r["check_id"], 60))
        out.append("</tbody></table>\n")
        if len(rows) > 10:
            out.append('<p class="note">And %d more checks that raised less.</p>\n' % (len(rows) - 10))
    if rules["rules"]:
        out.append('<p class="note"><b>%d ignore %s</b> %s hidden %d %s so far.</p>\n'
                   % (rules["rules"], _pl(rules["rules"], "rule"), "has" if rules["rules"] == 1 else "have",
                      rules["hits"], _pl(rules["hits"], "finding")))
    out.append("</section>\n")
    return "".join(out)


def _deliveries_part(data):
    now, rows, failing = data["now"], data["deliveries"], data["failing"]
    out = ['<section class="sec" id="deliveries"><h2>Deliveries <span>the last %d messages</span></h2>\n' % len(rows)]
    for f in failing:
        if f["waiting"]:
            line = ("<b>%s is failing.</b> %d %s waiting since %s, %d %s so far."
                    % (_e(f["channel"], 30), f["waiting"], _pl(f["waiting"], "message"),
                       _stamp(f["since"] or now, now), f["tries"], "try" if f["tries"] == 1 else "tries"))
            if f["gave_up"]:
                line += " It gave up on %d more." % f["gave_up"]
        else:
            line = "<b>%s gave up</b> on %d %s." % (_e(f["channel"], 30), f["gave_up"], _pl(f["gave_up"], "message"))
        if f["error"]:
            line += " Last error: %s." % _e(f["error"].rstrip("."), 160)
        out.append('<p class="note">%s Copies are in the outbox folder.</p>\n' % line)
    if not rows:
        out.append('<p class="none"><b>Nothing has been sent yet.</b>The weekly email always sends, so its first '
                   "copy will show here.</p></section>\n")
        return "".join(out)
    out.append('<table><thead><tr><th scope="col">When</th><th scope="col">Kind</th><th scope="col">Message and '
               "channels</th></tr></thead><tbody>\n")
    for r in rows:
        chans = []
        for c in r["channels"]:
            if c["state"] == "sent":
                chans.append("<span>%s sent</span>" % _e(c["channel"], 30))
            elif c["state"] == "queued":
                chans.append("<span>%s queued</span>" % _e(c["channel"], 30))
            else:
                chans.append('<span class="bad">%s %s, %d %s</span>'
                             % (_e(c["channel"], 30), c["state"], c["attempts"],
                                "try" if c["attempts"] == 1 else "tries"))
        out.append('<tr><td class="wh">%s</td><td class="kd%s">%s</td><td>%s<div class="ch">%s</div></td></tr>\n'
                   % (_stamp(r["created"], now), " u" if r["kind"] == "urgent" else "",
                      _e(KIND_WORD.get(r["kind"], r["kind"]), 20), _e(r["subject"], 160), "".join(chans)))
    out.append("</tbody></table></section>\n")
    return "".join(out)


def _closed_part(data):
    now, rows = data["now"], data["closed"]
    out = ['<section class="sec" id="closed"><h2>Closed <span>last 7 days</span></h2>\n']
    if not rows:
        out.append('<p class="none"><b>Nothing closed this week.</b>Findings you answer, and conditions that clear '
                   "by themselves, are kept here for a week.</p></section>\n")
        return "".join(out)
    out.append('<table><thead><tr><th scope="col">When</th><th scope="col">Finding</th><th scope="col">How</th>'
               "</tr></thead><tbody>\n")
    for r in rows[:10]:
        out.append('<tr><td class="wh">%s</td><td>%s</td><td class="how">%s</td></tr>\n'
                   % (_stamp(r["closed_at"] or now, now), _e(r["title"], 170), r["how"]))
    out.append("</tbody></table>\n")
    if len(rows) > 10:
        out.append('<p class="note">And %d more. <code>%s show &lt;id&gt;</code> still finds them.</p>\n'
                   % (len(rows) - 10, _e(data["app"], 60)))
    out.append("</section>\n")
    return "".join(out)


def _foot(data):
    app = _e(data["app"], 60)
    return ('<footer class="foot"><div><p class="creed">It reports. It never changes anything on its own.</p>'
            '<p class="fine">One static file, rewritten after every sweep. It loads nothing from anywhere, and '
            "nothing on it is a link to the outside.</p></div>"
            '<dl class="cmds"><dt>%s show &lt;id&gt;</dt><dd>all the evidence and the playbook</dd>'
            "<dt>%s ack &lt;id&gt;</dt><dd>you have seen it</dd>"
            "<dt>%s false-alarm &lt;id&gt;</dt><dd>it was wrong, and it counts in the noise score</dd></dl>"
            "</footer>\n" % (app, app, app))


def render(data):
    """The whole page as one string. No I/O, no clock: only what is in data."""
    lamp, mood, sentence = _headline(data)
    live = not data.get("demo")
    out = ["<!DOCTYPE html>\n<html lang=\"en\"%s>\n<head>\n<meta charset=\"utf-8\">\n"
           % (' data-written="%d" data-max="%d"' % (data["now"], STALE_PAGE_SECONDS) if live else "")]
    out.append('<meta http-equiv="Content-Security-Policy" content="%s">\n' % CSP)
    out.append('<meta name="viewport" content="width=device-width, initial-scale=1">\n'
               '<meta name="referrer" content="no-referrer">\n<meta name="color-scheme" content="light dark">\n'
               '<meta name="robots" content="noindex">\n')
    if live:
        out.append('<meta http-equiv="refresh" content="300">\n')
    out.append("<title>%s: %s</title>\n<style>%s</style>\n</head>\n" % (_e(data["app"], 60), lamp.lower(), CSS))
    out.append('<body class="is-%s">\n<p id="old" class="old" role="alert" hidden></p>\n<div class="page">\n' % mood)
    out.append(_top(data, lamp, sentence))
    out.append('<main class="main">\n<div class="col b">\n')
    out.append(_open(data))
    out.append(_days(data))
    out.append(_budget(data))
    out.append(_noise(data))
    out.append('</div>\n<div class="col a">\n')
    out.append(_field(data))
    out.append(_deliveries_part(data))
    out.append(_closed_part(data))
    out.append("</div>\n</main>\n")
    out.append(_foot(data))
    out.append("</div>\n<script>%s</script>\n</body>\n</html>\n" % JS)
    return "".join(out)


def write(env, config_errors=None):
    """Write the page next to the text snapshot: owner-only, and swapped into
    place in one step so a reader never sees half a file."""
    path = env.paths.status_html
    tmp = path.parent / (path.name + ".tmp")
    page = render(collect(env, config_errors)).encode("utf-8")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(page)
        os.replace(str(tmp), str(path))
    except BaseException:
        try:
            os.unlink(str(tmp))
        except OSError:
            pass
        raise
    return path
