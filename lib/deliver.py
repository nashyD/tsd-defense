"""Delivery is a queue.

A message is written to the queue once, with the findings it carries. Each
channel gets its own row. A row counts as delivered only when its channel
confirms it; failed sends are tried again on later runs. An event finding
closes when some channel has confirmed a message that carried it, so the
owner is always told at least once and a crash between steps loses nothing.

After three failed tries on a channel the owner gets a local notification and
a finding, because a monitor whose email is broken is a silent monitor.
"""
import json
import os
import time

from . import APP, RANK, registry, state, util
from .paths import ROOT
from .sanitize import clean
from .util import Blind, Missing

MAX_TRIES = 48
NOTIFY_TRIES = 3
FAIL_AFTER = 3
RETRY_FIRST = 300      # seconds before the second try; the wait doubles each time
RETRY_CAP = 6 * 3600
WAIT_DAYS = 7          # how long a told event stays listed while it waits for an answer
_ADVICE = {}


# ---------------------------------------------------------------- channels

def smtp_send(email_cfg, secret, subject, body):
    import smtplib
    import ssl
    from email.message import EmailMessage
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = email_cfg["from"], email_cfg["to"], subject
    msg.set_content(body)
    with smtplib.SMTP_SSL(email_cfg["smtp_host"], email_cfg["smtp_port"], timeout=30,
                          context=ssl.create_default_context()) as s:
        if email_cfg["smtp_user"]:
            s.login(email_cfg["smtp_user"], secret or "")
        s.send_message(msg)


def notify(env, title, body):
    """A macOS notification. The text travels as arguments, never as script."""
    cmd = ["/usr/bin/osascript",
           "-e", "on run argv",
           "-e", "display notification (item 2 of argv) with title (item 1 of argv)",
           "-e", "end run",
           clean(title, 80), clean(body, 220)]
    c = env.run(cmd, timeout=15)
    if c.ok:
        return True, ""
    return False, "timeout" if c.timed_out else "exit %d" % c.rc


def _secret(env, service):
    if not service:
        return None, ""
    try:
        return util.keychain(service, env.run), ""
    except Missing:
        return None, "the Keychain item is missing"
    except Blind as e:
        return None, str(e)


def _email(env, subject, body):
    e = env.cfg["deliver"]["email"]
    if not e["to"] or not e["from"]:
        return False, "email.to or email.from is empty"
    secret, err = _secret(env, e["keychain_service"])
    if err:
        return False, err
    if e["provider"] == "resend":
        data = json.dumps({"from": e["from"], "to": [e["to"]], "subject": subject, "text": body}).encode()
        try:
            code, _, _ = env.http("https://api.resend.com/emails", data=data, method="POST", timeout=30, follow=False,
                                  headers={"Authorization": "Bearer %s" % secret, "Content-Type": "application/json"})
        except Blind as b:
            return False, str(b)
        return (True, "") if 200 <= code < 300 else (False, "the mail API answered %d" % code)
    if e["provider"] == "smtp":
        try:
            env.smtp(e, secret, subject, body)
            return True, ""
        except Exception as x:
            return False, "smtp failed (%s)" % type(x).__name__
    return False, "unknown email provider"


def _webhook(env, subject, body):
    url, err = _secret(env, env.cfg["deliver"]["webhook"]["keychain_service"])
    if err or not url:
        return False, err or "webhook has no Keychain item"
    data = json.dumps({"text": "%s\n\n%s" % (subject, body)}).encode()
    try:
        code, _, _ = env.http(url, data=data, method="POST", timeout=20, follow=False,
                              headers={"Content-Type": "application/json"})
    except Blind as b:
        return False, str(b)
    return (True, "") if 200 <= code < 300 else (False, "the webhook answered %d" % code)


def heartbeat(env):
    """Optional outside ping after each daily run, so silence is noticed."""
    url, err = _secret(env, env.cfg["deliver"]["heartbeat_keychain_service"])
    if not url:
        return
    try:
        env.http(url, timeout=10)
    except Blind:
        env.log("heartbeat ping failed")


def _channels(cfg, kind):
    d = cfg["deliver"]
    if d["mode"] == "outbox":
        return ["outbox"]
    out = []
    if kind in ("urgent", "self") and d["notification"]:
        out.append("notification")
    if d["email"]["enabled"]:
        out.append("email")
    if d["webhook"]["enabled"]:
        out.append("webhook")
    if not out:
        out = ["notification"] if d["notification"] else ["outbox"]
    return out


# ------------------------------------------------------------------- queue

def enqueue(env, kind, subject, body, finding_ids):
    """Queue one message on every channel and keep a copy in the outbox."""
    now = env.now()
    try:
        env.paths.outbox.mkdir(parents=True, exist_ok=True)
        name = "%s-%s.txt" % (time.strftime("%Y%m%d-%H%M%S", time.localtime(now)), kind)
        path = env.paths.outbox / name
        with open(str(path), "w") as f:
            f.write("Subject: %s\n\n%s" % (subject, body))
        os.chmod(str(path), 0o600)
    except OSError:
        env.log("could not write the outbox copy")
    for ch in _channels(env.cfg, kind):
        env.db.execute("INSERT INTO deliveries (channel, kind, subject, body, finding_ids, created) VALUES (?,?,?,?,?,?)",
                       (ch, kind, subject, body, json.dumps(sorted(finding_ids)), now))


def _mark_told(db, ids, now):
    if not ids:
        return
    marks = ",".join("?" * len(ids))
    db.execute("UPDATE findings SET told=1 WHERE id IN (%s) OR collapsed_into IN (%s)" % (marks, marks), ids + ids)
    # An event stays open until the owner has been told. Now they have.
    db.execute("UPDATE findings SET status='closed', closed_at=? WHERE kind='event' AND status='open' AND told=1",
               (now,))


def _waiting(n):
    return "1 message is" if n == 1 else "%d messages are" % n


def _due(r, now):
    """A message that failed waits before its next try: five minutes, then
    ten, twenty and so on up to six hours. A dead mail service is not hammered
    every time a watched folder changes."""
    if not r["attempts"] or not r["last_try"]:
        return True
    return now - r["last_try"] >= min(RETRY_CAP, RETRY_FIRST * 2 ** (r["attempts"] - 1))


def waiting_for_answer(db, now):
    """Urgent and high events the owner was told about and has not answered.
    An event closes once it is delivered, so without this list a delivered
    alert would vanish from the status while nobody had looked at it."""
    return db.execute(
        "SELECT * FROM findings f WHERE kind='event' AND status='closed' AND told=1 AND collapsed_into IS NULL "
        "AND severity IN ('urgent','high') AND closed_at >= ? AND NOT EXISTS "
        "(SELECT 1 FROM verdicts v WHERE v.fp=f.fp AND v.at >= f.opened) ORDER BY opened, id",
        (now - WAIT_DAYS * 86400,)).fetchall()


def flush(env):
    """Try every undelivered message that is due."""
    db, now = env.db, env.now()
    for r in db.execute("SELECT * FROM deliveries WHERE delivered_at IS NULL AND gave_up=0 ORDER BY id").fetchall():
        if not _due(r, now):
            continue
        if r["channel"] == "outbox":
            ok, err = True, ""
        elif r["channel"] == "notification":
            ok, err = notify(env, "%s: %s" % (APP, r["kind"]), r["subject"])
        elif r["channel"] == "email":
            ok, err = _email(env, r["subject"], r["body"])
        elif r["channel"] == "webhook":
            ok, err = _webhook(env, r["subject"], r["body"])
        else:
            ok, err = False, "unknown channel"
        if ok:
            db.execute("UPDATE deliveries SET delivered_at=?, attempts=attempts+1, last_try=? WHERE id=?", (now, now, r["id"]))
            _mark_told(db, json.loads(r["finding_ids"]), now)
            env.log("delivered by %s: %s" % (r["channel"], r["subject"]))
        else:
            tries = r["attempts"] + 1
            limit = NOTIFY_TRIES if r["channel"] == "notification" else MAX_TRIES
            db.execute("UPDATE deliveries SET attempts=?, last_try=?, last_error=?, gave_up=? WHERE id=?",
                       (tries, now, clean(err, 160), 1 if tries >= limit else 0, r["id"]))
            env.log("delivery by %s failed (try %d): %s" % (r["channel"], tries, clean(err, 160)))
    failing = db.execute("SELECT channel, COUNT(*) n, MAX(last_error) e FROM deliveries WHERE delivered_at IS NULL "
                         "AND channel NOT IN ('notification','outbox') AND attempts >= ? GROUP BY channel",
                         (FAIL_AFTER,)).fetchall()
    if failing:
        for f in failing:
            first = self_finding(env, "delivery:" + f["channel"], "high",
                                 "Alerts are not getting out by %s" % f["channel"],
                                 "%s waiting. Last error: %s. Copies are in the outbox folder." % (_waiting(f["n"]), f["e"]),
                                 "condition")
            if first:
                notify(env, "%s: %s is failing" % (APP, f["channel"]), "%s waiting. Run status." % _waiting(f["n"]))
    else:
        self_clear(env, "delivery:")


# ----------------------------------------------------------- self findings

def self_finding(env, key, severity, title, detail, kind="condition"):
    """A finding about the monitor itself. Returns True the first time."""
    db, now = env.db, env.now()
    fp = util.sha("self", key)
    row = db.execute("SELECT id, status FROM findings WHERE fp=?", (fp,)).fetchone()
    title, detail = clean(title, 160), clean(detail, 600)
    if row is None:
        db.execute("INSERT INTO findings (fp, check_id, key, severity, kind, title, detail, status, first_seen, opened, "
                   "last_seen) VALUES (?,?,?,?,?,?,?,'open',?,?,?)", (fp, "self", key, severity, kind, title, detail, now, now, now))
        db.execute("INSERT INTO raised (check_id, severity, at) VALUES ('self',?,?)", (severity, now))
        return True
    if row["status"] == "closed":
        db.execute("UPDATE findings SET status='open', severity=?, title=?, detail=?, opened=?, last_seen=?, closed_at=NULL, "
                   "alerted=0, reported=0, told=0, reopened=reopened+1 WHERE id=?", (severity, title, detail, now, now, row["id"]))
        return True
    db.execute("UPDATE findings SET last_seen=?, title=?, detail=? WHERE id=?", (now, title, detail, row["id"]))
    return False


def self_clear(env, prefix):
    env.db.execute("UPDATE findings SET status='closed', closed_at=? WHERE check_id='self' AND kind='condition' "
                   "AND status IN ('open','acked','snoozed') AND key LIKE ?", (env.now(), prefix + "%"))


def config_error(env, errors):
    """A broken config stops every check, so it has to be loud."""
    last = int(state.meta_get(env.db, "config_error_told", "0") or 0)
    if env.now() - last >= 6 * 3600:
        notify(env, "%s: config error" % APP, "Nothing is being checked. %s" % errors[0])
        state.meta_set(env.db, "config_error_told", env.now())


# ---------------------------------------------------------------- wording

def advice_for(row):
    """The finding's own advice, or the one-line advice from its playbook."""
    if row["advice"]:
        return row["advice"]
    chk = registry.CHECKS.get(row["check_id"])
    if not chk:
        return ""
    if chk.playbook not in _ADVICE:
        text = ""
        try:
            with open(str(ROOT / "playbooks" / (chk.playbook + ".md"))) as f:
                for line in f:
                    if line.lower().startswith("advice:"):
                        text = line.split(":", 1)[1].strip()
                        break
        except OSError:
            pass
        _ADVICE[chk.playbook] = text
    return _ADVICE[chk.playbook]


def incident_title(inc, members):
    n = len(members)
    if inc["kind"] == "osupdate":
        return "macOS updated (build %s): %d system changes" % (inc["label"], n)
    if inc["kind"] == "project":
        return "%s: %d changes" % (inc["label"], n)
    counts = {}
    for m in members:
        what = json.loads(m["grp"]).get("what") or "change"
        counts[what] = counts.get(what, 0) + 1
    parts = ", ".join("%d %s%s" % (c, w, "" if c == 1 else "s") for w, c in sorted(counts.items()))
    return "New software: %s: %s" % (inc["label"], parts)


def group_items(db, rows):
    """Related findings are told as one story: [(incident title or None, rows)]."""
    groups, order = {}, []
    for r in rows:
        k = ("i", r["incident_id"]) if r["incident_id"] else ("f", r["id"])
        if k not in groups:
            groups[k] = []
            order.append(k)
        groups[k].append(r)
    items = []
    for k in order:
        members = groups[k]
        if k[0] == "i" and len(members) > 1:
            inc = db.execute("SELECT * FROM incidents WHERE id=?", (k[1],)).fetchone()
            items.append((incident_title(inc, members), members))
        else:
            items.extend((None, [m]) for m in members)
    return items


def item_title(title, members):
    return title or members[0]["title"]


def format_item(title, members, brief=False):
    lines = []
    lead = members[0]
    if title:
        lines.append("* %s" % title)
        for m in members:
            lines.append("    - %s  [#%d]" % (m["title"], m["id"]))
    else:
        tail = ""
        if lead["status"] == "closed":
            tail = "  (cleared)" if lead["kind"] == "condition" else "  (already alerted)"
        lines.append("* %s  [#%d]%s" % (lead["title"], lead["id"], tail))
        if lead["detail"] and not brief:
            lines.append("    %s" % lead["detail"])
    if not brief:
        for label, value in json.loads(lead["evidence"])[:3]:
            lines.append("    %s: %s" % (label, value))
        advice = advice_for(lead)
        if advice:
            lines.append("    Advice: %s" % advice)
    return "\n".join(lines)


def _age(seconds):
    seconds = max(0, int(seconds))
    if seconds < 3600:
        return "%dm" % (seconds // 60)
    if seconds < 2 * 86400:
        return "%dh" % (seconds // 3600)
    return "%dd" % (seconds // 86400)


FOOTER = ("\nDetails:      %(app)s show <id>\nFalse alarm:  %(app)s false-alarm <id>\n"
          "Seen it:      %(app)s ack <id>\n" % {"app": APP})


# ---------------------------------------------------------------- messages

def urgent(env):
    """Alert on anything urgent the owner has not been alerted about."""
    db = env.db
    rows = db.execute("SELECT * FROM findings WHERE status='open' AND severity='urgent' AND alerted=0 "
                      "AND collapsed_into IS NULL ORDER BY opened, id").fetchall()
    if not rows:
        return 0
    have = set(r["id"] for r in rows)
    for iid in set(r["incident_id"] for r in rows if r["incident_id"]):
        for m in db.execute("SELECT * FROM findings WHERE incident_id=? AND status='open' AND alerted=0 "
                            "AND collapsed_into IS NULL ORDER BY id", (iid,)).fetchall():
            if m["id"] not in have:
                rows.append(m)
                have.add(m["id"])
    items = group_items(db, rows)
    subject = "URGENT: %s" % item_title(*items[0])
    if len(items) > 1:
        subject += " (+%d more)" % (len(items) - 1)
    body = "Urgent from %s. Nothing was changed on its own.\n\n" % APP
    body += "\n\n".join(format_item(t, m) for t, m in items) + "\n" + FOOTER
    ids = sorted(have)
    enqueue(env, "urgent", clean(subject, 150), body, ids)
    db.execute("UPDATE findings SET alerted=1 WHERE id IN (%s)" % ",".join("?" * len(ids)), ids)
    return len(ids)


def _blind_news(env):
    """Blind is reported once per check, and again if it lasts past a day."""
    db, now = env.db, env.now()
    lines = []
    for r in db.execute("SELECT * FROM checks WHERE state IN ('blind','partial') ORDER BY check_id").fetchall():
        since = r["blind_since"] or now
        if r["blind_reported"] == 0:
            level = 1
        elif r["blind_reported"] == 1 and now - since > 86400:
            level = 2
        else:
            continue
        word = "partly blind" if r["state"] == "partial" else "blind"
        lasted = " for %s" % _age(now - since) if level == 2 else ""
        lines.append("* %s is %s%s: %s" % (r["check_id"], word, lasted, r["reason"] or "no reason recorded"))
        db.execute("UPDATE checks SET blind_reported=? WHERE check_id=?", (level, r["check_id"]))
    return lines


def daily_report(env):
    """One report a day, and only when there is something to say."""
    db, now = env.db, env.now()
    rows = db.execute("SELECT * FROM findings WHERE reported=0 AND collapsed_into IS NULL AND opened >= ? "
                      "ORDER BY opened, id", (now - 3 * 86400,)).fetchall()
    rows = [r for r in rows if r["status"] in ("open", "acked", "closed")]
    blind = _blind_news(env)
    waiting = db.execute("SELECT COUNT(*) FROM deliveries WHERE delivered_at IS NULL AND gave_up=0 AND attempts >= ?",
                         (FAIL_AFTER,)).fetchone()[0]
    if not rows and not blind and not waiting:
        env.log("daily report: nothing new, nothing sent")
        return 0
    parts, counts = [], {}
    for sev, head in (("urgent", "URGENT"), ("high", "Look at these"), ("note", "For the record")):
        group = [r for r in rows if r["severity"] == sev]
        counts[sev] = len(group)
        if not group:
            continue
        items = group_items(db, group)
        shown = items if sev != "note" else items[:10]
        text = "\n".join(format_item(t, m, brief=(sev == "note")) for t, m in shown)
        if len(items) > len(shown):
            text += "\n* and %d more notes in `%s status`" % (len(items) - len(shown), APP)
        parts.append("%s\n%s" % (head, text))
    still = db.execute("SELECT id, title, severity FROM findings WHERE status IN ('open','acked') AND reported=1 "
                       "AND collapsed_into IS NULL").fetchall()
    if still:
        still = sorted(still, key=lambda r: (RANK[r["severity"]], r["id"]))
        lines = ["* %s  [#%d]" % (r["title"], r["id"]) for r in still[:8]]
        if len(still) > 8:
            lines.append("* and %d more" % (len(still) - 8))
        parts.append("Still open from earlier: %d\n%s" % (len(still), "\n".join(lines)))
    if blind:
        parts.append("Checks that could not see\n%s" % "\n".join(blind))
    if waiting:
        parts.append("Delivery\n* %d messages failed to send three times or more and are still being retried." % waiting)
    subject = "%s report: %d urgent, %d to check, %d notes" % (APP, counts.get("urgent", 0), counts.get("high", 0),
                                                              counts.get("note", 0))
    if blind:
        subject += ", %d blind" % len(blind)
    body = "%s daily report. Nothing was changed on its own.\n\n%s\n%s" % (APP, "\n\n".join(parts), FOOTER)
    ids = [r["id"] for r in rows]
    enqueue(env, "daily", subject, body, ids)
    if ids:
        db.execute("UPDATE findings SET reported=1 WHERE id IN (%s)" % ",".join("?" * len(ids)), ids)
    return len(ids)


def noise_scores(db, now):
    """Per check, over four weeks: findings raised and how many the owner
    marked false."""
    since = now - 28 * 86400
    out = {}
    for r in db.execute("SELECT check_id, COUNT(*) n FROM raised WHERE at >= ? GROUP BY check_id", (since,)):
        out[r["check_id"]] = [r["n"], 0]
    for r in db.execute("SELECT check_id, COUNT(*) n FROM verdicts WHERE verdict='false' AND at >= ? GROUP BY check_id",
                        (since,)):
        out.setdefault(r["check_id"], [0, 0])[1] = r["n"]
    return out


def weekly_report(env):
    """The weekly email always sends. If it stops arriving, the monitor is down."""
    from . import engine
    db, now = env.db, env.now()
    known = dict((r["check_id"], r) for r in db.execute("SELECT * FROM checks"))
    lines, blind_n, stale_n, total = [], 0, 0, 0
    for chk in sorted(registry.CHECKS.values(), key=lambda c: c.id):
        if not engine.enabled(env.cfg, chk):
            continue
        total += 1
        row = known.get(chk.id)
        if row is None or row["last_ok"] is None:
            lines.append("  %-34s never had a good run%s" % (chk.id, ": %s" % row["reason"] if row and row["reason"] else ""))
            blind_n += 1
            continue
        flag = ""
        if row["state"] in ("blind", "partial"):
            flag = "  BLIND: %s" % (row["reason"] or "")
            blind_n += 1
        elif engine.stale(env, chk, row):
            flag = "  STALE"
            stale_n += 1
        lines.append("  %-34s last good run %s ago%s" % (chk.id, _age(now - row["last_ok"]), flag))
    week = now - 7 * 86400
    urgent_n = db.execute("SELECT COUNT(*) FROM raised WHERE severity='urgent' AND at >= ?", (week,)).fetchone()[0]
    raised_n = db.execute("SELECT COUNT(*) FROM raised WHERE at >= ?", (week,)).fetchone()[0]
    open_n = db.execute("SELECT COUNT(*) FROM findings WHERE status IN ('open','acked') AND collapsed_into IS NULL").fetchone()[0]
    rules = db.execute("SELECT COUNT(*) n, COALESCE(SUM(hits),0) h FROM ignores WHERE expires IS NULL OR expires > ?",
                       (now,)).fetchone()
    waiting = db.execute("SELECT COUNT(*) FROM deliveries WHERE delivered_at IS NULL AND gave_up=0 AND attempts >= ?",
                         (FAIL_AFTER,)).fetchone()[0]
    lost = db.execute("SELECT COUNT(*) FROM deliveries WHERE gave_up=1 AND channel != 'notification' AND created >= ?",
                      (week,)).fetchone()[0]
    noise = []
    for cid, (n, false_n) in sorted(noise_scores(db, now).items()):
        if n >= 5 and false_n * 2 > n:
            noise.append("  %s raised %d findings in four weeks and %d were marked false. Consider "
                         "checks.%s.max_severity in the config." % (cid, n, false_n, cid))
        elif false_n:
            noise.append("  %s raised %d, %d marked false." % (cid, n, false_n))
    ok_n = total - blind_n - stale_n
    if blind_n or stale_n:
        subject = "%s weekly: %d of %d checks %s not reporting" % (APP, blind_n + stale_n, total,
                                                                  "is" if blind_n + stale_n == 1 else "are")
    else:
        subject = "%s weekly: all %d checks reporting" % (APP, total)
    body = ["%s weekly heartbeat. This email always sends; if it stops, the monitor is down." % APP, "",
            "Checks: %d reporting, %d blind, %d stale." % (ok_n, blind_n, stale_n),
            "Open findings: %d." % open_n,
            "This week: %d urgent alerts (target: one or fewer), %.1f new items a day (target: five or fewer)."
            % (urgent_n, raised_n / 7.0),
            "Ignore rules: %d, which have hidden %d findings so far." % (rules["n"], rules["h"]),
            "Delivery: %d waiting on a retry, %d given up this week." % (waiting, lost)]
    if noise:
        body += ["", "Noise score"] + noise
    body += ["", "Each check's last good run"] + lines
    enqueue(env, "weekly", subject, "\n".join(body) + "\n", [])
    return total
