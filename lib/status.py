"""After every run the current state is written as plain text, so it can be
read with `cat` when nothing else works. The status page is drawn from the
same data if that module is present."""
import json
import os
import time

from . import APP, RANK, VERSION, registry
from .deliver import _age, waiting_for_answer
from .util import count


def _when(ts):
    return time.strftime("%b %d %H:%M", time.localtime(ts))


def text(env, config_errors=None):
    db, now = env.db, env.now()
    out = ["%s status, %s" % (APP, time.strftime("%Y-%m-%d %H:%M", time.localtime(now)))]
    if config_errors:
        out += ["", "CONFIG ERRORS. Nothing is being checked until these are fixed:"]
        out += ["  %s" % e for e in config_errors]
        return "\n".join(out) + "\n"
    rows = db.execute("SELECT * FROM findings WHERE status IN ('open','acked','snoozed') AND collapsed_into IS NULL").fetchall()
    rows = sorted(rows, key=lambda r: (RANK[r["severity"]], r["opened"]))
    checks = db.execute("SELECT * FROM checks ORDER BY check_id").fetchall()
    blind = [c for c in checks if c["state"] in ("blind", "partial")]
    n = dict((s, sum(1 for r in rows if r["severity"] == s)) for s in RANK)
    asked = waiting_for_answer(db, now)
    out.append("Open: %d urgent, %d to check, %s.%s Checks: %d seeing, %d blind."
               % (n["urgent"], n["high"], count(n["note"], "note"),
                  " Told, no answer yet: %d." % len(asked) if asked else "",
                  len(checks) - len(blind), len(blind)))
    for sev, head in (("urgent", "URGENT"), ("high", "LOOK AT THESE"), ("note", "FOR THE RECORD")):
        group = [r for r in rows if r["severity"] == sev]
        if not group:
            continue
        out += ["", head]
        for r in group:
            mark = "" if r["status"] == "open" else "  (%s)" % r["status"]
            out.append("  #%-4d %s  (since %s)%s" % (r["id"], r["title"], _when(r["opened"]), mark))
    if asked:
        out += ["", "TOLD, NO ANSWER YET  (answer with ack, false-alarm or ignore)"]
        for r in asked:
            out.append("  #%-4d %s  (%s, raised %s)" % (r["id"], r["title"], r["severity"], _when(r["opened"])))
    if blind:
        out += ["", "CHECKS THAT CANNOT SEE"]
        for c in blind:
            word = "partly blind" if c["state"] == "partial" else "blind"
            out.append("  %s  %s since %s: %s" % (c["check_id"], word, _when(c["blind_since"] or now), c["reason"] or ""))
    waiting = db.execute("SELECT COUNT(*) FROM deliveries WHERE delivered_at IS NULL AND gave_up=0").fetchone()[0]
    if waiting:
        out += ["", "DELIVERY", "  %s waiting to be sent" % count(waiting, "message")]
    out += ["", "ALL CHECKS"]
    for c in checks:
        title = registry.CHECKS[c["check_id"]].title if c["check_id"] in registry.CHECKS else ""
        good = "last good run %s ago" % _age(now - c["last_ok"]) if c["last_ok"] else "no good run yet"
        out.append("  %-8s %-34s %s  %s" % (c["state"], c["check_id"], good, title))
    return "\n".join(out) + "\n"


def summary(env, config_errors=None):
    """The header's counts as plain data, written as status.json. A Dock badge,
    a menu bar item or a script reads this and never has to parse the text.
    `at` is when it was written, so a reader can tell when the runs stopped."""
    db, now = env.db, env.now()
    out = {"app": APP, "version": VERSION, "at": int(now), "config_errors": len(config_errors or []),
           "urgent": 0, "check": 0, "notes": 0, "waiting": 0, "seeing": 0, "blind": 0}
    if config_errors:
        return out
    for r in db.execute("SELECT severity, COUNT(*) n FROM findings WHERE status IN ('open','acked','snoozed') "
                        "AND collapsed_into IS NULL GROUP BY severity"):
        out[{"urgent": "urgent", "high": "check", "note": "notes"}[r["severity"]]] = r["n"]
    states = [c["state"] for c in db.execute("SELECT state FROM checks")]
    out["blind"] = sum(1 for s in states if s in ("blind", "partial"))
    out["seeing"] = len(states) - out["blind"]
    out["waiting"] = len(waiting_for_answer(db, now))
    return out


def _swap(path, text_):
    tmp = path.parent / (path.name + ".tmp")
    with open(str(tmp), "w") as f:
        f.write(text_)
    os.chmod(str(tmp), 0o600)
    tmp.replace(path)


def write(env, config_errors=None):
    try:
        _swap(env.paths.status_txt, text(env, config_errors))
        _swap(env.paths.status_json, json.dumps(summary(env, config_errors), sort_keys=True) + "\n")
    except OSError:
        env.log("could not write the status snapshot")
    try:
        from . import statuspage
    except ImportError:
        return
    try:
        statuspage.write(env)
    except Exception as e:
        env.log("status page failed: %s" % type(e).__name__)
