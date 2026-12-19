"""Command line. Everything the owner does to a finding goes through here."""
import argparse
import json
import sys
import time

from . import APP, RANK, config, deliver, engine, registry, state, status
from .paths import Paths
from .sanitize import clean


def _open(args):
    paths = Paths(args.home).ensure()
    failed = engine.load_checks()
    cfg, errors = config.load(paths.config, registry.SECTIONS, registry.CHECKS)
    env = engine.Env(state.open_db(paths.db), cfg, paths)
    env.config_errors, env.load_failures = errors, failed
    return env


def _finding(env, ident):
    row = env.db.execute("SELECT * FROM findings WHERE id=?", (ident,)).fetchone()
    if row is None:
        print("No finding #%s." % ident)
    return row


def cmd_tick(args):
    only = set(args.only.split(",")) if args.only else None
    return engine.tick(Paths(args.home), trigger=args.trigger, only=only,
                       force_daily=args.daily, force_weekly=args.weekly)


def cmd_status(args):
    env = _open(args)
    sys.stdout.write(status.text(env, env.config_errors or None))
    return 0


def cmd_show(args):
    env = _open(args)
    r = _finding(env, args.id)
    if r is None:
        return 1
    print("#%d  %s  [%s, %s, %s]" % (r["id"], r["title"], r["severity"], r["kind"], r["status"]))
    print("check: %s   first seen: %s   last seen: %s" % (
        r["check_id"], time.strftime("%Y-%m-%d %H:%M", time.localtime(r["first_seen"])),
        time.strftime("%Y-%m-%d %H:%M", time.localtime(r["last_seen"]))))
    if r["detail"]:
        print("\n%s" % r["detail"])
    evidence = json.loads(r["evidence"])
    if evidence:
        print("\nEvidence")
        for label, value in evidence:
            print("  %s: %s" % (label, value))
    members = env.db.execute("SELECT id, title FROM findings WHERE collapsed_into=? ORDER BY id", (r["id"],)).fetchall()
    if members:
        print("\nAll %d changes" % len(members))
        for m in members:
            print("  #%d  %s" % (m["id"], m["title"]))
    chk = registry.CHECKS.get(r["check_id"])
    if chk:
        try:
            from .paths import ROOT
            with open(str(ROOT / "playbooks" / (chk.playbook + ".md"))) as f:
                print("\n" + f.read().strip())
        except OSError:
            advice = deliver.advice_for(r)
            if advice:
                print("\nAdvice: %s" % advice)
    return 0


def _close(env, r, verdict):
    now = env.now()
    env.db.execute("UPDATE findings SET status='closed', closed_at=?, reported=1, alerted=1 WHERE id=? OR collapsed_into=?",
                   (now, r["id"], r["id"]))
    env.db.execute("INSERT INTO verdicts (check_id, fp, verdict, at) VALUES (?,?,?,?)", (r["check_id"], r["fp"], verdict, now))


def cmd_ack(args):
    env = _open(args)
    r = _finding(env, args.id)
    if r is None:
        return 1
    now = env.now()
    if r["kind"] == "condition":
        # A condition that is still true stays on the books, quietly.
        env.db.execute("UPDATE findings SET status='acked', reported=1, alerted=1 WHERE id=?", (r["id"],))
        env.db.execute("INSERT INTO verdicts (check_id, fp, verdict, at) VALUES (?,?,?,?)", (r["check_id"], r["fp"], "ack", now))
        print("Acknowledged #%d. It stays listed until it clears and will not alert again." % r["id"])
    else:
        _close(env, r, "ack")
        print("Acknowledged and closed #%d." % r["id"])
    status.write(env)
    return 0


def cmd_false_alarm(args):
    env = _open(args)
    r = _finding(env, args.id)
    if r is None:
        return 1
    _close(env, r, "false")
    print("Recorded #%d as a false alarm. It counts against %s in the weekly noise score." % (r["id"], r["check_id"]))
    print("To stop seeing it:  %s ignore %d" % (APP, r["id"]))
    status.write(env)
    return 0


def cmd_snooze(args):
    env = _open(args)
    r = _finding(env, args.id)
    if r is None:
        return 1
    until = env.now() + int(args.days) * 86400
    env.db.execute("UPDATE findings SET status='snoozed', snooze_until=?, reported=1, alerted=1 WHERE id=?", (until, r["id"]))
    print("Snoozed #%d for %d days." % (r["id"], args.days))
    status.write(env)
    return 0


def cmd_ignore(args):
    env = _open(args)
    now = env.now()
    expires = now + args.days * 86400 if args.days else None
    if args.title:
        text = args.title.strip()
        if len(text) < 8:
            print("An ignore pattern needs at least 8 characters, so it cannot swallow everything.")
            return 1
        env.db.execute("INSERT INTO ignores (check_id, pattern, reason, created, expires) VALUES (?,?,?,?,?)",
                       (args.check, text, clean(args.reason or "", 200), now, expires))
        print("Ignoring findings whose title contains %r%s." % (text, " from %s" % args.check if args.check else ""))
    else:
        if args.id is None:
            print("Give a finding id, or --title TEXT.")
            return 1
        r = _finding(env, args.id)
        if r is None:
            return 1
        env.db.execute("INSERT INTO ignores (check_id, fp, reason, created, expires) VALUES (?,?,?,?,?)",
                       (r["check_id"], r["fp"], clean(args.reason or r["title"], 200), now, expires))
        _close(env, r, "ignore")
        print("Ignoring #%d (%s)%s." % (r["id"], r["title"], " for %d days" % args.days if args.days else ""))
    status.write(env)
    return 0


def cmd_ignores(args):
    env = _open(args)
    rows = env.db.execute("SELECT * FROM ignores ORDER BY id").fetchall()
    if not rows:
        print("No ignore rules.")
    for r in rows:
        what = "title contains %r" % r["pattern"] if r["pattern"] else "one finding (%s)" % (r["reason"] or r["fp"])
        exp = " until %s" % time.strftime("%Y-%m-%d", time.localtime(r["expires"])) if r["expires"] else ""
        print("rule %d: %s%s%s, hidden %d times" % (r["id"], what, " from %s" % r["check_id"] if r["check_id"] else "", exp, r["hits"]))
    if args.remove:
        env.db.execute("DELETE FROM ignores WHERE id=?", (args.remove,))
        print("Removed rule %d." % args.remove)
    return 0


def cmd_checks(args):
    env = _open(args)
    for chk in sorted(registry.CHECKS.values(), key=lambda c: c.id):
        on = "on " if engine.enabled(env.cfg, chk) else "off"
        print("%s  %-34s %-7s %-9s %s" % (on, chk.id, chk.every, chk.tier, chk.title))
    for name, why in env.load_failures:
        print("FAILED TO LOAD  checks/%s.py: %s" % (name, why))
    return 0


def cmd_run(args):
    """Run one check and print what it would report. Nothing is saved."""
    env = _open(args)
    chk = registry.CHECKS.get(args.check)
    if chk is None:
        print("No check named %s. See `%s checks`." % (args.check, APP))
        return 1
    engine._note_boot(env)
    env.db.execute("SAVEPOINT dry")
    try:
        st, new_ids = engine.run_check(env, chk)
        row = env.db.execute("SELECT * FROM checks WHERE check_id=?", (chk.id,)).fetchone()
        print("%s: %s%s  (%.1fs)" % (chk.id, row["state"], ": " + row["reason"] if row["reason"] else "", row["duration"] or 0))
        rows = env.db.execute("SELECT * FROM findings WHERE check_id=? AND status='open' ORDER BY id", (chk.id,)).fetchall()
        for r in sorted(rows, key=lambda r: RANK[r["severity"]]):
            new = "new " if r["id"] in new_ids else "    "
            print("  %s%-6s %-9s %s" % (new, r["severity"], r["kind"], r["title"]))
            if args.verbose:
                if r["detail"]:
                    print("             %s" % r["detail"])
                for label, value in json.loads(r["evidence"]):
                    print("             %s: %s" % (label, value))
    finally:
        env.db.execute("ROLLBACK TO dry")
        env.db.execute("RELEASE dry")
    return 0


def cmd_inventory(args):
    """What the baselines hold: everything recorded as normal on this Mac."""
    env = _open(args)
    rows = env.db.execute("SELECT check_id, name, part, key, value FROM baseline WHERE active=1 "
                          "ORDER BY check_id, name, part, key").fetchall()
    last = None
    for r in rows:
        head = "%s / %s%s" % (r["check_id"], r["name"], " / " + r["part"] if r["part"] else "")
        if head != last:
            print("\n%s" % head)
            last = head
        print("  %s" % clean(r["key"], 160))
    print("\n%d items recorded as normal." % len(rows))
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog=APP, description="Scheduled watchers for one Mac and its accounts. "
                                "It reports; it never changes anything on its own.")
    p.add_argument("--home", help="state folder (default: ~/Library/Application Support/%s)" % APP)
    sub = p.add_subparsers(dest="cmd")
    s = sub.add_parser("tick", help="one scheduled run")
    s.add_argument("--trigger", default="manual")
    s.add_argument("--only", help="comma-separated check ids")
    s.add_argument("--daily", action="store_true", help="run the daily work now")
    s.add_argument("--weekly", action="store_true", help="run the weekly work now")
    s.set_defaults(fn=cmd_tick)
    sub.add_parser("status", help="open findings and each check's state").set_defaults(fn=cmd_status)
    s = sub.add_parser("show", help="one finding with its evidence and playbook")
    s.add_argument("id", type=int)
    s.set_defaults(fn=cmd_show)
    s = sub.add_parser("ack", help="you have seen it")
    s.add_argument("id", type=int)
    s.set_defaults(fn=cmd_ack)
    s = sub.add_parser("false-alarm", help="it was wrong; counts in the noise score")
    s.add_argument("id", type=int)
    s.set_defaults(fn=cmd_false_alarm)
    s = sub.add_parser("snooze", help="hide a finding for some days")
    s.add_argument("id", type=int)
    s.add_argument("days", type=int)
    s.set_defaults(fn=cmd_snooze)
    s = sub.add_parser("ignore", help="stop reporting a finding, or titles containing a text")
    s.add_argument("id", type=int, nargs="?")
    s.add_argument("--title")
    s.add_argument("--check")
    s.add_argument("--days", type=int)
    s.add_argument("--reason")
    s.set_defaults(fn=cmd_ignore)
    s = sub.add_parser("ignores", help="list ignore rules")
    s.add_argument("--remove", type=int)
    s.set_defaults(fn=cmd_ignores)
    sub.add_parser("checks", help="every check and whether it is on").set_defaults(fn=cmd_checks)
    s = sub.add_parser("run", help="run one check and print the result; saves nothing")
    s.add_argument("check")
    s.add_argument("-v", "--verbose", action="store_true")
    s.set_defaults(fn=cmd_run)
    sub.add_parser("inventory", help="everything recorded as normal").set_defaults(fn=cmd_inventory)
    engine.load_checks()
    _load_features()
    for name, (fn, helptext) in sorted(registry.COMMANDS.items()):
        s = sub.add_parser(name, help=helptext)
        s.add_argument("args", nargs=argparse.REMAINDER)
        s.set_defaults(fn=lambda a, fn=fn, name=name: fn(None if name in registry.NO_STATE else _open(a), a.args))
    args = p.parse_args(argv)
    if not getattr(args, "fn", None):
        p.print_help()
        return 0
    return args.fn(args) or 0


def _load_features():
    """Optional modules that add commands: containment, bait, lockdown, demo."""
    import importlib
    for name in ("contain", "bait", "lockdown", "demo", "doctor", "install"):
        try:
            importlib.import_module("lib." + name)
        except ImportError as e:
            # Only a module that is not there is optional. One that is there
            # and broken must say so.
            if getattr(e, "name", "") != "lib." + name:
                raise
