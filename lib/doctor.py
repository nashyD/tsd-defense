"""`doctor` checks the install itself: the schedule, the config, the tools
each tier needs, the secrets the config names, and which checks cannot see.
`seal` records the installed files for the self-check; the installer runs it.
"""
import os
import re
import sys
import time

from . import APP, LABEL, VERSION, deliver, engine, registry, state, util
from .registry import command

TOOLS = {
    "git": [("gitleaks", ["/opt/homebrew/bin/gitleaks", "/usr/local/bin/gitleaks"], "brew install gitleaks"),
            ("gh", ["/opt/homebrew/bin/gh", "/usr/local/bin/gh"], "brew install gh, then gh auth login")],
    "sites": [("dig", ["/usr/bin/dig"], "part of macOS"), ("openssl", ["/usr/bin/openssl"], "part of macOS")],
    "reader": [("claude", [os.path.expanduser("~/.local/bin/claude"), "/opt/homebrew/bin/claude", "/usr/local/bin/claude"],
                "install Claude Code and connect Gmail")],
}
HINTS = (
    ("Operation not permitted", "macOS privacy blocks this folder. It needs Full Disk Access for the program launchd runs."),
    ("PermissionError", "macOS privacy blocks this folder. It needs Full Disk Access for the program launchd runs."),
    ("not faked", ""),
    ("timed out", "The command took too long. If it repeats, raise the check's budget or switch the check off."),
    ("Missing", "A secret named in the config is not in the Keychain."),
    ("no network", "The Mac was offline, or the control URL in the config does not answer."),
)


def _secrets(cfg, found=None, path=""):
    """Every Keychain item name the config mentions."""
    found = [] if found is None else found
    if isinstance(cfg, dict):
        for k, v in cfg.items():
            if k.endswith("keychain_service") and isinstance(v, str) and v:
                found.append((path + k, v))
            else:
                _secrets(v, found, path + k + ".")
    elif isinstance(cfg, list):
        for i, v in enumerate(cfg):
            _secrets(v, found, "%s%d." % (path, i))
    return found


def _line(ok, text, fix=""):
    print("  %s  %s%s" % ("ok  " if ok else "FIX ", text, ("\n        " + fix) if fix and not ok else ""))
    return 0 if ok else 1


@command("doctor", help="check the install: schedule, config, tools, secrets, blind checks")
def doctor(env, args):
    bad = 0
    print("%s %s" % (APP, VERSION))
    print("\nInstall")
    bad += _line(sys.version_info >= (3, 9), "Python %s at %s" % (sys.version.split()[0], sys.executable), "needs Python 3.9 or newer")
    mode = os.stat(str(env.paths.home)).st_mode & 0o777
    bad += _line(mode == 0o700, "state folder %s is private" % env.paths.home, "chmod 700 '%s'" % env.paths.home)
    errors = getattr(env, "config_errors", [])
    bad += _line(not errors, "config %s" % ("is valid" if not errors else "has errors: " + "; ".join(errors)),
                 "fix %s" % env.paths.config)
    for name, why in getattr(env, "load_failures", []):
        bad += _line(False, "checks/%s.py failed to load: %s" % (name, why))

    print("\nSchedule")
    job = env.run(["/bin/launchctl", "print", "gui/%d/%s" % (os.getuid(), LABEL)], timeout=15)
    bad += _line(job.ok, "launchd job %s is %s" % (LABEL, "loaded" if job.ok else "not loaded"), "run the installer")
    code = re.search(r"last exit code = (\d+)", job.out) if job.ok else None
    if code and int(code.group(1)):
        bad += _line(False, "the job's last run stopped with exit code %s" % code.group(1),
                     "read %s" % (env.paths.logs / "launchd.log"))
    last = env.db.execute("SELECT finished FROM runs WHERE finished IS NOT NULL ORDER BY id DESC LIMIT 1").fetchone()
    if last:
        age = env.now() - last[0]
        bad += _line(age < 3600, "last run finished %s ago" % deliver._age(age), "the job is loaded but has not run; see the log in %s" % env.paths.logs)
    else:
        bad += _line(False, "no run has finished yet", "run `%s tick` once and look at the output" % APP)

    tiers = env.cfg.get("tiers", [])
    need = [(t, tool) for t in tiers for tool in TOOLS.get(t, [])]
    if need:
        print("\nTools")
        for tier, (name, places, fix) in need:
            where = next((p for p in places if os.path.exists(p)), None)
            bad += _line(bool(where), "%s (%s tier)" % (name, tier), fix)

    secrets = _secrets(env.cfg)
    if secrets:
        print("\nSecrets (Keychain)")
        for key, service in secrets:
            try:
                util.keychain(service, env.run)
                ok, why = True, ""
            except util.Missing:
                ok, why = False, "not in the Keychain: security add-generic-password -s '%s' -a \"$USER\" -w" % service
            except util.Blind as e:
                ok, why = False, "the Keychain did not answer (%s)" % e
            bad += _line(ok, "%s" % key, why)

    print("\nChecks")
    rows = dict((r["check_id"], r) for r in env.db.execute("SELECT * FROM checks"))
    on = [c for c in sorted(registry.CHECKS.values(), key=lambda c: c.id) if engine.enabled(env.cfg, c)]
    seeing = 0
    for chk in on:
        r = rows.get(chk.id)
        if r is None:
            continue
        if r["state"] in ("ok", "finding"):
            seeing += 1
            continue
        hint = next((h for needle, h in HINTS if needle in (r["reason"] or "")), "")
        bad += _line(False, "%s is %s: %s" % (chk.id, "partly blind" if r["state"] == "partial" else "blind", r["reason"]), hint)
    print("  ok    %d of %d checks can see%s" % (seeing, len(on), "" if rows else " (none has run yet)"))

    failing = env.db.execute("SELECT channel, COUNT(*) c, MAX(last_error) e FROM deliveries WHERE delivered_at IS NULL "
                             "AND gave_up=0 AND attempts>0 GROUP BY channel").fetchall()
    print("\nDelivery")
    if env.cfg["deliver"]["mode"] == "outbox":
        print("  ok    outbox mode: reports are written to %s and nothing is sent" % env.paths.outbox)
    for r in failing:
        bad += _line(False, "%d messages waiting on %s: %s" % (r["c"], r["channel"], r["e"]))
    if not failing:
        print("  ok    nothing is stuck")
    print("\n%s" % ("Everything checks out." if not bad else "%d thing%s to fix." % (bad, "" if bad == 1 else "s")))
    return 1 if bad else 0


@command("send-test", help="send one test message through every configured channel")
def send_test(env, args):
    stamp = time.strftime("%Y-%m-%d %H:%M", time.localtime(env.now()))
    deliver.enqueue(env, "test", "%s test message" % APP,
                    "This is a test sent at %s. If you can read it, this channel works.\n" % stamp, [])
    deliver.flush(env)
    rows = env.db.execute("SELECT channel, delivered_at, last_error FROM deliveries WHERE kind='test' ORDER BY id DESC LIMIT 6").fetchall()
    seen, bad = set(), 0
    for r in rows:
        if r["channel"] in seen:
            continue
        seen.add(r["channel"])
        ok = r["delivered_at"] is not None
        bad += 0 if ok else 1
        print("  %s  %s%s" % ("ok  " if ok else "FAIL", r["channel"], "" if ok else ": %s" % r["last_error"]))
    return 1 if bad else 0


@command("seal", help="record the installed files for the self-check (the installer runs this)")
def seal(env, args):
    engine.load_checks()
    from checks import self_check
    m = self_check.manifest(None, env.home)
    state.kv_set(env.db, "self.code", "seal", m)
    print("Recorded %d files." % len(m))
    return 0
