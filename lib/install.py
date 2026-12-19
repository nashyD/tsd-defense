"""`install` and `uninstall`.

Install copies the code into the state folder, writes one launchd job for the
current user, lets launchd make the first run (so permissions are probed from
where the job will really run), and records the installed files for the
self-check. The first run records what is on the Mac now, silently.
"""
import os
import re
import plistlib
import shutil
import sys
import time

from . import APP, LABEL, VERSION, state
from .paths import ENV_HOME, ROOT
from .registry import command

COPY = ("lib", "checks", "playbooks", "main.py", "README.md", "LICENSE", "config.example.json")
# Changes here start a run within seconds. The timer stays as the backstop.
WATCH = ("~/Library/LaunchAgents", "/Library/LaunchAgents", "/Library/LaunchDaemons",
         "~/.zshrc", "~/.zprofile", "~/.zshenv", "~/.bash_profile", "~/.ssh")
INTERVAL = 900
THROTTLE = 60
JOB_PATH = "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin"


def job_path(env):
    return env.home / "Library" / "LaunchAgents" / (LABEL + ".plist")


def job_plist(env, python, app):
    watch = []
    for p in WATCH:
        full = str(env.home / p[2:]) if p.startswith("~/") else p
        if os.path.exists(full):
            watch.append(full)
    job = {
        "Label": LABEL,
        "ProgramArguments": [python, "-I", str(app / "main.py"), "tick", "--trigger", "launchd"],
        "StartInterval": INTERVAL,
        "RunAtLoad": True,
        "WatchPaths": watch,
        "ThrottleInterval": THROTTLE,
        "ProcessType": "Background",
        "LowPriorityIO": True,
        "StandardOutPath": str(env.paths.logs / "launchd.log"),
        "StandardErrorPath": str(env.paths.logs / "launchd.log"),
    }
    # The checks call their tools by full path. This PATH is for what those
    # tools start themselves (gh starts git), system folders first.
    job["EnvironmentVariables"] = {"PATH": JOB_PATH}
    if not env.paths.default:
        job["EnvironmentVariables"][ENV_HOME] = str(env.paths.home)
    return job


def job_status(env):
    """(loaded, running, last exit code) as launchd reports the job. The code
    is None while the job has never exited."""
    c = env.run(["/bin/launchctl", "print", "%s/%s" % (_domain(), LABEL)], timeout=15)
    if not c.ok:
        return False, False, None
    state = re.search(r"^\s*state = (\S+)", c.out, re.M)
    code = re.search(r"last exit code = (\d+)", c.out)
    return True, bool(state and state.group(1) == "running"), int(code.group(1)) if code else None


def copy_code(source, app):
    """Copy the code to a fresh folder, then swap it in."""
    fresh = app.parent / (app.name + ".new")
    if fresh.exists():
        shutil.rmtree(str(fresh))
    fresh.mkdir(parents=True)
    skip = shutil.ignore_patterns("__pycache__", "*.pyc", ".DS_Store")
    for name in COPY:
        src = source / name
        if src.is_dir():
            shutil.copytree(str(src), str(fresh / name), ignore=skip)
        elif src.exists():
            shutil.copy2(str(src), str(fresh / name))
    old = app.parent / (app.name + ".old")
    if old.exists():
        shutil.rmtree(str(old))
    if app.exists():
        os.rename(str(app), str(old))
    os.rename(str(fresh), str(app))
    if old.exists():
        shutil.rmtree(str(old))


def _domain():
    return "gui/%d" % os.getuid()


@command("install", help="install or upgrade: copy the code, schedule the job, make the first run")
def install(env, args, wait=240, python=None, source=None):
    python = python or sys.executable
    source = source or ROOT
    app = env.paths.home / "app"
    errors = getattr(env, "config_errors", [])
    if errors:
        print("The config has errors. Fix them first:\n  " + "\n  ".join(errors))
        return 1
    if sys.version_info < (3, 9):
        print("Python 3.9 or newer is needed. This is %s." % sys.version.split()[0])
        return 1
    print("%s %s" % (APP, VERSION))
    if source.resolve() != app.resolve():
        copy_code(source, app)
        print("  code       %s" % app)
    launcher = env.paths.home / "bin" / APP
    launcher.parent.mkdir(parents=True, exist_ok=True)
    with open(str(launcher), "w") as f:
        # A state folder other than the default travels with the launcher,
        # so the command reads the same state the scheduled job writes.
        home = "" if env.paths.default else "export %s='%s'\n" % (ENV_HOME, env.paths.home)
        f.write("#!/bin/sh\n%sexec '%s' -I '%s' \"$@\"\n" % (home, python, app / "main.py"))
    os.chmod(str(launcher), 0o755)
    print("  command    %s" % launcher)

    path = job_path(env)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(str(path), "wb") as f:
        plistlib.dump(job_plist(env, python, app), f)
    env.run(["/bin/launchctl", "bootout", "%s/%s" % (_domain(), LABEL)], timeout=20)
    started = env.now()
    load = env.run(["/bin/launchctl", "bootstrap", _domain(), str(path)], timeout=20)
    if not load.ok:
        print("  launchd would not load the job: %s" % (load.err.strip() or "exit %s" % load.rc))
        return 1
    print("  schedule   every %d minutes, at login, and when launch items, shell profiles or SSH files change" % (INTERVAL // 60))
    print("  config     %s%s" % (env.paths.config, "" if env.paths.config.exists() else "  (not there yet: Mac checks with notifications)"))

    # Record the installed files before the first run, so that run already
    # compares against them.
    from checks import self_check
    state.kv_set(env.db, "self.code", "seal", self_check.manifest(app, env.home))

    # RunAtLoad starts the first run. Wait for it, so the report below shows
    # what the job can see from inside launchd, where it will always run.
    done = None
    deadline = time.time() + wait
    while time.time() < deadline:
        done = env.db.execute("SELECT id FROM runs WHERE finished IS NOT NULL AND started >= ?", (started,)).fetchone()
        if done:
            break
        time.sleep(2)
        loaded, running, code = job_status(env)
        if loaded and not running and code:
            print("\nlaunchd started the job and it stopped with exit code %d before finishing a run." % code)
            print("Its log is %s. Fix what it says, then run the installer again." % (env.paths.logs / "launchd.log"))
            return 1
    if not done:
        print("\nThe first run has not finished yet. In a few minutes:  %s doctor" % launcher)
        return 0
    rows = env.db.execute("SELECT check_id, state, reason FROM checks ORDER BY check_id").fetchall()
    blind = [r for r in rows if r["state"] in ("blind", "partial")]
    kept = env.db.execute("SELECT COUNT(*) FROM baseline WHERE active=1").fetchone()[0]
    print("\nFirst run done. %d checks ran, %d can see everything." % (len(rows), len(rows) - len(blind)))
    print("%d items are recorded as normal for this Mac:  %s inventory" % (kept, launcher))
    for r in blind:
        print("  %-28s %s: %s" % (r["check_id"], "partly blind" if r["state"] == "partial" else "blind", r["reason"]))
    if blind:
        print("Blind checks report nothing until fixed. `%s doctor` says how." % launcher)
    print("\nFrom now on it reports changes. It never changes anything on its own.")
    return 0


@command("uninstall", help="remove the job and the installed code; `uninstall purge` also removes state and config")
def uninstall(env, args):
    env.run(["/bin/launchctl", "bootout", "%s/%s" % (_domain(), LABEL)], timeout=20)
    path = job_path(env)
    if path.exists():
        os.remove(str(path))
    for name in ("app", "bin"):
        target = env.paths.home / name
        if target.exists():
            shutil.rmtree(str(target))
    print("Removed the launchd job and the installed code.")
    if "purge" in args:
        env.db.close()
        shutil.rmtree(str(env.paths.home), ignore_errors=True)
        if env.paths.default:
            shutil.rmtree(str(env.paths.logs), ignore_errors=True)
        print("Removed state, config and logs.")
    else:
        print("State and config are still in %s. `uninstall purge` removes them." % env.paths.home)
    return 0
