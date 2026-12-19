"""Commands the owner runs by hand: quarantine, restore, bait, lockdown, doctor."""
import contextlib
import io
import json
import os
import plistlib
import unittest

from tests.helpers import FakeRun, make_env, open_findings, run_fn

from lib import bait, contain, doctor, engine, lockdown, registry, state
from lib.registry import Finding
from lib.util import Cmd
import checks.bait  # noqa: F401
import checks.mac_launch  # noqa: F401
import checks.self_check as self_check

LAUNCH = registry.CHECKS["mac.launch_items"]


def quiet(fn, *a, **kw):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = fn(*a, **kw)
    return rc, buf.getvalue()


def agent(env, name="com.example.updater.plist", folder=None):
    base = folder or (env.home / "Library/LaunchAgents")
    os.makedirs(str(base), exist_ok=True)
    with open(str(base / name), "wb") as f:
        plistlib.dump({"Label": name[:-6], "ProgramArguments": ["/tmp/example-updater"], "RunAtLoad": True}, f)
    return base / name


class Quarantine(unittest.TestCase):
    def setUp(self):
        self.run = FakeRun({"/usr/bin/codesign": Cmd(1), "/usr/bin/mdls": Cmd(0, "(null)"), "/bin/launchctl": ""})
        self.env = make_env(run=self.run)
        os.makedirs(str(self.env.home / "Library/LaunchAgents"))
        engine.run_check(self.env, LAUNCH)
        self.plist = agent(self.env)
        engine.run_check(self.env, LAUNCH)
        self.fid = open_findings(self.env)[0]["id"]

    def test_nothing_happens_without_a_typed_yes(self):
        rc, out = quiet(contain.quarantine, self.env, [str(self.fid)], ask=lambda prompt: "y")
        self.assertEqual(rc, 1)
        self.assertIn("Nothing was changed", out)
        self.assertTrue(self.plist.exists())
        self.assertFalse([c for c in self.run.calls if c[0] == "/bin/launchctl"])

    def test_quarantine_moves_the_plist_and_restore_puts_it_back(self):
        before = self.plist.read_bytes()
        rc, out = quiet(contain.quarantine, self.env, [str(self.fid), "yes"])
        self.assertEqual(rc, 0, out)
        self.assertFalse(self.plist.exists())
        held = self.env.paths.quarantine / ("%d-com.example.updater.plist" % self.fid)
        self.assertEqual((held / "com.example.updater.plist").read_bytes(), before)
        boot = [c for c in self.run.calls if c[:2] == ["/bin/launchctl", "bootout"]]
        self.assertEqual(boot[0][2], "gui/%d/com.example.updater" % os.getuid())
        self.assertEqual(self.env.db.execute("SELECT action FROM actions").fetchone()[0], "quarantine")

        rc, out = quiet(contain.restore, self.env, [str(self.fid), "yes"])
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.plist.read_bytes(), before)
        self.assertFalse(held.exists())
        self.assertTrue([c for c in self.run.calls if c[:2] == ["/bin/launchctl", "bootstrap"]])
        self.assertEqual([r[0] for r in self.env.db.execute("SELECT action FROM actions ORDER BY id")], ["quarantine", "restore"])

    def test_restore_never_overwrites(self):
        quiet(contain.quarantine, self.env, [str(self.fid), "yes"])
        self.plist.write_text("something new arrived here")
        rc, out = quiet(contain.restore, self.env, [str(self.fid), "yes"])
        self.assertEqual(rc, 1)
        self.assertEqual(self.plist.read_text(), "something new arrived here")

    def test_restore_refuses_a_file_that_changed_in_quarantine(self):
        quiet(contain.quarantine, self.env, [str(self.fid), "yes"])
        held = self.env.paths.quarantine / ("%d-com.example.updater.plist" % self.fid) / "com.example.updater.plist"
        held.write_text("edited while held")
        rc, out = quiet(contain.restore, self.env, [str(self.fid), "yes"])
        self.assertEqual(rc, 1)
        self.assertFalse(self.plist.exists())

    def test_system_items_print_commands_and_run_nothing(self):
        daemons = self.env.root / "Library/LaunchDaemons"
        os.makedirs(str(daemons))
        engine.run_check(self.env, LAUNCH)
        path = agent(self.env, "com.example.daemon.plist", daemons)
        engine.run_check(self.env, LAUNCH)
        fid = [r["id"] for r in self.env.db.execute("SELECT id, title FROM findings") if "daemon" in r["title"]][0]
        calls = len(self.run.calls)
        rc, out = quiet(contain.quarantine, self.env, [str(fid), "yes"])
        self.assertEqual(rc, 0)
        self.assertIn("sudo launchctl bootout system/com.example.daemon", out)
        self.assertTrue(path.exists())
        self.assertEqual(len(self.run.calls), calls)

    def test_other_findings_are_refused(self):
        run_fn(self.env, lambda ctx: [Finding("x", "high", "Some other finding")], id="t.other")
        fid = self.env.db.execute("SELECT id FROM findings WHERE check_id='t.other'").fetchone()[0]
        rc, out = quiet(contain.quarantine, self.env, [str(fid), "yes"])
        self.assertEqual(rc, 1)
        self.assertIn("only handles launch agents", out)

    def test_the_scheduled_run_never_imports_containment(self):
        from pathlib import Path
        import lib.deliver
        import lib.engine
        for module in (lib.engine, lib.deliver):
            self.assertNotIn("contain", Path(module.__file__).read_text())


class Bait(unittest.TestCase):
    def setUp(self):
        self.env = make_env()
        self.token = os.path.join(self.env.tmp, "token.txt")
        with open(self.token, "w") as f:
            f.write("[default]\naws_access_key_id = EXAMPLEKEY\n")

    def test_plant_refuses_an_existing_file(self):
        real = self.env.home / ".aws/credentials"
        os.makedirs(str(real.parent))
        real.write_text("a real credential")
        rc, out = quiet(bait.bait, self.env, ["plant", "~/.aws/credentials", self.token])
        self.assertEqual(rc, 1)
        self.assertEqual(real.read_text(), "a real credential")
        self.assertFalse(self.env.paths.config.exists())

    def test_plant_writes_a_private_file_and_the_config(self):
        rc, out = quiet(bait.bait, self.env, ["plant", "~/.aws/credentials", self.token])
        self.assertEqual(rc, 0, out)
        dest = self.env.home / ".aws/credentials"
        self.assertEqual(oct(os.stat(str(dest)).st_mode & 0o777), "0o600")
        self.assertEqual(json.loads(self.env.paths.config.read_text())["bait"]["paths"], ["~/.aws/credentials"])

    def test_plant_keeps_the_rest_of_the_config(self):
        with open(str(self.env.paths.config), "w") as f:
            json.dump({"tiers": ["mac", "sites"], "bait": {"paths": ["~/.env"]}}, f)
        quiet(bait.bait, self.env, ["plant", "~/.kube/config", self.token])
        cfg = json.loads(self.env.paths.config.read_text())
        self.assertEqual(cfg["tiers"], ["mac", "sites"])
        self.assertEqual(cfg["bait"]["paths"], ["~/.env", "~/.kube/config"])

    def test_decoys_are_checked(self):
        chk = registry.CHECKS["bait.decoys"]
        self.assertEqual(engine.run_check(self.env, chk), ("ok", []))
        self.env.cfg["bait"] = {"paths": ["~/.aws/credentials"], "canary_senders": []}
        quiet(bait.bait, self.env, ["plant", "~/.aws/credentials", self.token])
        engine.run_check(self.env, chk)
        self.assertEqual(open_findings(self.env), [])
        (self.env.home / ".aws/credentials").write_text("tampered")
        engine.run_check(self.env, chk)
        self.assertEqual([r["title"] for r in open_findings(self.env)], ["A decoy file was changed: ~/.aws/credentials"])
        os.remove(str(self.env.home / ".aws/credentials"))
        engine.run_check(self.env, chk)
        self.assertIn("A decoy file is missing: ~/.aws/credentials", [r["title"] for r in open_findings(self.env)])

    def test_suggest_lists_only_free_spots(self):
        (self.env.home / ".env").write_text("REAL=1")
        rc, out = quiet(bait.bait, self.env, ["suggest"])
        self.assertIn("~/.aws/credentials", out)
        self.assertNotIn("~/.env ", out)


class Lockdown(unittest.TestCase):
    def test_lists_what_is_on_this_mac_and_skips_decoys(self):
        env = make_env()
        for p in (".npmrc", ".aws/credentials", ".ssh/id_ed25519", ".ssh/id_ed25519.pub"):
            os.makedirs(str((env.home / p).parent), exist_ok=True)
            (env.home / p).write_text("x")
        env.cfg["bait"] = {"paths": ["~/.aws/credentials"]}
        text = lockdown.render(env)
        self.assertIn("NPM", text)
        self.assertNotIn("\n4. AWS", text)
        self.assertIn("Decoy files are left out", text)
        self.assertIn("SSH private keys on this Mac: id_ed25519\n", text)
        self.assertLess(text.index("1. EMAIL"), text.index("NPM"))

    def test_it_runs_nothing(self):
        run = FakeRun()
        env = make_env(run=run)
        lockdown.render(env)
        self.assertEqual(run.calls, [])


class SelfCheck(unittest.TestCase):
    def test_changed_files_are_urgent_until_resealed(self):
        env = make_env()
        code = os.path.join(env.tmp, "code")
        os.makedirs(os.path.join(code, "lib"))
        with open(os.path.join(code, "lib", "a.py"), "w") as f:
            f.write("x = 1\n")
        env.code_root = code
        chk = registry.CHECKS["self.code"]
        self.assertEqual(engine.run_check(env, chk), ("ok", []), "not installed: nothing to compare")
        state.kv_set(env.db, "self.code", "seal", self_check.manifest(code, env.home))
        engine.run_check(env, chk)
        self.assertEqual(open_findings(env), [])
        with open(os.path.join(code, "lib", "a.py"), "w") as f:
            f.write("x = 2\n")
        with open(os.path.join(code, "lib", "new.py"), "w") as f:
            f.write("")
        engine.run_check(env, chk)
        row = open_findings(env)[0]
        self.assertEqual(row["severity"], "urgent")
        self.assertIn("lib/a.py", row["evidence"])
        self.assertIn("lib/new.py", row["evidence"])
        state.kv_set(env.db, "self.code", "seal", self_check.manifest(code, env.home))
        engine.run_check(env, chk)
        self.assertEqual(open_findings(env), [])


class Doctor(unittest.TestCase):
    def test_reports_what_needs_fixing(self):
        run = FakeRun({"/bin/launchctl print": Cmd(113), ("/usr/bin/security", "find-generic-password", "-s", "mail-key"): Cmd(44)})
        env = make_env({"deliver": {"email": {"enabled": True, "keychain_service": "mail-key"}}}, run=run)
        env.config_errors, env.load_failures = [], []
        run_fn(env, lambda ctx: (_ for _ in ()).throw(engine.Blind("cannot list Extensions (PermissionError)")), id="mac.launch_items")
        rc, out = quiet(doctor.doctor, env, [])
        self.assertEqual(rc, 1)
        self.assertIn("not loaded", out)
        self.assertIn("deliver.email.keychain_service", out)
        self.assertIn("Full Disk Access", out)

    def test_send_test_reports_each_channel(self):
        env = make_env({"deliver": {"mode": "outbox"}})
        rc, out = quiet(doctor.send_test, env, [])
        self.assertEqual(rc, 0, out)
        self.assertIn("outbox", out)


if __name__ == "__main__":
    unittest.main()


class JobStatus(unittest.TestCase):
    PRINT = ("gui/501/local.tsd-defense = {\n\tactive count = 0\n\tpath = /Users/example/Library/LaunchAgents/x.plist\n"
             "\tstate = not running\n\truns = 2\n\tlast exit code = 78: EX_CONFIG\n}\n")

    def status(self, out, rc=0):
        from lib import install
        env = make_env(run=FakeRun({"/bin/launchctl print": Cmd(rc, out)}))
        return install.job_status(env)

    def test_a_job_that_launchd_refused_is_seen(self):
        self.assertEqual(self.status(self.PRINT), (True, False, 78))

    def test_running_and_never_exited(self):
        out = self.PRINT.replace("not running", "running").replace("78: EX_CONFIG", "(never exited)")
        self.assertEqual(self.status(out), (True, True, None))

    def test_not_loaded(self):
        self.assertEqual(self.status("", rc=113), (False, False, None))


class NoStrayState(unittest.TestCase):
    def test_demo_does_not_create_the_state_folder(self):
        """Seen on the real Mac: running the demo left an empty state folder
        in the default place. A command that only writes elsewhere opens nothing."""
        import tempfile
        from lib import cli
        from lib.paths import ENV_HOME
        with tempfile.TemporaryDirectory() as tmp:
            home, out = os.path.join(tmp, "home"), os.path.join(tmp, "out")
            old = os.environ.get(ENV_HOME)
            os.environ[ENV_HOME] = home
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    cli.main(["demo", out])
            finally:
                if old is None:
                    del os.environ[ENV_HOME]
                else:
                    os.environ[ENV_HOME] = old
            self.assertTrue(os.path.exists(os.path.join(out, "status.html")))
            self.assertFalse(os.path.exists(home), "the state folder was created")


class RelativeHome(unittest.TestCase):
    def test_a_relative_home_becomes_absolute(self):
        """Seen on the first real install: a relative --home put relative paths
        in the launchd job, and launchd refused to start it (exit 78)."""
        from lib.paths import Paths
        paths = Paths("../some-home")
        for p in (paths.home, paths.logs, paths.config, paths.db, paths.outbox):
            self.assertTrue(p.is_absolute(), p)
        self.assertNotIn("..", paths.home.parts)


class Install(unittest.TestCase):
    def setUp(self):
        from lib import install
        self.install = install
        self.run = FakeRun({"/bin/launchctl": ""})
        self.env = make_env(run=self.run)
        self.env.config_errors = []
        self.source = self.env.paths.home.parent / "source"
        for rel, text in (("main.py", "print('x')\n"), ("lib/__init__.py", ""), ("checks/a.py", "A = 1\n"),
                          ("checks/__pycache__/a.pyc", "junk"), ("playbooks/a.md", "# a\n"), ("tests/t.py", "")):
            (self.source / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.source / rel).write_text(text)

    def go(self):
        return quiet(self.install.install, self.env, [], wait=0, python="/usr/bin/python3", source=self.source)

    def test_install_copies_code_writes_the_job_and_seals(self):
        rc, out = self.go()
        self.assertEqual(rc, 0, out)
        app = self.env.paths.home / "app"
        self.assertTrue((app / "checks" / "a.py").exists())
        self.assertFalse((app / "tests").exists(), "tests are not installed")
        self.assertFalse((app / "checks" / "__pycache__").exists())
        with open(str(self.install.job_path(self.env)), "rb") as f:
            job = plistlib.load(f)
        self.assertEqual(job["ProgramArguments"], ["/usr/bin/python3", "-I", str(app / "main.py"), "tick", "--trigger", "launchd"])
        self.assertEqual((job["StartInterval"], job["ThrottleInterval"], job["RunAtLoad"]), (900, 60, True))
        self.assertIn(self.install.ENV_HOME, job["EnvironmentVariables"])
        self.assertTrue(job["EnvironmentVariables"]["PATH"].startswith("/usr/bin:/bin:"), "system folders come first")
        launcher = (self.env.paths.home / "bin" / "tsd-defense").read_text()
        self.assertIn("export %s='%s'" % (self.install.ENV_HOME, self.env.paths.home), launcher,
                      "the command reads the same state the job writes")
        verbs = [c[1] for c in self.run.calls if c[0] == "/bin/launchctl"]
        self.assertEqual(verbs, ["bootout", "bootstrap"])
        seal = state.kv_get(self.env.db, "self.code", "seal")
        self.assertIn("checks/a.py", seal)
        self.assertIn("(launchd job)", seal)

    def test_upgrade_replaces_code_and_keeps_state(self):
        self.go()
        state.kv_set(self.env.db, "t", "kept", 1)
        (self.source / "checks" / "a.py").write_text("A = 2\n")
        (self.source / "checks" / "gone.py").write_text("")
        self.go()
        os.remove(str(self.source / "checks" / "gone.py"))
        self.go()
        app = self.env.paths.home / "app"
        self.assertEqual((app / "checks" / "a.py").read_text(), "A = 2\n")
        self.assertFalse((app / "checks" / "gone.py").exists(), "files removed from the source are removed from the install")
        self.assertEqual(state.kv_get(self.env.db, "t", "kept"), 1)

    def test_a_bad_config_stops_the_install(self):
        self.env.config_errors = ["unknown key delivr"]
        rc, out = self.go()
        self.assertEqual(rc, 1)
        self.assertFalse((self.env.paths.home / "app").exists())

    def test_uninstall_keeps_state_unless_purged(self):
        self.go()
        rc, out = quiet(self.install.uninstall, self.env, [])
        self.assertFalse(self.install.job_path(self.env).exists())
        self.assertFalse((self.env.paths.home / "app").exists())
        self.assertTrue(self.env.paths.home.exists())
