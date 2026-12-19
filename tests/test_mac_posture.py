"""Mac settings, disk, memory and panic reports. Every command answer here is
written by hand in the shape the real tool uses."""
import os
import unittest

from tests.helpers import FakeRun, make_env, open_findings

from lib import engine, registry
from lib.util import Cmd
import checks.mac_posture  # noqa: F401  (registers the checks)

FDESETUP = "/usr/bin/fdesetup status"
CSRUTIL = "/usr/bin/csrutil status"
SPCTL = "/usr/sbin/spctl --status"
FIREWALL = "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate"
SCREENLOCK = "/usr/sbin/sysadminctl -screenLock status"
SSHD = "/bin/launchctl print system/com.openssh.sshd"
STAMP = "2026-01-02 03:04:05.678 sysadminctl[4321:98765] "

HEALTHY = {
    FDESETUP: "FileVault is On.\n",
    CSRUTIL: "System Integrity Protection status: enabled.\n",
    SPCTL: "assessments enabled\n",
    FIREWALL: "Firewall is enabled. (State = 1)\n",
    SCREENLOCK: Cmd(0, "", STAMP + "screenLock delay is immediate\n"),
    SSHD: Cmd(113, "", 'Bad request.\nCould not find service "com.openssh.sshd" in domain for system\n'),
}
SSHD_ON = ("system/com.openssh.sshd = {\n\tactive count = 0\n\tpath = /System/Library/LaunchDaemons/ssh.plist\n"
           "\tstate = not running\n\tsockets = {\n\t\t\"Listeners\" = {\n\t\t\tactive = 1\n\t\t}\n\t}\n}\n")
# check id, command, the answer that means "wrong state", severity, title
WRONG = (
    ("mac.filevault", FDESETUP, Cmd(0, "FileVault is Off.\n"), "urgent", "FileVault is off"),
    ("mac.sip", CSRUTIL, Cmd(0, "System Integrity Protection status: disabled.\n"), "urgent",
     "System Integrity Protection is off"),
    ("mac.gatekeeper", SPCTL, Cmd(1, "assessments disabled\n"), "high", "Gatekeeper is off"),
    ("mac.firewall", FIREWALL, Cmd(0, "Firewall is disabled. (State = 0)\n"), "high", "The firewall is off"),
    ("mac.screen_lock", SCREENLOCK, Cmd(0, "", STAMP + "screenLock is off\n"), "high", "The screen lock is off"),
    ("mac.remote_login", SSHD, Cmd(0, SSHD_ON), "high", "Remote login is on"),
)


def state_of(env, check_id):
    return env.db.execute("SELECT state, reason FROM checks WHERE check_id=?", (check_id,)).fetchone()


class Settings(unittest.TestCase):
    def setUp(self):
        self.run = FakeRun(HEALTHY)
        self.env = make_env(run=self.run)

    def go(self, check_id):
        return engine.run_check(self.env, registry.CHECKS[check_id])[0]

    def test_everything_on_is_quiet(self):
        for check_id, _, _, _, _ in WRONG:
            self.assertEqual(self.go(check_id), "ok", check_id)
        self.assertEqual(open_findings(self.env), [])

    def test_wrong_state_is_a_condition_with_the_right_severity(self):
        for check_id, cmd, answer, severity, title in WRONG:
            self.run.table[cmd] = answer
            self.go(check_id)
            rows = open_findings(self.env, check_id)
            self.assertEqual([(r["severity"], r["kind"], r["title"]) for r in rows], [(severity, "condition", title)])
            self.assertEqual(state_of(self.env, check_id)["state"], "finding")

    def test_timeout_read_as_off(self):
        """Week one: fdesetup timed out, the watcher read the missing words as
        "off", and one urgent finding sat open for days."""
        for check_id, cmd, _, _, _ in WRONG:
            self.run.table[cmd] = Cmd(124, "", "timeout", True)
            self.assertEqual(self.go(check_id), "blind", check_id)
            self.assertIn("timed out", state_of(self.env, check_id)["reason"])
        self.assertEqual(self.env.db.execute("SELECT COUNT(*) FROM findings").fetchone()[0], 0)

    def test_a_blind_run_neither_opens_nor_clears_a_condition(self):
        self.run.table[FDESETUP] = Cmd(0, "FileVault is Off.\n")
        self.go("mac.filevault")
        self.run.table[FDESETUP] = Cmd(124, "", "timeout", True)
        self.go("mac.filevault")
        rows = self.env.db.execute("SELECT status FROM findings").fetchall()
        self.assertEqual([r["status"] for r in rows], ["open"])
        self.run.table[FDESETUP] = HEALTHY[FDESETUP]
        self.assertEqual(self.go("mac.filevault"), "ok")
        self.assertEqual(open_findings(self.env), [])

    def test_an_answer_without_the_expected_words_is_blind(self):
        odd = {FDESETUP: Cmd(1, "", "Error: unable to talk to the encryption service.\n"),
               CSRUTIL: Cmd(0, "csrutil: this tool has a new way of saying things\n"),
               SPCTL: Cmd(3, "", ""),
               FIREWALL: Cmd(0, "The Application Firewall is managed elsewhere.\n"),
               SCREENLOCK: Cmd(0, "", STAMP + "Usage: sysadminctl\n"),
               SSHD: Cmd(1, "", "Could not print the domain.\n")}
        for check_id, cmd, _, _, _ in WRONG:
            self.run.table[cmd] = odd[cmd]
            self.assertEqual(self.go(check_id), "blind", check_id)
        self.assertEqual(open_findings(self.env), [])

    def test_a_missing_tool_is_blind(self):
        self.env.run = FakeRun()
        for check_id, _, _, _, _ in WRONG:
            self.assertEqual(self.go(check_id), "blind", check_id)

    def test_screen_lock_answer_is_read_from_stderr(self):
        self.run.table[SCREENLOCK] = Cmd(0, "", STAMP + "screenLock delay is 300 seconds\n")
        self.assertEqual(self.go("mac.screen_lock"), "ok")
        self.assertEqual(open_findings(self.env), [])

    def test_sip_custom_configuration_is_partly_off(self):
        for word in ("unknown", "enabled"):
            self.run.table[CSRUTIL] = ("System Integrity Protection status: %s (Custom Configuration).\n\n"
                                       "Configuration:\n\tKext Signing: disabled\n\tFilesystem Protections: enabled\n" % word)
            self.go("mac.sip")
            row = open_findings(self.env)[0]
            self.assertEqual((row["severity"], row["title"]), ("urgent", "System Integrity Protection is partly off"), word)

    def test_filevault_on_while_decrypting_still_reads_as_on(self):
        self.run.table[FDESETUP] = "FileVault is On.\nDecryption in progress: Percent completed = 12\n"
        self.assertEqual(self.go("mac.filevault"), "ok")
        self.assertEqual(open_findings(self.env), [])

    def test_remote_login_exit_zero_without_the_service_is_blind(self):
        self.run.table[SSHD] = Cmd(0, "something else entirely\n")
        self.assertEqual(self.go("mac.remote_login"), "blind")

    def test_evidence_names_the_answer(self):
        self.run.table[FIREWALL] = Cmd(0, "Firewall is disabled. (State = 0)\n")
        self.go("mac.firewall")
        row = open_findings(self.env)[0]
        self.assertIn('["Answer", "Firewall is disabled. (State = 0)"]', row["evidence"])
        self.assertIn("socketfilterfw --getglobalstate", row["evidence"])


def df(free_kb, head="Available"):
    return ("Filesystem     1024-blocks      Used %s Capacity iused     ifree %%iused  Mounted on\n"
            "/dev/disk9s1s1   500000000 100000000  %d    20%%  400000 4000000000    0%%   /\n" % (head, free_kb))


GB = 1048576


class Disk(unittest.TestCase):
    def setUp(self):
        self.run = FakeRun({"/bin/df -k /": df(200 * GB)})
        self.env = make_env(run=self.run)
        self.check = registry.CHECKS["mac.disk"]

    def go(self, free_gb=None):
        if free_gb is not None:
            self.run.table["/bin/df -k /"] = df(int(free_gb * GB))
        return engine.run_check(self.env, self.check)[0]

    def found(self):
        return [(r["severity"], r["key"], r["title"]) for r in open_findings(self.env)]

    def test_plenty_of_room_is_quiet(self):
        self.assertEqual(self.go(), "ok")
        self.assertEqual(self.found(), [])

    def test_low_is_high_and_nearly_full_is_urgent_under_different_keys(self):
        self.go(31.9)
        self.assertEqual(self.found(), [("high", "low", "Disk low: 31 GB free")])
        self.go(9.2)
        self.assertEqual(self.found(), [("urgent", "urgent", "Disk nearly full: 9 GB free")])
        self.go(120)
        self.assertEqual(self.found(), [])

    def test_the_title_follows_the_number(self):
        self.go(30)
        self.go(22)
        self.assertEqual(self.found(), [("high", "low", "Disk low: 22 GB free")])

    def test_thresholds_come_from_config(self):
        self.env.cfg["mac"].update(disk_low_gb=20, disk_urgent_gb=5)
        self.go(30)
        self.assertEqual(self.found(), [])
        self.go(4)
        self.assertEqual([f[0] for f in self.found()], ["urgent"])

    def test_shape_drift_is_blind(self):
        self.run.table["/bin/df -k /"] = df(10 * GB, head="Avail")
        self.assertEqual(self.go(), "blind")
        self.run.table["/bin/df -k /"] = "Filesystem 1024-blocks Used Available Capacity Mounted on\n"
        self.assertEqual(self.go(), "blind")
        self.assertEqual(self.found(), [])

    def test_failure_and_timeout_are_blind(self):
        for answer in (Cmd(1, "", "df: /: no such thing"), Cmd(124, "", "timeout", True)):
            self.run.table["/bin/df -k /"] = answer
            self.assertEqual(self.go(), "blind")
        self.assertEqual(self.found(), [])


class Memory(unittest.TestCase):
    CMD = "/usr/sbin/sysctl -n kern.memorystatus_level"

    def setUp(self):
        self.run = FakeRun({self.CMD: "48\n"})
        self.env = make_env(run=self.run)
        self.check = registry.CHECKS["mac.memory"]

    def go(self, answer):
        self.run.table[self.CMD] = answer
        return engine.run_check(self.env, self.check)[0]

    def test_enough_memory_is_quiet(self):
        self.assertEqual(self.go("48\n"), "ok")
        self.assertEqual(open_findings(self.env), [])

    def test_low_memory_is_a_condition_that_clears(self):
        self.go("9\n")
        row = open_findings(self.env)[0]
        self.assertEqual((row["severity"], row["kind"], row["title"]), ("urgent", "condition", "Memory nearly exhausted: 9% free"))
        self.go("40\n")
        self.assertEqual(open_findings(self.env), [])

    def test_threshold_comes_from_config(self):
        self.env.cfg["mac"]["memory_low_percent"] = 5
        self.go("9\n")
        self.assertEqual(open_findings(self.env), [])

    def test_an_answer_that_is_not_a_level_is_blind(self):
        for answer in ("", "sysctl: unknown oid\n", "250\n", Cmd(1, "", "nope"), Cmd(124, "", "timeout", True)):
            self.assertEqual(self.go(answer), "blind", repr(answer))
        self.assertEqual(open_findings(self.env), [])


class Panics(unittest.TestCase):
    def setUp(self):
        self.env = make_env()
        self.folder = self.env.root / "Library" / "Logs" / "DiagnosticReports"
        os.makedirs(str(self.folder))
        self.report("panic-full-2026-01-02-030405.0001.panic")
        self.report("ExampleApp-2026-01-02-030405.ips")
        self.check = registry.CHECKS["mac.panics"]
        engine.run_check(self.env, self.check)

    def report(self, name):
        with open(str(self.folder / name), "w") as f:
            f.write("{}\n")

    def test_reports_already_there_are_recorded_silently(self):
        self.assertEqual(open_findings(self.env), [])

    def test_a_new_panic_report_is_a_high_event_told_once(self):
        self.report("panic-full-2026-02-03-040506.0002.panic")
        engine.run_check(self.env, self.check)
        engine.run_check(self.env, self.check)
        rows = self.env.db.execute("SELECT severity, kind, title FROM findings").fetchall()
        self.assertEqual([tuple(r) for r in rows],
                         [("high", "event", "New kernel panic report: panic-full-2026-02-03-040506.0002.panic")])

    def test_other_crash_reports_and_cleanups_raise_nothing(self):
        self.report("ExampleApp-2026-02-03-040506.ips")
        os.remove(str(self.folder / "panic-full-2026-01-02-030405.0001.panic"))
        for _ in range(3):
            engine.run_check(self.env, self.check)
        self.assertEqual(self.env.db.execute("SELECT COUNT(*) FROM findings").fetchone()[0], 0)

    @unittest.skipIf(os.getuid() == 0, "root can read any folder")
    def test_unreadable_folder_is_blind(self):
        self.report("panic-full-2026-02-03-040506.0002.panic")
        os.chmod(str(self.folder), 0)
        try:
            st, _ = engine.run_check(self.env, self.check)
        finally:
            os.chmod(str(self.folder), 0o700)
        self.assertEqual(st, "blind")
        engine.run_check(self.env, self.check)
        self.assertEqual(len(open_findings(self.env)), 1, "the report that arrived while blind is still found")


if __name__ == "__main__":
    unittest.main()
