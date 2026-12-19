"""Persistence beyond launch items. Every fixture is written by hand with
invented data; no command in here runs for real."""
import os
import plistlib
import unittest

from tests.helpers import FakeRun, make_env, open_findings, write

from lib import engine, registry
from lib.util import Cmd
import checks.mac_persistence  # noqa: F401  (registers the checks)

TIMEOUT = Cmd(124, "", "timeout", True)
EXAMPLE = ("TEAM000001", "Example Software", True)


def codesign(signers):
    """Fake codesign. signers maps a path to 'apple', 'unsigned', 'timeout' or
    (team, name, notarized). A path that is not listed is unsigned."""
    def answer(cmd):
        who = signers.get(cmd[-1], "unsigned")
        if who == "timeout":
            return TIMEOUT
        if cmd[1] == "-dv":
            if who == "apple":
                return Cmd(0, "", "Identifier=com.apple.fake\n")
            if who == "unsigned":
                return Cmd(1, "", "not signed")
            return Cmd(0, "", "Identifier=com.example.app\nAuthority=Developer ID Application: %s (%s)\n"
                              "TeamIdentifier=%s\n" % (who[1], who[0], who[0]))
        req = cmd[2]
        if who == "unsigned":
            return Cmd(1)
        if who == "apple":
            return Cmd(0 if req == "-R=anchor apple" else 3)
        if req == "-R=anchor apple":
            return Cmd(3)
        if req == "-R=anchor apple generic":
            return Cmd(0)
        return Cmd(0 if who[2] else 3)
    return answer


def stored(env):
    """Everything a run wrote that could reach a report or the inventory."""
    rows = env.db.execute("SELECT title, detail, evidence, grp, key FROM findings").fetchall()
    rows += env.db.execute("SELECT key, value FROM baseline").fetchall()
    return " ".join(str(cell) for row in rows for cell in row)


class Base(unittest.TestCase):
    CHECK = ""
    OVERRIDES = None

    def setUp(self):
        self.signers = {}
        self.cmds = FakeRun({"/usr/bin/codesign": codesign(self.signers), "/usr/bin/mdls": Cmd(0, "(null)")})
        self.env = make_env(self.OVERRIDES, run=self.cmds)

    def go(self):
        """One run, the way the scheduler does it. Returns the recorded state."""
        self.env.cache.clear()  # a real run starts with an empty cache
        engine.run_check(self.env, registry.CHECKS[self.CHECK])
        row = self.env.db.execute("SELECT state, reason FROM checks WHERE check_id=?", (self.CHECK,)).fetchone()
        self.reason = row["reason"]
        return row["state"]

    def found(self):
        return sorted((r["severity"], r["title"]) for r in open_findings(self.env, self.CHECK))

    def only(self):
        rows = open_findings(self.env, self.CHECK)
        self.assertEqual(len(rows), 1, [r["title"] for r in rows])
        return rows[0]

    def home(self, rel, text="x\n", mode=None):
        return write(self.env.home / rel, text, mode)

    def root(self, rel, text="x\n", mode=None):
        return write(self.env.root / rel.lstrip("/"), text, mode)

    def folder(self, base, rel):
        path = base / rel.lstrip("/")
        os.makedirs(str(path), exist_ok=True)
        return path


# ---------------------------------------------------------------- login items

def items(*rows):
    """What the AppleScript prints: a count line, then name and path per item."""
    return "\n".join(["login items\t%d" % len(rows)] + ["%s\t%s" % r for r in rows]) + "\n"


NOTES = ("Example Notes", "/Applications/Example Notes.app")


class LoginItems(Base):
    CHECK = "mac.login_items"

    def setUp(self):
        super().setUp()
        self.cmds.table["/usr/bin/osascript"] = items(NOTES)
        self.go()

    def test_first_run_is_silent(self):
        self.assertEqual(self.found(), [])

    def test_new_unsigned_item_is_urgent(self):
        self.cmds.table["/usr/bin/osascript"] = items(NOTES, ("Helper", "/Users/Shared/helper.app"))
        self.assertEqual(self.go(), "finding")
        row = self.only()
        self.assertEqual((row["severity"], row["title"]), ("urgent", "New login item: Helper"))
        self.assertIn('["Signed by", "unsigned"]', row["evidence"])

    def test_new_notarized_app_in_applications_is_high(self):
        self.signers["/Applications/Example Sync.app"] = EXAMPLE
        self.cmds.table["/usr/bin/osascript"] = items(NOTES, ("Example Sync", "/Applications/Example Sync.app"))
        self.go()
        row = self.only()
        self.assertEqual(row["severity"], "high")
        self.assertIn('"signer": "TEAM000001"', row["grp"])

    def test_item_without_a_path_is_high(self):
        self.cmds.table["/usr/bin/osascript"] = items(NOTES, ("Ghost", ""))
        self.go()
        self.assertEqual(self.found(), [("high", "New login item: Ghost")])

    def test_a_comma_in_a_name_is_still_one_item(self):
        """The first build split the list on commas."""
        self.cmds.table["/usr/bin/osascript"] = items(NOTES, ("Sync, Backup and More", "/Applications/Example Sync.app"))
        self.go()
        self.assertEqual([t for _, t in self.found()], ["New login item: Sync, Backup and More"])

    def test_denied_is_blind_and_keeps_the_baseline(self):
        self.cmds.table["/usr/bin/osascript"] = Cmd(1, "", "execution error: Not authorized to send Apple events to "
                                                           "System Events. (-1743)")
        self.assertEqual(self.go(), "blind")
        self.assertIn("not allowed", self.reason)
        self.cmds.table["/usr/bin/osascript"] = items(NOTES)
        self.assertEqual(self.go(), "ok")
        self.assertEqual(self.found(), [])

    def test_timeout_is_blind(self):
        self.cmds.table["/usr/bin/osascript"] = TIMEOUT
        self.assertEqual(self.go(), "blind")
        self.assertIn("in time", self.reason)

    def test_answer_without_the_count_line_is_blind(self):
        for answer in ("Example Notes, Helper\n", "", items(NOTES) + "Extra\t/Applications/Extra.app\n"):
            self.cmds.table["/usr/bin/osascript"] = answer
            self.assertEqual(self.go(), "blind", repr(answer))
        self.assertEqual(self.found(), [])

    def test_removal_is_a_note_after_two_runs(self):
        self.cmds.table["/usr/bin/osascript"] = items()
        self.go()
        self.assertEqual(self.found(), [])
        self.go()
        self.assertEqual(self.found(), [("note", "Login item removed: Example Notes.app")])


# ----------------------------------------------------------------- login hook

OLD_UNSET = Cmd(1, "", "The domain/default pair of (com.apple.loginwindow, LoginHook) does not exist\n")
NEW_UNSET = Cmd(1, "", "Error: Could not find key 'LoginHook' in domain 'com.apple.loginwindow'.\n")
NO_DOMAIN = Cmd(1, "", "Error: Domain 'com.apple.loginwindow' not found.\n")
USER_HOOK = ("/usr/bin/defaults", "read", "com.apple.loginwindow", "LoginHook")


class LoginHook(Base):
    CHECK = "mac.login_hook"

    def test_no_hook_is_ok_in_every_wording(self):
        for answer in (OLD_UNSET, NEW_UNSET, NO_DOMAIN):
            self.cmds.table["/usr/bin/defaults read"] = answer
            self.assertEqual(self.go(), "ok")
        self.assertEqual(self.found(), [])
        self.assertEqual(len([c for c in self.cmds.calls if c[0] == "/usr/bin/defaults"]), 12)

    def test_a_hook_is_an_urgent_condition_until_it_is_gone(self):
        self.cmds.table["/usr/bin/defaults read"] = NEW_UNSET
        self.cmds.table[USER_HOOK] = "/Users/Shared/.hook.sh\n"
        self.go()
        self.go()
        row = self.only()
        self.assertEqual((row["severity"], row["kind"]), ("urgent", "condition"))
        self.assertEqual(row["title"], "A login hook is set for your account: .hook.sh")
        self.assertIn("/Users/Shared/.hook.sh", row["evidence"])
        del self.cmds.table[USER_HOOK]
        self.assertEqual(self.go(), "ok")
        self.assertEqual(self.found(), [])

    def test_a_system_wide_logout_hook_is_seen_too(self):
        self.cmds.table["/usr/bin/defaults read"] = OLD_UNSET
        self.cmds.table[("/usr/bin/defaults", "read", "/Library/Preferences/com.apple.loginwindow", "LogoutHook")] = "/opt/x\n"
        self.go()
        self.assertEqual(self.found(), [("urgent", "A logout hook is set for this Mac: x")])

    def test_timeout_is_blind(self):
        """Week one: a timeout was read as "off"."""
        self.cmds.table["/usr/bin/defaults read"] = TIMEOUT
        self.assertEqual(self.go(), "blind")

    def test_any_other_failure_is_blind(self):
        for answer in (Cmd(1, "", "defaults: something else went wrong\n"), Cmd(3, "", ""), Cmd(0, "\n")):
            self.cmds.table["/usr/bin/defaults read"] = answer
            self.assertEqual(self.go(), "blind")

    def test_blind_does_not_clear_an_open_hook(self):
        self.cmds.table["/usr/bin/defaults read"] = NEW_UNSET
        self.cmds.table[USER_HOOK] = "/Users/Shared/.hook.sh\n"
        self.go()
        self.cmds.table[USER_HOOK] = TIMEOUT
        self.assertEqual(self.go(), "blind")
        self.assertEqual(len(self.found()), 1)


# ------------------------------------------------- apps set to reopen at login

class ReopenHelpers(object):
    CHECK = "mac.reopen_apps"

    def reopen(self, *paths, **kw):
        base = self.folder(self.env.home, "Library/Preferences/ByHost")
        value = kw.get("value", [{"BundleID": "com.example.app", "Path": p, "Hide": False, "BackgroundState": 2}
                                 for p in paths])
        with open(str(base / "com.apple.loginwindow.00000000-0000-0000-0000-000000000000.plist"), "wb") as f:
            plistlib.dump({"TALAppsToRelaunchAtLogin": value}, f)

    def app(self, path, signer=EXAMPLE):
        self.folder(self.env.root, path)
        self.signers[path] = signer
        return path


class ReopenApps(ReopenHelpers, Base):
    def test_no_list_at_all_is_ok(self):
        self.assertEqual(self.go(), "ok")

    def test_the_daily_churn_is_silent(self):
        """The list is whatever was open at the last logout."""
        # The system apps exist and would fail a signature check, so this also
        # proves they are never put through one.
        self.reopen(self.app("/Applications/Example Notes.app"), self.app("/System/Applications/Mail.app", "unsigned"))
        self.assertEqual(self.go(), "ok")
        self.reopen(self.app("/Applications/Example Sync.app"), self.app("/System/Library/CoreServices/Finder.app", "unsigned"),
                    self.app("/Applications/Example Notes.app"))
        self.assertEqual(self.go(), "ok")
        self.assertEqual(self.found(), [])
        self.assertFalse([c for c in self.cmds.calls if "/System/" in c[-1]], "system apps need no signature check")

    def test_signers_are_remembered_between_runs(self):
        self.reopen(self.app("/Applications/Example Notes.app"))
        self.go()
        before = len(self.cmds.calls)
        self.go()
        self.assertEqual(len(self.cmds.calls), before)

    def test_app_outside_the_applications_folders_is_a_high_condition(self):
        self.reopen(self.app("/Applications/Example Notes.app"), "/Users/Shared/Example Tool.app")
        self.assertEqual(self.go(), "finding")
        row = self.only()
        self.assertEqual((row["severity"], row["kind"]), ("high", "condition"))
        self.assertEqual(row["title"], "An app outside the Applications folders will reopen at login: Example Tool.app")
        self.reopen("/Applications/Example Notes.app")
        self.assertEqual(self.go(), "ok")

    def test_unsigned_app_in_applications_is_high(self):
        self.reopen(self.app("/Applications/Example Notes.app", "unsigned"))
        self.go()
        self.assertEqual(self.found(), [("high", "An unsigned app will reopen at login: Example Notes.app")])

    def test_the_users_own_applications_folder_counts(self):
        mine = str(self.folder(self.env.home, "Applications/Example Notes.app"))
        self.signers[mine] = EXAMPLE
        self.reopen(mine)
        self.assertEqual(self.go(), "ok")

    def test_a_signature_that_cannot_be_checked_is_partly_blind(self):
        self.reopen(self.app("/Applications/Example Notes.app", "timeout"))
        self.assertEqual(self.go(), "partial")
        self.assertIn("Example Notes.app", self.reason)
        self.assertEqual(self.found(), [])

    def test_a_list_with_another_shape_is_blind(self):
        for value in ("not a list", [{"BundleID": "com.example.app"}], ["/Applications/Example Notes.app"]):
            self.reopen(value=value)
            self.assertEqual(self.go(), "blind", repr(value))


class ReopenAppsAllowed(ReopenHelpers, Base):
    OVERRIDES = {"mac": {"reopen_allow": ["/opt/example"]}}

    def test_a_folder_from_the_config_counts_as_an_applications_folder(self):
        self.reopen(self.app("/opt/example/Example Tool.app"))
        self.assertEqual(self.go(), "ok")


# ------------------------------------------------------------------- crontab

NO_CRONTAB = Cmd(1, "", "crontab: no crontab for example\n")
TAB = "# nightly backup\nMAILTO=\"\"\n15 3 * * * /usr/local/bin/backup --quiet\n"
LEAKY = "*/5 * * * * API_TOKEN=tok_live_abc123 /usr/local/bin/sync --password hunter2secret https://bot:pa55word@example.test/x\n"


class Crontab(Base):
    CHECK = "mac.crontab"

    def setUp(self):
        super().setUp()
        self.cmds.table["/usr/bin/crontab -l"] = TAB
        self.go()

    def test_first_run_is_silent(self):
        self.assertEqual(self.found(), [])

    def test_no_crontab_is_the_empty_answer(self):
        env = make_env(run=FakeRun({"/usr/bin/crontab -l": NO_CRONTAB}))
        self.assertEqual(engine.run_check(env, registry.CHECKS[self.CHECK])[0], "ok")
        env.run.table["/usr/bin/crontab -l"] = "@reboot /usr/local/bin/start\n"
        engine.run_check(env, registry.CHECKS[self.CHECK])
        self.assertEqual([r["title"] for r in open_findings(env)], ["New or changed cron job: /usr/local/bin/start"])

    def test_new_line_is_high_with_line_number_and_program_and_no_credentials(self):
        self.cmds.table["/usr/bin/crontab -l"] = TAB + LEAKY
        self.go()
        row = self.only()
        self.assertEqual((row["severity"], row["title"]), ("high", "New or changed cron job: /usr/local/bin/sync"))
        self.assertIn('["Line", "4"]', row["evidence"])
        self.assertIn('["Schedule", "*/5 * * * *"]', row["evidence"])
        self.assertIn('["Program", "/usr/local/bin/sync"]', row["evidence"])
        for secret in ("tok_live_abc123", "hunter2secret", "pa55word", "--password"):
            self.assertNotIn(secret, stored(self.env))

    def test_changed_line_is_reported_and_the_old_one_noted_later(self):
        self.cmds.table["/usr/bin/crontab -l"] = TAB.replace("--quiet", "--upload 203.0.113.9")
        self.go()
        self.assertEqual(self.found(), [("high", "New or changed cron job: /usr/local/bin/backup")])
        self.go()
        self.assertIn(("note", "A cron line was removed: job /usr/local/bin/backup"), self.found())

    def test_comments_spacing_and_moved_lines_are_silent(self):
        self.cmds.table["/usr/bin/crontab -l"] = "# a new comment\n\n" + TAB.replace("15 3 * * * ", "15  3 *\t* *   ")
        self.assertEqual(self.go(), "ok")
        self.assertEqual(self.found(), [])

    def test_setting_change_names_the_setting_and_hides_the_value(self):
        self.cmds.table["/usr/bin/crontab -l"] = "PATH=/tmp/.hidden:/usr/bin\n" + TAB
        self.go()
        self.assertEqual(self.found(), [("high", "A cron setting was added or changed: PATH")])
        self.assertNotIn("/tmp/.hidden", stored(self.env))

    def test_failures_are_blind(self):
        for answer in (TIMEOUT, Cmd(1, "", "crontab: must be privileged to use -u\n"), Cmd(2, "", "")):
            self.cmds.table["/usr/bin/crontab -l"] = answer
            self.assertEqual(self.go(), "blind")
        self.assertEqual(self.found(), [])


# ------------------------------------------------------------------ at queue

class AtJobs(Base):
    CHECK = "mac.at_jobs"

    def test_empty_queue_is_ok(self):
        self.cmds.table["/usr/bin/atq"] = ""
        self.assertEqual(self.go(), "ok")

    def test_any_job_is_a_high_condition_until_it_leaves(self):
        self.cmds.table["/usr/bin/atq"] = "7\tSat Jan 16 09:30:00 2027\n"
        self.go()
        self.go()
        row = self.only()
        self.assertEqual((row["severity"], row["kind"]), ("high", "condition"))
        self.assertEqual(row["title"], "A one-time job is waiting to run: at job 7")
        self.assertIn("Sat Jan 16 09:30:00 2027", row["evidence"])
        self.cmds.table["/usr/bin/atq"] = ""
        self.assertEqual(self.go(), "ok")

    def test_failures_and_odd_output_are_blind(self):
        for answer in (TIMEOUT, Cmd(1, "", "atq: cannot open lockfile\n"), "usage: atq [-q queue]\n"):
            self.cmds.table["/usr/bin/atq"] = answer
            self.assertEqual(self.go(), "blind")


# ------------------------------------------------------------ plug-in folders

AUTH = "/Library/Security/SecurityAgentPlugins"


class PluginFolders(Base):
    CHECK = "mac.plugin_folders"

    def setUp(self):
        super().setUp()
        self.folder(self.env.root, AUTH)
        self.folder(self.env.home, "Library/Services/Example.workflow")
        self.conf = self.root("/etc/ssh/sshd_config.d/100-example.conf", "PasswordAuthentication no\n")
        self.go()

    def test_first_run_is_silent(self):
        self.assertEqual(self.found(), [])

    def test_new_entry_is_high(self):
        self.folder(self.env.home, "Library/Services/Shady.workflow")
        self.go()
        row = self.only()
        self.assertEqual((row["severity"], row["title"]), ("high", "New Service: Shady.workflow"))
        self.assertIn("~/Library/Services", row["detail"])
        self.assertIn('["Signed by", "unsigned"]', row["evidence"])

    def test_new_authorization_plugin_is_urgent(self):
        self.folder(self.env.root, AUTH + "/Evil.bundle")
        self.go()
        self.assertEqual(self.found(), [("urgent", "New authorization plug-in: Evil.bundle")])

    def test_apple_signed_entry_is_a_note(self):
        self.signers[str(self.folder(self.env.root, AUTH + "/System.bundle"))] = "apple"
        self.go()
        self.assertEqual(self.found(), [("note", "New authorization plug-in: System.bundle")])

    def test_finder_droppings_are_ignored(self):
        self.home("Library/Services/.DS_Store")
        self.root(AUTH + "/.localized")
        self.assertEqual(self.go(), "ok")
        self.assertEqual(self.found(), [])

    def test_edited_settings_file_is_reported_once(self):
        write(self.conf, "PasswordAuthentication yes\nPermitRootLogin yes\n")
        self.go()
        self.go()
        self.assertEqual(self.found(), [("high", "Changed SSH server settings file: 100-example.conf")])

    def test_a_link_pointed_somewhere_else_is_reported(self):
        link = str(self.env.home / "Library/Services/Linked.workflow")
        os.symlink("/Applications/Example.app", link)
        self.go()
        os.remove(link)
        os.symlink("/private/tmp/other", link)
        self.go()
        rows = dict((r["title"], r["evidence"]) for r in open_findings(self.env))
        self.assertIn('["Now", "link to /private/tmp/other"]', rows["Changed Service: Linked.workflow"])

    @unittest.skipIf(os.getuid() == 0, "root can read any folder")
    def test_one_unreadable_folder_keeps_the_others_working(self):
        locked = self.env.root / "etc/ssh/sshd_config.d"
        os.chmod(str(locked), 0)
        self.folder(self.env.home, "Library/Services/Shady.workflow")
        try:
            state = self.go()
        finally:
            os.chmod(str(locked), 0o755)
        self.assertEqual(state, "partial")
        self.assertIn("/etc/ssh/sshd_config.d", self.reason)
        self.assertEqual(self.found(), [("high", "New Service: Shady.workflow")])
        self.assertEqual(self.go(), "finding")
        self.assertEqual(len(self.found()), 1, "the folder that was blind kept its baseline")


class PluginFoldersFromConfig(Base):
    CHECK = "mac.plugin_folders"
    OVERRIDES = {"mac": {"plugin_folders": ["/opt/example/plugins"], "plugin_folders_urgent": ["/opt/example/plugins"]}}

    def test_the_folder_list_and_its_urgency_come_from_the_config(self):
        self.folder(self.env.root, "/opt/example/plugins")
        self.go()
        self.folder(self.env.root, AUTH + "/Ignored.bundle")
        self.folder(self.env.root, "/opt/example/plugins/New.plugin")
        self.go()
        self.assertEqual(self.found(), [("urgent", "New plug-in: New.plugin")])


# ---------------------------------------------------------- system extensions

SYSEXT_HEADER = "enabled\tactive\tteamID\tbundleID (version)\tname\t[state]"
VPN = ("TEAM000001", "com.example.vpn.extension", "1.2/3", "Example VPN Extension")


def sysext(*rows, **kw):
    out = ["%d extension(s)" % kw.get("count", len(rows))]
    if rows:
        out += ["--- com.apple.system_extension.network_extension (Go to 'System Settings' to modify these "
                "system extension(s))", kw.get("header", SYSEXT_HEADER)]
        out += ["*\t*\t%s\t%s (%s)\t%s\t[activated enabled]" % r for r in rows]
    return "\n".join(out) + "\n"


class SystemExtensions(Base):
    CHECK = "mac.system_extensions"

    def setUp(self):
        super().setUp()
        self.cmds.table["/usr/bin/systemextensionsctl list"] = sysext(VPN)
        self.go()

    def test_first_run_is_silent(self):
        self.assertEqual(self.found(), [])

    def test_none_installed_is_ok(self):
        env = make_env(run=FakeRun({"/usr/bin/systemextensionsctl list": sysext()}))
        self.assertEqual(engine.run_check(env, registry.CHECKS[self.CHECK])[0], "ok")

    def test_an_update_is_not_news(self):
        self.cmds.table["/usr/bin/systemextensionsctl list"] = sysext(VPN[:2] + ("1.3/4",) + VPN[3:])
        self.assertEqual(self.go(), "ok")
        self.assertEqual(self.found(), [])

    def test_new_extension_is_high_and_grouped_under_its_signer(self):
        self.cmds.table["/usr/bin/systemextensionsctl list"] = sysext(
            VPN, ("TEAM000002", "com.example.monitor.es", "9.0/1", "Example Monitor"))
        self.go()
        row = self.only()
        self.assertEqual((row["severity"], row["title"]), ("high", "New system extension: Example Monitor"))
        self.assertIn('["Team", "TEAM000002"]', row["evidence"])
        self.assertIn('["Kind", "network extension"]', row["evidence"])
        self.assertIsNotNone(row["incident_id"])

    def test_shape_drift_is_blind(self):
        """A renamed column or a wrong count must never read as "no extensions"."""
        drifted = (sysext(VPN, header=SYSEXT_HEADER.replace("teamID", "team")), sysext(VPN, count=2),
                   "No extensions found.\n", "", sysext(VPN).replace("\tExample VPN Extension", ""))
        for answer in drifted:
            self.cmds.table["/usr/bin/systemextensionsctl list"] = answer
            self.assertEqual(self.go(), "blind", repr(answer))
        self.assertEqual(self.found(), [])

    def test_failures_are_blind(self):
        for answer in (TIMEOUT, Cmd(1, "", "error")):
            self.cmds.table["/usr/bin/systemextensionsctl list"] = answer
            self.assertEqual(self.go(), "blind")


# --------------------------------------------------- privileged helper tools

class PrivilegedHelpers(Base):
    CHECK = "mac.privileged_helpers"

    def setUp(self):
        super().setUp()
        self.helper = str(self.root("/Library/PrivilegedHelperTools/com.example.helper", "first build\n"))
        self.signers[self.helper] = EXAMPLE
        self.go()

    def test_first_run_is_silent(self):
        self.assertEqual(self.found(), [])

    def test_new_unsigned_helper_is_urgent(self):
        self.root("/Library/PrivilegedHelperTools/com.example.evil")
        self.go()
        row = self.only()
        self.assertEqual((row["severity"], row["title"]), ("urgent", "New privileged helper tool: com.example.evil"))
        self.assertIn('["Signed by", "unsigned"]', row["evidence"])

    def test_an_update_from_the_same_signer_is_silent(self):
        write(self.helper, "second build, another size\n")
        self.assertEqual(self.go(), "ok")
        self.assertEqual(self.found(), [])

    def test_a_new_signer_behind_the_same_name_is_urgent(self):
        write(self.helper, "replaced by someone else\n")
        self.signers[self.helper] = ("TEAM000009", "Other Maker", True)
        self.go()
        row = self.only()
        self.assertEqual((row["severity"], row["title"]),
                         ("urgent", "A privileged helper tool has a new signer: com.example.helper"))
        self.assertIn('["Signer before", "TEAM000001"]', row["evidence"])

    def test_a_signature_that_cannot_be_checked_raises_nothing(self):
        write(self.helper, "rewritten while codesign is stuck\n")
        self.signers[self.helper] = "timeout"
        self.assertEqual(self.go(), "ok")
        self.assertEqual(self.found(), [])


# ---------------------------------------------------------------- sudo rules

class Sudoers(Base):
    CHECK = "mac.sudoers"

    def setUp(self):
        super().setUp()
        self.root("/etc/sudoers", "root ALL = (ALL) ALL\n")
        self.folder(self.env.root, "/etc/sudoers.d")
        self.go()

    def test_first_run_is_silent(self):
        self.assertEqual(self.found(), [])

    def test_new_file_is_urgent(self):
        self.root("/etc/sudoers.d/nopasswd", "example ALL = (ALL) NOPASSWD: ALL\n")
        self.go()
        row = self.only()
        self.assertEqual((row["severity"], row["title"]), ("urgent", "New sudo rules file: /etc/sudoers.d/nopasswd"))
        self.assertIn('["Size", "34 bytes"]', row["evidence"])
        self.assertNotIn("NOPASSWD", stored(self.env))

    def test_a_size_change_is_urgent(self):
        self.root("/etc/sudoers", "root ALL = (ALL) ALL\nexample ALL = (ALL) NOPASSWD: ALL\n")
        self.go()
        row = self.only()
        self.assertEqual((row["severity"], row["title"]), ("urgent", "A sudo rules file changed: /etc/sudoers"))
        self.assertIn('["Size before", "21 bytes"]', row["evidence"])

    def test_a_removed_file_is_urgent_once_confirmed(self):
        path = self.root("/etc/sudoers.d/extra")
        self.go()
        self.env.db.execute("UPDATE findings SET status='closed', closed_at=0")
        os.remove(str(path))
        self.go()
        self.assertEqual(self.found(), [])
        self.go()
        self.assertEqual(self.found(), [("urgent", "A sudo rules file was removed: /etc/sudoers.d/extra")])

    @unittest.skipIf(os.getuid() == 0, "root can read any folder")
    def test_unreadable_folder_is_blind(self):
        os.chmod(str(self.env.root / "etc/sudoers.d"), 0)
        try:
            self.assertEqual(self.go(), "blind")
        finally:
            os.chmod(str(self.env.root / "etc/sudoers.d"), 0o755)


# ------------------------------------------------------- sudo sign-in (PAM)

PAM = ("# sudo: auth account password session\n"
       "auth       include        sudo_local\n"
       "auth       sufficient     pam_smartcard.so\n"
       "auth       required       pam_opendirectory.so\n"
       "account    required       pam_permit.so\n")


class SudoPam(Base):
    CHECK = "mac.sudo_pam"

    def setUp(self):
        super().setUp()
        self.root("/etc/pam.d/sudo", PAM)
        self.go()

    def test_first_run_is_silent(self):
        self.assertEqual(self.found(), [])

    def test_touch_id_is_urgent_and_says_it_is_the_innocent_cause(self):
        self.root("/etc/pam.d/sudo_local", "# sudo_local: local config\nauth       sufficient     pam_tid.so\n")
        self.go()
        row = self.only()
        self.assertEqual((row["severity"], row["title"]), ("urgent", "The sign-in rules for sudo changed: /etc/pam.d/sudo_local"))
        self.assertIn('["Added", "auth sufficient pam_tid.so"]', row["evidence"])
        self.assertIn("Touch ID", row["evidence"])
        self.assertIn("Touch ID", row["detail"])

    def test_a_line_that_lets_anyone_in_is_shown(self):
        self.root("/etc/pam.d/sudo", PAM.replace("required       pam_opendirectory.so", "sufficient     pam_permit.so"))
        self.go()
        row = self.only()
        self.assertIn('["Added", "auth sufficient pam_permit.so"]', row["evidence"])
        self.assertIn('["Removed", "auth required pam_opendirectory.so"]', row["evidence"])
        self.assertNotIn("Touch ID module", row["evidence"])

    def test_comment_and_spacing_edits_are_silent(self):
        """A macOS update rewrites the comments in this file."""
        self.root("/etc/pam.d/sudo", "# rewritten by an update\n\n" + PAM.replace("       ", "\t"))
        self.root("/etc/pam.d/sudo_local", "# only comments here\n")
        self.assertEqual(self.go(), "ok")
        self.assertEqual(self.found(), [])

    @unittest.skipIf(os.getuid() == 0, "root can read any file")
    def test_unreadable_file_is_blind(self):
        self.root("/etc/pam.d/sudo", PAM + "auth sufficient pam_permit.so\n", mode=0)
        self.assertEqual(self.go(), "blind")
        self.assertEqual(self.found(), [])


# ---------------------------------------------------- configuration profiles

def profile(ident, name, *types):
    return {"ProfileIdentifier": ident, "ProfileDisplayName": name, "ProfileInstallDate": "2027-01-10 09:00:00 +0000",
            "ProfileItems": [{"PayloadType": t, "PayloadVersion": 1} for t in types], "ProfileType": "Configuration"}


def listing(*items, **kw):
    return plistlib.dumps({kw.get("owner", "example"): list(items)}).decode("utf-8")


WIFI = profile("com.example.wifi", "Office Wi-Fi", "com.apple.wifi.managed")
PROFILES = "/usr/bin/profiles list"


class Profiles(Base):
    CHECK = "mac.profiles"

    def setUp(self):
        super().setUp()
        self.cmds.table[PROFILES] = listing(WIFI)
        self.go()

    def test_first_run_is_silent(self):
        self.assertEqual(self.found(), [])

    def test_no_profiles_is_ok_in_both_forms(self):
        for answer in (plistlib.dumps({}).decode("utf-8"), "There are no configuration profiles installed in the user domain\n"):
            env = make_env(run=FakeRun({PROFILES: answer}))
            self.assertEqual(engine.run_check(env, registry.CHECKS[self.CHECK])[0], "ok")

    def test_new_profile_is_high_and_says_what_it_carries(self):
        self.cmds.table[PROFILES] = listing(WIFI, profile("com.example.proxy", "Speed Booster", "com.apple.security.root",
                                                          "com.apple.proxy.http.global"))
        self.go()
        row = self.only()
        self.assertEqual((row["severity"], row["title"]), ("high", "New configuration profile: Speed Booster"))
        self.assertIn('["Carries", "com.apple.proxy.http.global, com.apple.security.root"]', row["evidence"])
        self.assertIn('["Applies to", "your account"]', row["evidence"])

    def test_device_profiles_are_told_apart(self):
        self.cmds.table[PROFILES] = listing(WIFI, owner="_computerlevel")
        self.go()
        self.assertIn('["Applies to", "this Mac"]', self.only()["evidence"])

    def test_a_reissued_identifier_with_the_same_payloads_is_silent(self):
        first = profile("com.example.settings.11111111-2222-3333-4444-555555555555", "Settings", "com.example.filter")
        again = profile("com.example.settings.AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE", "Settings", "com.example.filter")
        self.cmds.table[PROFILES] = listing(WIFI, first)
        self.go()
        self.env.db.execute("UPDATE findings SET status='closed', closed_at=0")
        self.cmds.table[PROFILES] = listing(WIFI, again)
        self.assertEqual(self.go(), "ok")
        self.assertEqual(self.found(), [])

    def test_new_payloads_in_a_known_profile_are_high(self):
        self.cmds.table[PROFILES] = listing(profile("com.example.wifi", "Office Wi-Fi", "com.apple.wifi.managed",
                                                    "com.apple.security.root"))
        self.go()
        row = self.only()
        self.assertEqual((row["severity"], row["title"]),
                         ("high", "A configuration profile now carries different settings: Office Wi-Fi"))
        self.assertIn('["Carried before", "com.apple.wifi.managed"]', row["evidence"])

    def test_an_answer_that_is_not_a_list_of_profiles_is_blind(self):
        answers = ("profiles: this command requires root privileges\n", "", plistlib.dumps(["a"]).decode("utf-8"),
                   plistlib.dumps({"example": [{"ProfileDisplayName": "No identifier"}]}).decode("utf-8"),
                   TIMEOUT, Cmd(1, "", "profiles: error"))
        for answer in answers:
            self.cmds.table[PROFILES] = answer
            self.assertEqual(self.go(), "blind", repr(answer))
        self.assertEqual(self.found(), [])


if __name__ == "__main__":
    unittest.main()
