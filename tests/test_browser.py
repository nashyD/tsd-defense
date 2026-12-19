"""Browser extensions, policies and sideloads. Every profile, manifest and
policy file here is written by the test with invented extensions."""
import json
import os
import plistlib
import shutil
import unittest

from tests.helpers import make_env, open_findings, write

from lib import engine, registry
import checks.browser  # noqa: F401  (registers the checks)

EXTENSIONS = registry.CHECKS["browser.extensions"]
POLICY = registry.CHECKS["browser.policy"]

SUPPORT = "Library/Application Support/"
CHROME = SUPPORT + "Google/Chrome"
STORE = "https://clients2.google.com/service/update2/crx"
A, B, C, D, E = ("a" * 32, "b" * 32, "c" * 32, "d" * 32, "e" * 32)


def profile(env, browser=CHROME, name="Default"):
    write(env.home / browser / name / "Preferences", "{}")
    return env.home / browser / name


def ext(env, eid, name="Example Notes", version="1.0.0", browser=CHROME, prof="Default", raw=None, locales=None, **manifest):
    """Install one extension the way the browser lays it out on disk."""
    folder = profile(env, browser, prof) / "Extensions" / eid / (version + "_0")
    body = {"manifest_version": 3, "name": name, "version": version, "update_url": STORE}
    body.update(manifest)
    body = dict((k, v) for k, v in body.items() if v is not None)
    write(folder / "manifest.json", raw if raw is not None else json.dumps(body))
    for locale, messages in (locales or {}).items():
        write(folder / "_locales" / locale / "messages.json", json.dumps(messages))
    return folder


def update(env, eid, old, new, **kw):
    """The browser unpacks the new version beside the old one, then removes the old."""
    folder = ext(env, eid, version=new, **kw)
    shutil.rmtree(str(folder.parent / (old + "_0")))
    return folder


def state_of(env):
    return tuple(env.db.execute("SELECT state, reason FROM checks").fetchone())


class Extensions(unittest.TestCase):
    def setUp(self):
        self.env = make_env()
        ext(self.env, A, permissions=["storage"], host_permissions=["https://example.test/*"])
        self.go()

    def go(self):
        return engine.run_check(self.env, EXTENSIONS)[0]

    def found(self):
        return sorted((r["severity"], r["title"]) for r in open_findings(self.env))

    def ledger(self):
        return self.env.db.execute("SELECT COUNT(*) FROM findings").fetchone()[0]

    def test_first_run_records_everything_silently(self):
        self.assertEqual(self.ledger(), 0)
        self.assertEqual(state_of(self.env)[0], "ok")

    def test_steady_state_is_quiet(self):
        for _ in range(3):
            self.go()
        self.assertEqual(self.ledger(), 0)

    def test_no_browser_at_all_is_ok(self):
        env = make_env()
        self.assertEqual(engine.run_check(env, EXTENSIONS)[0], "ok")
        self.assertEqual(state_of(env)[0], "ok")

    def test_new_extension_is_high_with_name_id_version_and_reach(self):
        ext(self.env, B, "Example Helper", "2.3.4", permissions=["tabs", "storage"], host_permissions=["<all_urls>"])
        self.go()
        row = open_findings(self.env)[0]
        self.assertEqual((row["severity"], row["title"]), ("high", "New extension in Chrome/Default: Example Helper"))
        self.assertEqual(row["detail"], "It can read and change every site you visit.")
        self.assertIn('["Extension", "Example Helper 2.3.4 (%s)"]' % B, row["evidence"])
        self.assertIn('["Can read every site", "yes"]', row["evidence"])
        self.assertIn('["Permissions", "every site; storage, tabs"]', row["evidence"])
        self.assertIn('["Updates from", "the browser\'s store"]', row["evidence"])
        self.assertEqual(json.loads(row["evidence"])[2][0], "Permissions", "the alert shows the first three lines")

    def test_new_extension_with_narrow_reach_says_so(self):
        ext(self.env, B, "Example Helper", permissions=["storage"], optional_permissions=["cookies"],
            content_scripts=[{"matches": ["https://example.test/*"], "js": ["x.js"]}])
        self.go()
        row = open_findings(self.env)[0]
        self.assertIn('["Can read every site", "no"]', row["evidence"])
        self.assertIn("1 site pattern (hxxps://example[.]test/*); cookies, storage", row["evidence"])

    def test_localized_name_is_resolved_from_locales(self):
        ext(self.env, B, "__MSG_extName__", default_locale="de",
            locales={"de": {"extname": {"message": "Beispiel Notizen"}}, "en": {"extName": {"message": "Example Notes Pro"}}})
        self.go()
        self.assertEqual(self.found(), [("high", "New extension in Chrome/Default: Beispiel Notizen")])

    def test_localized_name_falls_back_when_the_message_is_missing(self):
        ext(self.env, B, "__MSG_extName__", default_locale="de", short_name="Notes", locales={"de": {"other": {"message": "x"}}})
        ext(self.env, C, "__MSG_extName__")
        self.go()
        self.assertEqual(self.found(), [("high", "New extension in Chrome/Default: (name not found)"),
                                        ("high", "New extension in Chrome/Default: Notes")])

    def test_a_new_broad_host_pattern_is_high(self):
        for n, broad in enumerate(("<all_urls>", "*://*/*", "http://*/*", "https://*/*")):
            env = make_env()
            ext(env, A, host_permissions=["https://example.test/*"])
            engine.run_check(env, EXTENSIONS)
            if n % 2:
                update(env, A, "1.0.0", "1.1.0", host_permissions=["https://example.test/*"],
                       content_scripts=[{"matches": [broad]}])
            else:
                update(env, A, "1.0.0", "1.1.0", host_permissions=["https://example.test/*", broad])
            engine.run_check(env, EXTENSIONS)
            row = open_findings(env)[0]
            self.assertEqual((row["severity"], row["title"]),
                             ("high", "An extension can now read every site: Example Notes in Chrome/Default"), broad)
            self.assertIn('["Version before", "1.0.0"]', row["evidence"])
            self.assertIn("Permissions added", row["evidence"])

    def test_other_permission_additions_are_notes(self):
        update(self.env, A, "1.0.0", "1.1.0", permissions=["storage", "cookies"],
               host_permissions=["https://example.test/*", "https://other.example.test/*"])
        self.go()
        self.assertEqual(self.found(), [("note", "An extension gained permissions: Example Notes in Chrome/Default")])
        self.assertIn("cookies, hxxps://other[.]example[.]test/*", open_findings(self.env)[0]["evidence"])

    def test_an_extension_that_already_reads_every_site_adding_another_pattern_is_a_note(self):
        ext(self.env, B, host_permissions=["https://*/*"])
        self.go()
        self.env.db.execute("DELETE FROM findings")
        update(self.env, B, "1.0.0", "1.0.1", host_permissions=["https://*/*", "<all_urls>"])
        self.go()
        self.assertEqual([f[0] for f in self.found()], ["note"])

    def test_a_version_change_alone_is_a_note(self):
        update(self.env, A, "1.0.0", "1.1.0", permissions=["storage"], host_permissions=["https://example.test/*"])
        self.go()
        self.assertEqual(self.found(), [("note", "Extension updated: Example Notes in Chrome/Default, 1.0.0 to 1.1.0")])
        self.go()
        self.assertEqual(self.ledger(), 1, "told once")

    def test_dropping_a_permission_raises_nothing(self):
        ext(self.env, A, permissions=[], host_permissions=[])
        self.go()
        self.assertEqual(self.ledger(), 0)

    def test_an_update_url_that_leaves_the_store_is_high(self):
        update(self.env, A, "1.0.0", "1.1.0", permissions=["storage"], host_permissions=["https://example.test/*"],
               update_url="https://updates.example.test/crx")
        self.go()
        row = open_findings(self.env)[0]
        self.assertEqual((row["severity"], row["title"]),
                         ("high", "An extension now updates from outside the store: Example Notes in Chrome/Default"))
        self.assertIn("hxxps://updates[.]example[.]test/crx, outside the browser's store", row["evidence"])

    def test_the_store_is_judged_per_browser(self):
        edge_store = "https://edge.microsoft.com/extensionwebstorebase/v1/crx"
        edge = SUPPORT + "Microsoft Edge"
        profile(self.env, edge)
        self.go()
        ext(self.env, B, "From Edge Store", browser=edge, update_url=edge_store)
        ext(self.env, C, "Edge Store In Chrome", update_url=edge_store)
        ext(self.env, D, "Lookalike", update_url="https://clients2.google.com@updates.example.test/crx")
        ext(self.env, E, "No Address", update_url=None)
        self.go()
        said = dict((r["title"].split(": ", 1)[1], json.loads(r["evidence"])[4][1]) for r in open_findings(self.env))
        self.assertEqual(said["From Edge Store"], "the browser's store")
        self.assertIn("outside the browser's store", said["Edge Store In Chrome"])
        self.assertIn("outside the browser's store", said["Lookalike"])
        self.assertEqual(said["No Address"], "nowhere, it did not come from the browser's store")

    @unittest.skipIf(os.getuid() == 0, "root can read any folder")
    def test_unreadable_profile_is_blind_never_an_empty_list(self):
        """Week one: the profile folder could not be read from launchd. That
        read as "no extensions" and nobody was told."""
        locked = self.env.home / CHROME / "Default" / "Extensions"
        ext(self.env, B, "Arrived While Blind")
        os.chmod(str(locked), 0)
        try:
            for _ in range(3):
                self.go()
                st, reason = state_of(self.env)
                self.assertEqual(st, "blind")
                self.assertIn("Chrome/Default", reason)
        finally:
            os.chmod(str(locked), 0o700)
        self.assertEqual(self.ledger(), 0, "nothing was reported as removed")
        self.go()
        self.assertEqual(self.found(), [("high", "New extension in Chrome/Default: Arrived While Blind")])

    @unittest.skipIf(os.getuid() == 0, "root can read any folder")
    def test_one_unreadable_browser_leaves_the_others_seeing(self):
        brave = SUPPORT + "BraveSoftware/Brave-Browser"
        ext(self.env, A, browser=brave)
        self.go()
        self.env.db.execute("DELETE FROM findings")
        ext(self.env, B, "Seen In Brave", browser=brave)
        os.chmod(str(self.env.home / CHROME), 0)
        try:
            self.go()
        finally:
            os.chmod(str(self.env.home / CHROME), 0o700)
        st, reason = state_of(self.env)
        self.assertEqual(st, "partial")
        self.assertIn("Chrome: cannot list Chrome", reason)
        self.assertEqual(self.found(), [("high", "New extension in Brave/Default: Seen In Brave")])

    @unittest.skipIf(os.getuid() == 0, "root can read any folder")
    def test_a_profile_that_was_only_unreadable_until_now_is_recorded_silently(self):
        env = make_env()
        ext(env, A)
        ext(env, B, prof="Profile 1")
        locked = env.home / CHROME / "Profile 1"
        os.chmod(str(locked), 0)
        try:
            engine.run_check(env, EXTENSIONS)
            self.assertEqual(state_of(env)[0], "partial")
        finally:
            os.chmod(str(locked), 0o700)
        engine.run_check(env, EXTENSIONS)
        self.assertEqual(open_findings(env), [])
        self.assertEqual(state_of(env)[0], "ok")
        ext(env, C, "Added Later", prof="Profile 1")
        engine.run_check(env, EXTENSIONS)
        self.assertEqual([r["title"] for r in open_findings(env)], ["New extension in Chrome/Profile 1: Added Later"])

    def test_profiles_and_browsers_are_separate_partitions(self):
        ext(self.env, A, prof="Profile 1")
        ext(self.env, A, browser=SUPPORT + "Comet")
        self.go()
        self.env.db.execute("DELETE FROM findings")
        ext(self.env, B, "Example Helper", prof="Profile 1")
        self.go()
        self.assertEqual(self.found(), [("high", "New extension in Chrome/Profile 1: Example Helper")])

    def test_a_profile_made_after_the_first_run_has_its_extensions_told(self):
        ext(self.env, B, "Example Helper", prof="Profile 7")
        self.go()
        self.assertEqual(self.found(), [("high", "New extension in Chrome/Profile 7: Example Helper")])

    def test_browsers_are_found_by_their_folders(self):
        folders = {"Chromium": "Chromium", "Brave": "BraveSoftware/Brave-Browser", "Edge": "Microsoft Edge",
                   "Arc": "Arc/User Data", "Vivaldi": "Vivaldi", "Opera": "com.operasoftware.Opera", "Comet": "Comet",
                   "Example Browser/Nightly": "Example Browser/Nightly"}
        env = make_env({"browser": {"extra_folders": ["Example Browser/Nightly", "../outside"]}})
        for folder in folders.values():
            profile(env, SUPPORT + folder)
        engine.run_check(env, EXTENSIONS)
        for folder in folders.values():
            ext(env, B, "Example Helper", browser=SUPPORT + folder)
        engine.run_check(env, EXTENSIONS)
        self.assertEqual(sorted(r["title"] for r in open_findings(env)),
                         sorted("New extension in %s/Default: Example Helper" % name for name in folders))

    def test_a_browser_that_keeps_its_profile_in_the_folder_itself(self):
        opera = self.env.home / SUPPORT / "com.operasoftware.Opera"
        write(opera / "Preferences", "{}")
        self.go()
        write(opera / "Extensions" / B / "3.0_0" / "manifest.json", json.dumps({"name": "Example Sidebar", "version": "3.0"}))
        self.go()
        self.assertEqual(self.found(), [("high", "New extension in Opera/main: Example Sidebar")])

    def test_a_hostile_name_cannot_steer_a_path_or_the_report(self):
        folder = ext(self.env, B, "__MSG_n__", default_locale="../../../../../outside")
        write(folder / "_locales" / "en" / "messages.json", json.dumps({"n": {"message": "Free\nPrize \u202ehttp://203.0.113.9/win"}}))
        # Where the path would land if the manifest's text were used to build it.
        write(folder.parent.parent.parent.parent / "outside" / "messages.json", json.dumps({"n": {"message": "LEAKED"}}))
        self.go()
        row = open_findings(self.env)[0]
        self.assertEqual(row["title"], "New extension in Chrome/Default: Free Prize hxxp://203[.]0[.]113[.]9/win")
        self.assertNotIn("LEAKED", row["title"] + row["evidence"])

    def test_a_manifest_with_comments_and_a_trailing_comma_is_still_read(self):
        ext(self.env, B, raw='// packed by hand\n{\n  "name": "Commented // Notes", /* why */\n  "version": "4.0",\n'
                             '  "permissions": ["tabs",],\n}\n')
        self.go()
        row = open_findings(self.env)[0]
        self.assertEqual(row["title"], "New extension in Chrome/Default: Commented // Notes")
        self.assertIn("Commented // Notes 4.0", row["evidence"])

    def test_an_extension_whose_manifest_cannot_be_parsed_is_still_told(self):
        ext(self.env, B, raw="{ this is not a manifest")
        self.go()
        self.assertEqual(self.found(), [("high", "New extension in Chrome/Default: (its manifest could not be parsed)")])

    def test_two_version_folders_mean_one_extension_at_the_newer_version(self):
        ext(self.env, A, version="1.10.0", permissions=["storage"], host_permissions=["https://example.test/*"])
        self.go()
        self.assertEqual(self.found(), [("note", "Extension updated: Example Notes in Chrome/Default, 1.0.0 to 1.10.0")])

    def test_leftovers_in_the_extensions_folder_are_ignored(self):
        base = self.env.home / CHROME / "Default" / "Extensions"
        write(base / "Temp" / "scoped_dir" / "manifest.json", "{}")
        os.makedirs(str(base / C / "9.9_0"))  # an install that has not finished: no manifest yet
        write(base / ".DS_Store", "")
        self.go()
        self.assertEqual(self.ledger(), 0)

    def test_removal_is_a_note_with_the_name_after_two_runs(self):
        shutil.rmtree(str(self.env.home / CHROME / "Default" / "Extensions" / A))
        self.go()
        self.assertEqual(self.ledger(), 0)
        self.go()
        self.assertEqual(self.found(), [("note", "An extension was removed from Chrome/Default: Example Notes")])
        ext(self.env, A, permissions=["storage"], host_permissions=["https://example.test/*"])
        self.go()
        self.assertIn(("note", "An extension is back in Chrome/Default: Example Notes"), self.found())

    def test_most_of_a_profile_vanishing_at_once_is_one_finding(self):
        for eid in (B, C, D):
            ext(self.env, eid)
        self.go()
        self.env.db.execute("DELETE FROM findings")
        for eid in (A, B, C):
            shutil.rmtree(str(self.env.home / CHROME / "Default" / "Extensions" / eid))
        self.go()
        self.assertEqual(self.found(), [("high", "3 of 4 extensions vanished from Chrome/Default at once")])


def put_plist(path, **keys):
    os.makedirs(os.path.dirname(str(path)), exist_ok=True)
    with open(str(path), "wb") as f:
        plistlib.dump(keys, f, fmt=plistlib.FMT_BINARY)
    return path


class Policy(unittest.TestCase):
    def setUp(self):
        self.env = make_env()
        self.managed = self.env.root / "Library" / "Managed Preferences" / "com.google.Chrome.plist"
        self.managed_user = self.env.root / "Library" / "Managed Preferences" / self.env.home.name / "com.google.Chrome.plist"
        self.prefs = self.env.home / "Library" / "Preferences" / "com.google.Chrome.plist"
        put_plist(self.prefs, LastRunAppBundlePath="/Applications/Example.app", KeepAlive=True)
        self.go()

    def go(self):
        return engine.run_check(self.env, POLICY)[0]

    def found(self):
        return sorted((r["severity"], r["title"]) for r in open_findings(self.env))

    def ledger(self):
        return self.env.db.execute("SELECT COUNT(*) FROM findings").fetchone()[0]

    def test_first_run_and_steady_state_are_silent(self):
        for _ in range(3):
            self.assertEqual(self.go(), "ok")
        self.assertEqual(self.ledger(), 0)
        self.assertEqual(state_of(self.env)[0], "ok")

    def test_a_forced_extension_is_urgent(self):
        put_plist(self.managed, ExtensionInstallForcelist=["%s;%s" % (A, STORE)])
        self.go()
        row = open_findings(self.env)[0]
        self.assertEqual((row["severity"], row["title"]), ("urgent", "A policy forces an extension into Chrome: %s" % A))
        self.assertIn('["Extension id", "%s"]' % A, row["evidence"])
        self.assertIn("hxxps://clients2[.]google[.]com/service/update2/crx", row["evidence"])
        self.assertIn("Chrome, set for every user", row["evidence"])
        self.go()
        self.assertEqual(self.ledger(), 1, "told once")

    def test_a_forced_extension_in_extension_settings_is_urgent_for_this_user_too(self):
        put_plist(self.managed_user, ExtensionSettings={B: {"installation_mode": "force_installed",
                                                            "update_url": "https://updates.example.test/crx"}})
        self.go()
        self.assertEqual(self.found(), [("urgent", "A policy forces an extension into Chrome: %s" % B)])
        self.assertIn("Chrome, set for this user", open_findings(self.env)[0]["evidence"])

    def test_a_forced_extension_pointed_at_a_new_address_is_urgent_again(self):
        put_plist(self.managed, ExtensionInstallForcelist=["%s;%s" % (A, STORE)])
        self.go()
        put_plist(self.managed, ExtensionInstallForcelist=["%s;https://updates.example.test/crx" % A])
        self.go()
        self.assertEqual([f[0] for f in self.found()], ["urgent", "urgent"])

    def test_other_policy_values_are_high_and_removal_is_a_note(self):
        put_plist(self.prefs, HomepageLocation="https://start.example.test/")
        self.go()
        row = open_findings(self.env)[0]
        self.assertEqual((row["severity"], row["title"]), ("high", "A browser policy was set for Chrome: HomepageLocation"))
        self.assertIn('["Now", "hxxps://start[.]example[.]test/"]', row["evidence"])
        put_plist(self.prefs, HomepageLocation="https://other.example.test/")
        self.go()
        put_plist(self.prefs, KeepAlive=True)
        self.go()
        self.assertEqual(self.found(), [("high", "A browser policy was changed for Chrome: HomepageLocation"),
                                        ("high", "A browser policy was set for Chrome: HomepageLocation"),
                                        ("note", "A browser policy was removed from Chrome: HomepageLocation")])

    def test_each_watched_key_is_noticed(self):
        put_plist(self.managed, DefaultSearchProviderSearchURL="https://search.example.test/?q={searchTerms}",
                  ProxyMode="fixed_servers", ProxySettings={"ProxyMode": "fixed_servers", "ProxyServer": "203.0.113.9:8080"},
                  ExtensionSettings={"*": {"installation_mode": "blocked"}}, SomethingElse="ignored")
        self.go()
        self.assertEqual(self.found(), [("high", "A browser policy was set for Chrome: %s" % k) for k in
                                        ("DefaultSearchProviderSearchURL", "ExtensionSettings", "ProxyMode", "ProxySettings")])

    def test_credentials_in_a_policy_value_are_masked(self):
        put_plist(self.managed, ProxySettings={"ProxyPacUrl": "https://someone:s3cret@pac.example.test/proxy.pac"})
        self.go()
        dump = " ".join(str(v) for r in self.env.db.execute("SELECT * FROM findings").fetchall() for v in tuple(r))
        dump += " ".join(str(v) for r in self.env.db.execute("SELECT * FROM baseline").fetchall() for v in tuple(r))
        self.assertIn("***@pac", dump)
        self.assertNotIn("s3cret", dump)

    def test_policy_already_there_on_the_first_run_is_recorded_silently(self):
        env = make_env()
        put_plist(env.root / "Library" / "Managed Preferences" / "com.microsoft.Edge.plist",
                  ExtensionInstallForcelist=[A], HomepageLocation="https://start.example.test/")
        for _ in range(2):
            engine.run_check(env, POLICY)
        self.assertEqual(open_findings(env), [])

    def test_a_watched_key_missing_from_an_older_baseline_is_recorded_silently(self):
        # A later version of this check may watch one more policy key. Its
        # first sight of that key is a record, with no finding and no crash.
        gone = self.env.db.execute("DELETE FROM baseline WHERE check_id='browser.policy' AND key='ProxyMode'").rowcount
        self.assertGreater(gone, 0)
        self.assertEqual(self.go(), "ok")
        self.assertEqual(self.ledger(), 0)
        self.assertEqual(state_of(self.env)[0], "ok")

    def test_a_removed_forced_extension_is_a_note_after_two_runs(self):
        put_plist(self.managed, ExtensionInstallForcelist=[A])
        self.go()
        self.env.db.execute("DELETE FROM findings")
        os.remove(str(self.managed))
        self.go()
        self.assertEqual(self.ledger(), 0)
        self.go()
        self.assertEqual(self.found(), [("note", "A forced-extension policy was removed from Chrome: %s" % A)])

    def test_a_sideload_entry_is_urgent_at_user_and_system_level(self):
        write(self.env.home / CHROME / "External Extensions" / (A + ".json"),
              json.dumps({"external_update_url": "https://updates.example.test/crx"}))
        write(self.env.root / SUPPORT / "Microsoft Edge" / "External Extensions" / (B + ".json"),
              json.dumps({"external_crx": "/Library/Application Support/Example/helper.crx", "external_version": "1.0"}))
        self.go()
        self.assertEqual(self.found(), [("urgent", "An extension was sideloaded into Chrome: %s" % A),
                                        ("urgent", "An extension was sideloaded into Edge: %s" % B)])
        chrome = [r for r in open_findings(self.env) if "Chrome" in r["title"]][0]
        self.assertIn('["Installs from", "hxxps://updates[.]example[.]test/crx"]', chrome["evidence"])
        self.assertIn('["Extension id", "%s"]' % A, chrome["evidence"])

    def test_a_sideload_version_bump_is_quiet_and_a_new_source_is_urgent(self):
        entry = self.env.home / CHROME / "External Extensions" / (A + ".json")
        write(entry, json.dumps({"external_crx": "/Library/Application Support/Example/helper.crx", "external_version": "1.0"}))
        self.go()
        self.env.db.execute("DELETE FROM findings")
        write(entry, json.dumps({"external_crx": "/Library/Application Support/Example/helper.crx", "external_version": "1.1"}))
        self.go()
        self.assertEqual(self.ledger(), 0)
        write(entry, json.dumps({"external_update_url": "https://updates.example.test/crx"}))
        self.go()
        self.assertEqual(self.found(), [("urgent", "An extension was sideloaded into Chrome: %s" % A)])

    def test_sideload_folders_of_extra_browsers_are_watched(self):
        env = make_env({"browser": {"extra_folders": ["Example Browser"]}})
        engine.run_check(env, POLICY)
        write(env.home / SUPPORT / "Example Browser" / "External Extensions" / "odd entry.json", "not json at all")
        engine.run_check(env, POLICY)
        self.assertEqual([(r["severity"], r["title"]) for r in open_findings(env)],
                         [("urgent", "An extension was sideloaded into Example Browser: odd entry")])

    @unittest.skipIf(os.getuid() == 0, "root can read any file")
    def test_an_unreadable_policy_file_is_partly_blind_and_keeps_its_baseline(self):
        put_plist(self.managed, ExtensionInstallForcelist=[A])
        os.chmod(str(self.managed), 0)
        try:
            self.go()
        finally:
            os.chmod(str(self.managed), 0o600)
        st, reason = state_of(self.env)
        self.assertEqual(st, "partial")
        self.assertIn("Chrome policy set for every user", reason)
        self.assertEqual(self.ledger(), 0)
        self.go()
        self.assertEqual(self.found(), [("urgent", "A policy forces an extension into Chrome: %s" % A)])

    def test_a_policy_file_that_cannot_be_parsed_is_partly_blind(self):
        write(self.managed, "this is not a property list")
        self.go()
        st, reason = state_of(self.env)
        self.assertEqual(st, "partial")
        self.assertIn("cannot parse", reason)
        self.assertEqual(self.ledger(), 0)

    @unittest.skipIf(os.getuid() == 0, "root can read any folder")
    def test_an_unreadable_sideload_folder_is_partly_blind(self):
        folder = self.env.home / CHROME / "External Extensions"
        write(folder / (A + ".json"), "{}")
        os.chmod(str(folder), 0)
        try:
            self.go()
        finally:
            os.chmod(str(folder), 0o700)
        st, reason = state_of(self.env)
        self.assertEqual(st, "partial")
        self.assertIn("Chrome sideloads, yours", reason)
        self.assertEqual(self.ledger(), 0)


if __name__ == "__main__":
    unittest.main()
