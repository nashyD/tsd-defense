"""The demo: a made-up month played through the real engine, written to a
folder, with nothing real read and nothing left behind."""
import contextlib
import io
import os
import re
import shutil
import tempfile
import unittest
from unittest import mock

from tests import test_statuspage as page_tests
from tests.helpers import make_env

from lib import cli, deliver, demo, engine, registry, statuspage

DOC_NETS = ("203.0.113.", "192.0.2.", "198.51.100.")
INCIDENT = "New software: Sync Helper: 1 launch agent, 1 listening port, 1 login item"


@contextlib.contextmanager
def throwaway_folders():
    """Record every temp folder made inside the block. Other test runs share
    the temp directory, so looking at what is in it would prove nothing."""
    made, real = [], tempfile.mkdtemp

    def recording(*args, **kw):
        made.append(real(*args, **kw))
        return made[-1]
    with mock.patch.object(tempfile, "mkdtemp", side_effect=recording):
        yield made


class Demo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = tempfile.mkdtemp(prefix="watch-demo-test-")
        cls.checks_before = dict(registry.CHECKS)
        cls.advice_before = dict(deliver._ADVICE)
        cls.hooks_before = (engine.load_checks, cli._open)
        with throwaway_folders() as made:
            cls.data = demo.build(cls.out)
        cls.scraps = made
        cls.files = {}
        for name in demo.FILES:
            with open(os.path.join(cls.out, name), encoding="utf-8") as f:
                cls.files[name] = f.read()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.out, ignore_errors=True)

    def states(self):
        return dict((c["id"], c["state"]) for c in self.data["checks"])

    # ---------------------------------------------------------- the files

    def test_it_writes_the_five_files(self):
        self.assertEqual(sorted(os.listdir(self.out)), sorted(demo.FILES))
        self.assertEqual(sorted(demo.FILES), ["daily-report.txt", "status.html", "status.txt", "urgent-alert.txt",
                                              "weekly-report.txt"])
        for name, text in self.files.items():
            self.assertGreater(len(text), 300, name)
        self.assertTrue(self.files["status.html"].startswith("<!DOCTYPE html>"))
        self.assertTrue(self.files["urgent-alert.txt"].startswith("Subject: URGENT: " + INCIDENT + "\n\n"))
        self.assertTrue(self.files["daily-report.txt"].startswith("Subject: tsd-defense report: "))
        self.assertTrue(self.files["weekly-report.txt"].startswith("Subject: tsd-defense weekly: "))
        self.assertTrue(self.files["status.txt"].startswith("tsd-defense status, 2027-01-14 16:17"))

    def test_the_page_is_the_one_the_real_renderer_makes_from_that_ledger(self):
        self.assertEqual(self.files["status.html"], statuspage.render(self.data))
        self.assertTrue(self.data["demo"])
        self.assertIn('<span class="demo">demo data</span>', self.files["status.html"])
        self.assertIn('<html lang="en">\n', self.files["status.html"], "a sample page never claims to be live")

    def test_the_page_is_inert_and_holds_no_web_address(self):
        page = self.files["status.html"]
        s = page_tests.shape(page)
        self.assertEqual((s.errors, s.stack), ([], []))
        self.assertEqual(set(s.tags) - page_tests.TAGS, set())
        self.assertEqual(s.tags.count("script"), 1)
        self.assertEqual("".join(s.script), statuspage.JS)
        for tag, name, value in s.attrs:
            self.assertFalse(name.startswith("on"), name)
            self.assertNotIn(name, page_tests.LOADERS)
            if name == "href":
                self.assertTrue(value.startswith("#"), value)
        self.assertIsNone(re.search(r"(?i)https?://", page))
        self.assertIn("hxxps://downloads[.]example[.]test/synchelper-2.4.pkg", page, "the one address is defanged")

    def test_the_copy_shown_on_the_web_is_this_page(self):
        hosted = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "index.html")
        if not os.path.exists(hosted):
            self.skipTest("this copy has no docs folder")
        with open(hosted, encoding="utf-8") as f:
            self.assertEqual(f.read(), self.files["status.html"], "run python3 -I tools/update_docs.py")

    def test_two_builds_are_the_same_byte_for_byte(self):
        other = tempfile.mkdtemp(prefix="watch-demo-test-")
        self.addCleanup(shutil.rmtree, other, True)
        env = make_env()
        before = "\n".join(env.db.iterdump())
        state_files = sorted(os.listdir(str(env.paths.home)))
        shown = io.StringIO()
        with contextlib.redirect_stdout(shown):
            rc = demo.demo(env, [other])
        self.assertEqual(rc, 0)
        for name in demo.FILES:
            with open(os.path.join(other, name), encoding="utf-8") as f:
                self.assertEqual(f.read(), self.files[name], name)
            self.assertIn(os.path.join(other, name), shown.getvalue())
        # The command was handed a real ledger. It must not have used it.
        self.assertEqual("\n".join(env.db.iterdump()), before)
        self.assertEqual(sorted(os.listdir(str(env.paths.home))), state_files)

    # ------------------------------------------------- nothing left behind

    def test_the_real_checks_and_hooks_are_back_afterwards(self):
        self.assertEqual(set(registry.CHECKS), set(self.checks_before))
        for cid, chk in self.checks_before.items():
            self.assertIs(registry.CHECKS[cid], chk)
        self.assertEqual((engine.load_checks, cli._open), self.hooks_before)
        self.assertEqual(deliver._ADVICE, self.advice_before)

    def test_they_come_back_even_when_the_build_fails(self):
        marker = registry.Check("test.marker", lambda ctx: [], "quick", False, "Marker", "test-marker", "mac", None)
        registry.CHECKS["test.marker"] = marker
        self.addCleanup(registry.CHECKS.pop, "test.marker", None)
        hooks = (engine.load_checks, cli._open)
        with mock.patch.object(demo, "_agenda", return_value=[]), throwaway_folders() as made:
            with self.assertRaises(RuntimeError):
                demo.build(os.path.join(self.out, "never"))
        self.assertIs(registry.CHECKS.get("test.marker"), marker)
        self.assertEqual((engine.load_checks, cli._open), hooks)
        self.assertFalse(os.path.exists(os.path.join(self.out, "never")), "no half-written folder")
        self.assertEqual([p for p in made if os.path.exists(p)], [])

    def test_the_throwaway_ledger_is_gone(self):
        self.assertEqual(len(self.scraps), 1)
        self.assertIn("tsd-defense-demo-", os.path.basename(self.scraps[0]))
        self.assertFalse(os.path.exists(self.scraps[0]))

    def test_the_command_is_registered_and_defaults_to_demo_out(self):
        fn, helptext = registry.COMMANDS["demo"]
        self.assertIs(fn, demo.demo)
        self.assertTrue(helptext)
        with mock.patch.object(demo, "build") as build, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(demo.demo(None, []), 0)
        build.assert_called_once_with(os.path.abspath("demo-out"))

    # ------------------------------------------------- what the month holds

    def test_one_urgent_incident_from_one_invented_signer(self):
        urgent = [i for i in self.data["items"] if i["severity"] == "urgent"]
        self.assertEqual(len(urgent), 1)
        inc = urgent[0]
        self.assertEqual(self.data["items"][0], inc, "most severe first")
        self.assertTrue(inc["incident"])
        self.assertEqual(inc["title"], INCIDENT)
        self.assertEqual(sorted(m["check_id"] for m in inc["members"]),
                         ["mac.launch_items", "mac.listening_ports", "mac.login_items"])
        self.assertEqual(inc["state"], "told", "the alert went out and nobody has answered")
        self.assertIn(["Signed by", "Example Software Ltd (team TEAM000001), no notarization"], inc["evidence"])
        self.assertEqual(self.data["need"]["urgent"], 1)
        self.assertEqual(self.data["budget"]["urgent_week"], 1)
        alert = self.files["urgent-alert.txt"]
        for m in inc["members"]:
            self.assertIn("%s  [#%d]" % (m["title"], m["id"]), alert)
        self.assertIn("Nothing was changed on its own.", alert)
        self.assertIn("1 urgent item needs you", self.files["status.html"])
        self.assertIn('<body class="is-urgent">', self.files["status.html"])

    def test_a_few_high_items_and_some_notes(self):
        self.assertGreaterEqual(self.data["listed"]["high"], 3)
        self.assertGreaterEqual(self.data["listed"]["note"], 3)
        titles = [i["title"] for i in self.data["items"]]
        self.assertIn("The certificate for shop.example.test expires in 9 days", titles)
        self.assertIn("Example Tab Sorter can now read every site", titles)
        self.assertIn("Alerts are not getting out by webhook", titles)
        states = dict((i["title"], i["state"]) for i in self.data["items"])
        self.assertEqual(states["The certificate for shop.example.test expires in 9 days"], "acked")
        self.assertEqual(states["Example Tab Sorter can now read every site"], "told")

    def test_one_blind_check_and_one_partly_blind_check(self):
        states = self.states()
        self.assertEqual([c for c, s in states.items() if s == "blind"], ["github.keys"])
        self.assertEqual([c for c, s in states.items() if s == "partial"], ["dns.records"])
        self.assertEqual(states["mac.launch_items"], "urgent")
        self.assertNotIn("stale", states.values())
        self.assertNotIn("new", states.values())
        self.assertGreaterEqual(sum(1 for s in states.values() if s == "ok"), 40)
        reasons = dict((c["id"], c["reason"]) for c in self.data["checks"])
        self.assertIn("HTTP 403", reasons["github.keys"])
        self.assertIn("shop.example.test", reasons["dns.records"])
        self.assertIn("CHECKS THAT CANNOT SEE", self.files["status.txt"])
        self.assertIn("dns.records is partly blind", self.files["daily-report.txt"])

    def test_the_fake_checks_cover_the_real_areas(self):
        areas = set(c["area"] for c in self.data["checks"])
        self.assertTrue({"mac", "browser", "agent", "secrets", "github", "vercel", "sites", "dns", "mail"} <= areas)
        self.assertGreaterEqual(len(self.data["checks"]), 40)
        self.assertEqual(len(set(c["title"] for c in self.data["checks"])), len(self.data["checks"]))

    def test_an_ignored_false_alarm_and_a_cleared_condition(self):
        self.assertEqual(self.data["ignores"]["rules"], 1)
        self.assertGreaterEqual(self.data["ignores"]["hits"], 2)
        noise = dict((n["check_id"], n) for n in self.data["noise"])
        self.assertGreaterEqual(noise["mac.listening_ports"]["false"], 3)
        closed = dict((c["title"], c["how"]) for c in self.data["closed"])
        self.assertEqual(closed["The firewall is off"], "cleared by itself")
        self.assertEqual(closed["A line in shell history looks like an access key"], "marked false")
        self.assertIn("reported", closed.values())
        self.assertIn("Ignore rules: 1", self.files["weekly-report.txt"])
        self.assertIn("mac.listening_ports raised", self.files["weekly-report.txt"])

    def test_deliveries_with_one_channel_failing(self):
        kinds = [d["kind"] for d in self.data["deliveries"]]
        self.assertEqual(len(kinds), 8)
        self.assertEqual(kinds[0], "urgent")
        self.assertIn("daily", kinds)
        self.assertIn("weekly", kinds)
        channels = dict((c["channel"], c["state"]) for c in self.data["deliveries"][0]["channels"])
        self.assertEqual(channels, {"email": "sent", "notification": "sent", "webhook": "retrying"})
        self.assertEqual([f["channel"] for f in self.data["failing"]], ["webhook"])
        self.assertEqual(self.data["failing"][0]["error"], "the webhook answered 502")
        self.assertIn("<b>webhook is failing.</b>", self.files["status.html"])

    def test_it_reads_like_a_month_and_stays_inside_the_attention_budget(self):
        days = self.data["timeline"]
        busy = [d for d in days if d["urgent"] + d["high"] + d["note"]]
        self.assertGreaterEqual(len(busy), 18, "something small happens on most days")
        self.assertLess(len(busy), 30, "and some days nothing does")
        self.assertLessEqual(max(d["urgent"] + d["high"] + d["note"] for d in days), 6)
        self.assertEqual(sum(d["urgent"] for d in days), 2)
        self.assertLess(self.data["budget"]["per_day"], self.data["budget"]["per_day_target"])
        self.assertGreaterEqual(len(self.data["sweeps"]), 40, "a day of sweeps every fifteen minutes")
        self.assertEqual(self.data["config_errors"], [])

    # --------------------------------------------------- everything invented

    def test_every_name_in_every_file_is_invented(self):
        home = os.path.expanduser("~")
        for name, text in self.files.items():
            for mail in re.findall(r"[\w.+-]+@[\w.-]+\w", text):
                self.assertTrue(mail.endswith("example.test"), "%s: %s" % (name, mail))
            for host in re.findall(r"\b(?:[\w-]+\.)+(?:com|net|org|io|dev|app|ai|co|me|us)\b(?![\w.-])", text):
                self.fail("%s names a real-looking host: %s" % (name, host))
            for host in re.findall(r"\b(?:[\w-]+\.)+test\b", text):
                self.assertTrue(host == "example.test" or host.endswith(".example.test"), "%s: %s" % (name, host))
            for ip in re.findall(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])", text):
                self.assertTrue(ip.startswith(DOC_NETS), "%s: %s" % (name, ip))
            for team in re.findall(r"\b(?=[A-Z0-9]*[0-9])(?=[A-Z0-9]*[A-Z])[A-Z0-9]{10}\b", text):
                self.assertIn(team, ("TEAM000001", "TEAM000002"), name)
            for bundle in re.findall(r"\bcom\.[a-z0-9-]+\.[\w.-]+", text):
                self.assertTrue(bundle.startswith("com.example."), "%s: %s" % (name, bundle))
            for path in ("/Users/", "/home/", "/private/", "/var/folders", tempfile.gettempdir(), "tsd-defense-demo-"):
                self.assertNotIn(path, text, name)
            if len(home) > 3:
                self.assertNotIn(home, text, name)
        self.assertIn("TEAM000001", self.files["status.html"])
        self.assertIn("com.example.synchelper.agent", self.files["urgent-alert.txt"])

    def test_the_demo_makes_no_real_call(self):
        """Every door the engine is given is a fake that answers from the
        script. Anything outside the script is refused."""
        clock = demo._Clock(0)
        world = demo._World(clock)
        self.assertEqual(world.run(["/usr/bin/whoami"]).rc, 127)
        self.assertEqual(world.run(["/usr/bin/security", "find-generic-password", "-s", "login", "-w"]).out.strip(),
                         "demo-only")
        with self.assertRaises(Exception):
            world.http("https://api.example.test/anything")
        self.assertEqual(world.http(demo.CONTROL)[0], 200)


if __name__ == "__main__":
    unittest.main()
