"""The status page: what it shows, and what no finding can make it do."""
import base64
import hashlib
import json
import os
import re
import stat
import unittest
from html.parser import HTMLParser
from unittest import mock

from tests.helpers import FakeHTTP, FakeRun, make_check, make_env

from lib import cli, deliver, engine, registry, state, status, statuspage
from lib.registry import Finding
from lib.util import Blind

CREED = "It reports. It never changes anything on its own."
EVIL = '<script>alert(1)</script>"><img src=x onerror=alert(2)>\'</style><style>*{display:none}'
URL = "https://evil.example.test/x?y=1 and http://203.0.113.9/drop"

# The only elements the page is made of. Anything else in the output means
# text from the ledger was read as markup.
TAGS = set("html head meta title style body p div header main section footer article h1 h2 h3 h4 span b i a ul li "
           "dl dt dd code time table thead tbody tr th td svg g rect line script".split())
EMPTY = set("meta rect line".split())
LOADERS = ("style", "src", "srcset", "action", "formaction", "xmlns", "background", "poster", "data", "ping", "xlink:href")


class Shape(HTMLParser):
    """Every tag and attribute in a page, with a check that tags nest."""

    def __init__(self):
        HTMLParser.__init__(self, convert_charrefs=True)
        self.tags, self.attrs, self.stack, self.errors = [], [], [], []
        self.script, self.style, self.text = [], [], []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.attrs.extend((tag, k, v) for k, v in attrs)
        if tag not in EMPTY:
            self.stack.append(tag)

    def handle_startendtag(self, tag, attrs):
        self.tags.append(tag)
        self.attrs.extend((tag, k, v) for k, v in attrs)

    def handle_endtag(self, tag):
        if self.stack and self.stack[-1] == tag:
            self.stack.pop()
        else:
            self.errors.append("</%s> while inside %s" % (tag, self.stack[-3:]))

    def handle_data(self, data):
        inside = self.stack[-1] if self.stack else ""
        {"script": self.script, "style": self.style}.get(inside, self.text).append(data)


def shape(page):
    s = Shape()
    s.feed(page)
    s.close()
    return s


def csp_hash(text):
    return "'sha256-%s'" % base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode("ascii")


class PageCase(unittest.TestCase):
    """Each test gets an empty check registry and puts the real one back."""

    def setUp(self):
        saved = dict(registry.CHECKS)
        registry.CHECKS.clear()

        def restore():
            registry.CHECKS.clear()
            registry.CHECKS.update(saved)
        self.addCleanup(restore)

    def check(self, id, answer=None, **kw):
        """Register a check. `answer` is a list of findings, an exception to
        raise, or a function of ctx."""
        def fn(ctx):
            if callable(answer):
                return answer(ctx)
            if isinstance(answer, Exception):
                raise answer
            return list(answer or [])
        chk = make_check(fn, id=id, **kw)
        registry.CHECKS[id] = chk
        return chk

    def page(self, env):
        return statuspage.render(statuspage.collect(env))

    def assert_inert(self, page):
        """The page is its own markup and nothing else, and can load nothing."""
        s = shape(page)
        self.assertEqual(s.errors, [])
        self.assertEqual(s.stack, [])
        self.assertEqual(set(s.tags) - TAGS, set())
        self.assertEqual(s.tags.count("script"), 1)
        self.assertEqual("".join(s.script), statuspage.JS)
        self.assertEqual(s.tags.count("style"), 1)
        self.assertEqual("".join(s.style), statuspage.CSS)
        for tag, name, value in s.attrs:
            where = "<%s %s=%r>" % (tag, name, value)
            self.assertFalse(name.startswith("on"), where)
            self.assertNotIn(name, LOADERS, where)
            if name == "href":
                self.assertTrue(value.startswith("#"), where)
        self.assertIsNone(re.search(r"https?://", page, re.I))
        self.assertIsNone(re.search(r"(?i)javascript:|url\(|@import", page))
        return s

    def state_of(self, env, check_id):
        return dict((c["id"], c["state"]) for c in statuspage.collect(env)["checks"])[check_id]


class EmptyLedger(PageCase):
    def test_no_checks_and_no_history_still_renders_a_finished_page(self):
        page = self.page(make_env())
        self.assertTrue(page.startswith("<!DOCTYPE html>"))
        s = self.assert_inert(page)
        self.assertEqual(s.tags.count("h1"), 1)
        self.assertIn("<title>tsd-defense: waiting</title>", page)
        for words in ("Nothing has run yet", "No checks are registered.", "Nothing is open.", "None has been raised yet.",
                      "Nothing was raised in these 30 days.", "Nothing to score yet.", "Nothing has been sent yet.",
                      "Nothing closed this week.", "No sweep has finished yet", CREED):
            self.assertIn(words, page)
        for section in ("field", "open", "days", "budget", "noise", "deliveries", "closed"):
            self.assertIn('<section class="sec" id="%s">' % section, page)

    def test_checks_that_have_not_run_wait_without_alarm(self):
        self.check("mac.firewall", title="Firewall")
        self.check("github.keys", title="GitHub deploy keys", every="daily")
        env = make_env()
        data = statuspage.collect(env)
        self.assertEqual([c["state"] for c in data["checks"]], ["new", "new"])
        page = statuspage.render(data)
        self.assert_inert(page)
        self.assertIn('<body class="is-quiet">', page)
        self.assertIn('<span class="lamp">Waiting</span>', page)
        self.assertEqual(page.count('class="c s-new" href='), 2)
        self.assertIn("not yet", page)

    def test_all_clear_says_so_in_one_sentence(self):
        env = make_env()
        for cid in ("mac.firewall", "mac.sip", "browser.extensions"):
            engine.run_check(env, self.check(cid))
        page = self.page(env)
        self.assertIn("<h1>All 3 checks are seeing and nothing is open.</h1>", page)
        self.assertIn('<span class="lamp">Quiet</span>', page)
        self.assertIn('<body class="is-quiet">', page)
        self.assertNotIn("s-urgent\" href", page)

    def test_the_line_about_never_changing_anything_is_always_there(self):
        env = make_env({"deliver": {"mode": "outbox"}})
        self.assertIn(CREED, self.page(env))
        engine.run_check(env, self.check("mac.launch_items", [Finding("a", "urgent", "New launch agent")]))
        self.assertIn(CREED, self.page(env))


class CheckStates(PageCase):
    def test_every_state_gets_its_own_lamp_and_a_readable_row(self):
        env = make_env()
        ok = self.check("mac.sip", title="System Integrity Protection")
        finding = self.check("mac.disk", [Finding("full", "note", "The disk is 91% full", kind="condition")],
                             title="Disk space")
        urgent = self.check("mac.filevault", [Finding("off", "urgent", "FileVault is off", kind="condition")],
                            title="FileVault disk encryption")
        blind = self.check("github.keys", Blind("the token was refused (HTTP 401)"), title="GitHub keys")

        def some(ctx):
            ctx.blind_part("shop.example.test", "the resolver did not answer")
            return []
        partial = self.check("dns.records", some, title="DNS records")
        stale = self.check("mac.firewall", title="Firewall")
        self.check("mail.reader", title="Account-security mail", tier="reader")
        self.check("sites.uptime", title="Site uptime", every="hourly")
        engine.run_check(env, stale)
        env.time.advance(3 * engine.AWAKE_INTERVAL["quick"] + 60)
        for chk in (ok, finding, urgent, blind, partial):
            engine.run_check(env, chk)
        data = statuspage.collect(env)
        states = dict((c["id"], c["state"]) for c in data["checks"])
        self.assertEqual(states, {
            "mac.sip": "ok", "mac.disk": "finding", "mac.filevault": "urgent", "github.keys": "blind",
            "dns.records": "partial", "mac.firewall": "stale", "mail.reader": "off", "sites.uptime": "new"})
        page = statuspage.render(data)
        s = self.assert_inert(page)
        cells = dict((v, None) for t, k, v in s.attrs if t == "a" and k == "class" and v.startswith("c s-"))
        self.assertEqual(set(cells), set("c s-" + st for st in states.values()))
        titles = [v for t, k, v in s.attrs if t == "a" and k == "title"]
        self.assertEqual(len(titles), 8, "one lamp for each check")
        by_id = dict((t.split(":", 1)[0], t) for t in titles)
        self.assertIn("System Integrity Protection. Seeing. Last good run", by_id["mac.sip"])
        self.assertIn("Blind since", by_id["github.keys"])
        self.assertIn("the token was refused (HTTP 401)", by_id["github.keys"])
        self.assertIn("Partly blind", by_id["dns.records"])
        self.assertIn("shop.example.test: the resolver did not answer", by_id["dns.records"])
        self.assertIn("Stale. Last good run 46 minutes ago.", by_id["mac.firewall"])
        self.assertIn("Has an urgent finding", by_id["mac.filevault"])
        self.assertIn("Switched off in the config", by_id["mail.reader"])
        self.assertIn("Has not run yet", by_id["sites.uptime"])
        # The list under the lamps says the same in text, one row per check.
        rows = [v for t, k, v in s.attrs if t == "li" and k == "id"]
        links = [v for t, k, v in s.attrs if t == "a" and k == "href" and v.startswith("#w-")]
        self.assertEqual(sorted(rows), sorted(set(rows)))
        self.assertEqual(len(rows), 8)
        self.assertTrue(set(links) <= set("#" + r for r in rows), "every lamp points at a row that exists")
        for words in ("FileVault disk encryption", "has an urgent finding", "blind since", "partly blind since",
                      "stale: too long without a good run", "switched off in the config", "1 listed finding"):
            self.assertIn(words, page)
        self.assertIn("1 urgent item needs you, and 3 of 7 checks are not reporting.", page)

    def test_checks_are_grouped_by_the_part_of_the_id_before_the_dot(self):
        env = make_env()
        for cid in ("vercel.team", "mac.sip", "zebra.stripes", "browser.policy", "mac.disk"):
            engine.run_check(env, self.check(cid))
        page = self.page(env)
        heads = re.findall(r'<div class="area"><h3>([^<]+)</h3><span class="k">(\d+)</span>', page)
        self.assertEqual(heads, [("mac", "2"), ("browser", "1"), ("vercel", "1"), ("zebra", "1")])

    def test_a_blind_check_is_not_reported_as_seeing(self):
        env = make_env()
        engine.run_check(env, self.check("mac.sip"))
        engine.run_check(env, self.check("github.keys", Blind("no network")))
        page = self.page(env)
        self.assertIn("<h1>Nothing needs you, but 1 of 2 checks is not reporting.</h1>", page)
        self.assertIn('<body class="is-look">', page)

    def test_an_owner_command_does_not_turn_every_lamp_stale(self):
        """`ack` opens the ledger without learning the boot time. The page
        reads it from what the last scheduled run wrote down."""
        env = make_env()
        engine.run_check(env, self.check("mac.sip"))
        state.meta_set(env.db, "boot", env.boot)
        env.boot = 0
        self.assertEqual(self.state_of(env, "mac.sip"), "ok")
        env.time.advance(3 * engine.AWAKE_INTERVAL["quick"] + 60)
        self.assertEqual(self.state_of(env, "mac.sip"), "stale")

    def test_a_check_that_left_the_code_keeps_its_row(self):
        env = make_env()
        engine.run_check(env, self.check("mac.old_check"))
        registry.CHECKS.clear()
        data = statuspage.collect(env)
        self.assertEqual([(c["id"], c["state"]) for c in data["checks"]], [("mac.old_check", "ok")])
        self.assert_inert(statuspage.render(data))


class OpenFindings(PageCase):
    def test_most_severe_first_with_id_age_and_top_evidence(self):
        env = make_env()
        evidence = [("Program", "/Applications/Example.app"), ("Signed by", "Example Software Ltd (TEAM000001)"),
                    ("Added", "2027-01-14 13:58"), ("Fourth line", "kept for show")]
        engine.run_check(env, self.check("agent.files", [Finding("n", "note", "New skill: example-notes",
                                                                  kind="condition")]))
        engine.run_check(env, self.check("browser.extensions", [
            Finding("h", "high", "New extension: Example Page Ruler", "It can read every site.", kind="condition",
                    evidence=evidence, advice="Open the extension's page.")]))
        env.time.advance(2 * 3600)
        engine.run_check(env, self.check("mac.filevault", [Finding("u", "urgent", "FileVault is off",
                                                                    kind="condition")]))
        env.time.advance(600)
        data = statuspage.collect(env)
        self.assertEqual([i["severity"] for i in data["items"]], ["urgent", "high", "note"])
        self.assertEqual(data["need"], {"urgent": 1, "high": 1, "note": 1})
        page = statuspage.render(data)
        self.assert_inert(page)
        order = [page.index(t) for t in ("FileVault is off", "New extension: Example Page Ruler",
                                         "New skill: example-notes")]
        self.assertEqual(order, sorted(order))
        high = env.db.execute("SELECT id FROM findings WHERE key='h'").fetchone()["id"]
        self.assertIn('<span class="m">#%d</span><a class="m" href="#w-browser-extensions">browser.extensions</a>'
                      % high, page)
        self.assertIn("<span>open for 2 h</span>", page)
        self.assertIn("<span>open for 10 min</span>", page)
        self.assertIn("<dt>Signed by</dt><dd>Example Software Ltd (TEAM000001)</dd>", page)
        self.assertIn("<dt>Added</dt>", page)
        self.assertNotIn("Fourth line", page, "three evidence lines, the rest is one `show` away")
        self.assertIn("<b>Advice</b> Open the extension&#x27;s page.", page)
        self.assertIn("<h1>1 urgent item needs you, 1 more to check today, and 2 of 3 checks are not reporting.</h1>",
                      page)
        self.assertIn('<body class="is-urgent">', page)

    def test_findings_from_one_signer_are_told_as_one_incident(self):
        env = make_env()
        grp = {"signer": "TEAM000001", "signer_name": "Example Software Ltd", "label": "Sync Helper"}
        engine.run_check(env, self.check("mac.launch_items", [
            Finding("a", "urgent", "New launch agent: com.example.synchelper.agent", group=dict(grp, what="launch agent"))]))
        engine.run_check(env, self.check("mac.login_items", [
            Finding("b", "high", "New login item: Sync Helper", group=dict(grp, what="login item"))]))
        engine.run_check(env, self.check("mac.listening_ports", [
            Finding("c", "high", "New listening port: synchelperd on 47213", group=dict(grp, what="listening port"))]))
        engine.run_check(env, self.check("mac.crontab", [Finding("d", "note", "A cron job was removed")]))
        data = statuspage.collect(env)
        self.assertEqual(len(data["items"]), 2)
        inc = data["items"][0]
        self.assertTrue(inc["incident"])
        self.assertEqual(inc["severity"], "urgent")
        self.assertEqual(inc["title"], "New software: Sync Helper: 1 launch agent, 1 listening port, 1 login item")
        self.assertEqual(len(inc["members"]), 3)
        self.assertEqual(data["listed"], {"urgent": 1, "high": 0, "note": 1})
        page = statuspage.render(data)
        self.assert_inert(page)
        self.assertEqual(page.count('<article class="it'), 2)
        for m in inc["members"]:
            self.assertIn('<span class="m">#%d</span>' % m["id"], page)
        states = dict((c["id"], c["state"]) for c in data["checks"])
        self.assertEqual(states["mac.launch_items"], "urgent")
        self.assertEqual(states["mac.login_items"], "finding")

    def test_an_alert_that_went_out_stays_lit_until_it_is_answered(self):
        """An event closes when its alert is delivered. The page must not go
        calm at that moment."""
        env = make_env({"deliver": {"mode": "outbox"}})
        engine.run_check(env, self.check("mac.launch_items", [Finding("a", "urgent", "New launch agent: com.example.x")]))
        deliver.urgent(env)
        deliver.flush(env)
        row = env.db.execute("SELECT * FROM findings WHERE key='a'").fetchone()
        self.assertEqual((row["status"], row["told"]), ("closed", 1))
        env.time.advance(2 * 3600)
        data = statuspage.collect(env)
        self.assertEqual([(i["title"], i["state"]) for i in data["items"]], [("New launch agent: com.example.x", "told")])
        page = statuspage.render(data)
        self.assertIn('<span class="lamp">Urgent</span>', page)
        self.assertIn("alerted 2 h ago, no answer yet", page)
        self.assertEqual(self.state_of(env, "mac.launch_items"), "urgent")
        cli._close(env, row, "ack")
        data = statuspage.collect(env)
        self.assertEqual(data["items"], [])
        self.assertEqual([(c["title"], c["how"]) for c in data["closed"]],
                         [("New launch agent: com.example.x", "acknowledged")])
        self.assertEqual(data["need"]["urgent"], 0)
        self.assertNotIn('<span class="lamp">Urgent</span>', statuspage.render(data))

    def test_a_told_alert_stops_waiting_after_a_week(self):
        env = make_env({"deliver": {"mode": "outbox"}})
        engine.run_check(env, self.check("mac.launch_items", [Finding("a", "high", "New launch agent: com.example.x")]))
        fid = env.db.execute("SELECT id FROM findings").fetchone()["id"]
        deliver.enqueue(env, "daily", "report", "body", [fid])
        deliver.flush(env)
        env.time.advance(6 * 86400)
        self.assertEqual(len(statuspage.collect(env)["items"]), 1)
        env.time.advance(2 * 86400)
        self.assertEqual(statuspage.collect(env)["items"], [])

    def test_a_told_note_goes_to_the_closed_list(self):
        env = make_env({"deliver": {"mode": "outbox"}})
        engine.run_check(env, self.check("agent.files", [Finding("n", "note", "New skill: example-notes")]))
        fid = env.db.execute("SELECT id FROM findings").fetchone()["id"]
        deliver.enqueue(env, "daily", "report", "body", [fid])
        deliver.flush(env)
        data = statuspage.collect(env)
        self.assertEqual(data["items"], [])
        self.assertEqual([(c["title"], c["how"]) for c in data["closed"]], [("New skill: example-notes", "reported")])
        self.assertIn("New skill: example-notes", statuspage.render(data))

    def test_acknowledged_and_cleared_conditions(self):
        env = make_env()
        answers = {"on": True}
        chk = self.check("mac.firewall", lambda ctx: [Finding("off", "high", "The firewall is off", kind="condition")]
                         if answers["on"] else [])
        engine.run_check(env, chk)
        env.db.execute("UPDATE findings SET status='acked'")
        data = statuspage.collect(env)
        self.assertEqual([(i["state"], i["severity"]) for i in data["items"]], [("acked", "high")])
        self.assertEqual(data["need"]["high"], 0, "an acknowledged condition is listed and no longer asks")
        page = statuspage.render(data)
        self.assertIn("acknowledged", page)
        self.assertIn('<span class="lamp">Quiet</span>', page)
        answers["on"] = False
        env.db.execute("UPDATE findings SET status='open'")
        engine.run_check(env, chk)
        data = statuspage.collect(env)
        self.assertEqual(data["items"], [])
        self.assertEqual([(c["title"], c["how"]) for c in data["closed"]], [("The firewall is off", "cleared by itself")])


class Escaping(PageCase):
    def test_a_finding_titled_as_a_script_renders_inert(self):
        env = make_env()
        engine.run_check(env, self.check("mac.launch_items", [
            Finding("x", "urgent", "<script>alert(1)</script>", "<script>alert(1)</script>", kind="condition",
                    evidence=[("<script>alert(1)</script>", "<script>alert(1)</script>")],
                    advice="<script>alert(1)</script>")], title="<script>alert(1)</script>"))
        page = self.page(env)
        s = self.assert_inert(page)
        self.assertEqual(page.count("<script"), 1, "the page's own script and no other")
        self.assertNotIn("<script>alert(1)", page)
        self.assertIn("<h4>&lt;script&gt;alert(1)&lt;/script&gt;</h4>", page)
        self.assertGreaterEqual(page.count("&lt;script&gt;alert(1)&lt;/script&gt;"), 6)
        self.assertIn("<script>alert(1)</script>", "".join(s.text), "it is shown as text, exactly as written")

    def test_text_from_a_check_cannot_break_out_of_anything(self):
        env = make_env({"deliver": {"mode": "outbox"}})
        grp = {"signer": "TEAM000001", "signer_name": EVIL, "label": EVIL}
        engine.run_check(env, self.check("mac.launch_items", [
            Finding("a", "urgent", "A " + EVIL, EVIL, evidence=[(EVIL, EVIL)], advice=EVIL,
                    group=dict(grp, what=EVIL)),
            Finding("b", "high", "B " + EVIL, EVIL, group=dict(grp, what="login item"))], title=EVIL))
        engine.run_check(env, self.check("github.keys", Blind(EVIL), title="Keys"))
        engine.run_check(env, self.check("dns.records", lambda ctx: ctx.blind_part(EVIL, EVIL) or [], title="DNS"))
        deliver.urgent(env)
        deliver.flush(env)
        data = statuspage.collect(env, config_errors=[EVIL])
        s = self.assert_inert(statuspage.render(data))
        self.assertNotIn("img", s.tags)
        self.assertIn("alert(1)", "".join(s.text))

    def test_text_put_straight_into_the_ledger_is_escaped_on_the_way_out(self):
        """Escaping happens when the page is written. It does not lean on
        anything having been cleaned when it was stored."""
        env = make_env({"deliver": {"mode": "outbox"}})
        grp = {"signer": "TEAM000001", "signer_name": "x", "label": "x"}
        engine.run_check(env, self.check("mac.launch_items", [
            Finding("a", "urgent", "a", "d", evidence=[("k", "v")], group=dict(grp, what="launch agent")),
            Finding("b", "high", "b", "d", group=dict(grp, what="login item")),
            Finding("c", "note", "c", kind="condition")]))
        engine.run_check(env, self.check("github.keys", Blind("x")))
        deliver.urgent(env)
        deliver.flush(env)
        db = env.db
        db.execute("UPDATE findings SET title=?, detail=?, evidence=?, advice=?, grp=?",
                   (EVIL, EVIL, json.dumps([[EVIL, EVIL]]), EVIL, json.dumps({"signer": "TEAM000001", "what": EVIL})))
        db.execute("UPDATE incidents SET label=?", (EVIL,))
        db.execute("UPDATE checks SET reason=?", (EVIL,))
        db.execute("UPDATE deliveries SET subject=?, last_error=?, channel=?, kind=?", (EVIL, EVIL, EVIL, EVIL))
        db.execute("UPDATE runs SET summary=?, trigger=?", (EVIL, EVIL))
        db.execute("INSERT INTO runs (started, finished, trigger, summary) VALUES (?,?,?,?)",
                   (env.now() - 5, env.now(), EVIL, EVIL))
        db.execute("INSERT INTO checks (check_id, state, reason, last_run, last_ok) VALUES (?,?,?,?,?)",
                   (EVIL, "blind", EVIL, env.now(), env.now()))
        db.execute("INSERT INTO deliveries (channel, kind, subject, body, created, attempts, last_error) "
                   "VALUES (?,?,?,?,?,?,?)", (EVIL, EVIL, EVIL, EVIL, env.now(), 3, EVIL))
        db.execute("INSERT INTO raised (check_id, severity, at) VALUES (?,?,?)", (EVIL, "high", env.now()))
        state.meta_set(db, "demo", "1")
        data = statuspage.collect(env, config_errors=[EVIL])
        self.assertTrue(data["items"] and data["deliveries"] and data["failing"] and data["noise"])
        s = self.assert_inert(statuspage.render(data))
        self.assertNotIn("img", s.tags)
        ids = [v for t, k, v in s.attrs if k == "id"]
        self.assertEqual(len(ids), len(set(ids)))
        for v in ids:
            self.assertTrue(re.match(r"^[A-Za-z0-9_-]+$", v), v)

    def test_evidence_that_is_not_a_list_of_pairs_is_dropped(self):
        env = make_env()
        engine.run_check(env, self.check("mac.disk", [Finding("a", "high", "Odd one", kind="condition")]))
        for bad in ("not json", json.dumps({"a": 1}), json.dumps([1, [2], ["k", "v", "extra"], ["ok", "yes"]])):
            env.db.execute("UPDATE findings SET evidence=?", (bad,))
            self.assert_inert(self.page(env))
        self.assertIn("<dt>ok</dt><dd>yes</dd>", self.page(env))

    def test_no_web_address_survives_as_a_link_or_as_text(self):
        env = make_env({"deliver": {"mode": "outbox"}})
        engine.run_check(env, self.check("mac.launch_items", [
            Finding("a", "urgent", "Runs " + URL, URL, evidence=[("Downloaded from", URL)], advice=URL)], title=URL))
        engine.run_check(env, self.check("github.keys", Blind(URL)))
        deliver.urgent(env)
        deliver.flush(env)
        db = env.db
        db.execute("UPDATE findings SET title=?, detail=?, evidence=?, advice=?",
                   ("Raw " + URL, URL, json.dumps([["From", URL]]), URL))
        db.execute("UPDATE checks SET reason=?", (URL,))
        db.execute("UPDATE deliveries SET subject=?, last_error=?", (URL, URL))
        page = statuspage.render(statuspage.collect(env, config_errors=[URL]))
        self.assert_inert(page)
        self.assertIsNone(re.search(r"(?i)https?:", page))
        self.assertIn("hxxps://evil[.]example[.]test/x?y=1", page)
        self.assertIn("hxxp://203[.]0[.]113[.]9/drop", page)


class NothingLoads(PageCase):
    def test_the_policy_pins_the_one_style_and_the_one_script(self):
        page = self.page(make_env())
        policy = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)">', page).group(1)
        rules = dict((r.split()[0], r.split()[1:]) for r in policy.split("; "))
        style = re.findall(r"<style>(.*?)</style>", page, re.S)
        script = re.findall(r"<script>(.*?)</script>", page, re.S)
        self.assertEqual((len(style), len(script)), (1, 1))
        self.assertEqual(rules["default-src"], ["'none'"])
        self.assertEqual(rules["style-src"], [csp_hash(style[0])])
        self.assertEqual(rules["script-src"], [csp_hash(script[0])])
        for name in ("img-src", "connect-src", "font-src", "media-src", "object-src", "frame-src", "base-uri",
                     "form-action"):
            self.assertEqual(rules[name], ["'none'"], name)
        for word in ("unsafe", "http", "data:", "*", "self"):
            self.assertNotIn(word, policy)
        self.assertLess(page.index("Content-Security-Policy"), page.index("<style>"), "the policy comes first")

    def test_the_stylesheet_and_script_reach_for_nothing(self):
        for text in (statuspage.CSS, statuspage.JS):
            self.assertIsNone(re.search(r"(?i)url\(|@import|https?:|//|fetch|XMLHttp|import\(|eval|src\b", text))
        self.assertLess(len(statuspage.JS.strip().splitlines()), 8, "a few lines of script and no more")

    def test_a_live_page_knows_when_it_was_written_and_a_demo_page_does_not_pretend(self):
        env = make_env()
        page = self.page(env)
        self.assertIn('<html lang="en" data-written="%d" data-max="3600">' % env.now(), page)
        self.assertIn('<meta http-equiv="refresh" content="300">', page)
        self.assertNotIn("demo data", page)
        state.meta_set(env.db, "demo", "1")
        page = self.page(env)
        self.assertIn('<html lang="en">', page)
        self.assertNotIn("http-equiv=\"refresh\"", page)
        self.assertIn('<span class="demo">demo data</span>', page)
        self.assert_inert(page)


class Writing(PageCase):
    def test_the_file_is_owner_only(self):
        env = make_env()
        path = statuspage.write(env)
        self.assertEqual(str(path), str(env.paths.status_html))
        self.assertEqual(stat.S_IMODE(os.stat(str(path)).st_mode), 0o600)
        with open(str(path), encoding="utf-8") as f:
            self.assertEqual(f.read(), self.page(env))
        self.assertEqual([n for n in os.listdir(str(path.parent)) if n.endswith(".tmp")], [])

    def test_a_looser_file_already_there_is_replaced_by_an_owner_only_one(self):
        env = make_env()
        path = env.paths.status_html
        with open(str(path), "w") as f:
            f.write("old")
        os.chmod(str(path), 0o644)
        old = os.umask(0)
        try:
            statuspage.write(env)
        finally:
            os.umask(old)
        self.assertEqual(stat.S_IMODE(os.stat(str(path)).st_mode), 0o600)
        with open(str(path)) as f:
            self.assertTrue(f.read().startswith("<!DOCTYPE html>"))

    def test_a_failed_write_keeps_the_old_page_and_leaves_no_scrap(self):
        env = make_env()
        path = statuspage.write(env)
        with open(str(path)) as f:
            before = f.read()
        engine.run_check(env, self.check("mac.sip"))
        with mock.patch.object(statuspage.os, "replace", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                statuspage.write(env)
        with open(str(path)) as f:
            self.assertEqual(f.read(), before)
        self.assertEqual([n for n in os.listdir(str(path.parent)) if n.endswith(".tmp")], [])

    def test_the_text_snapshot_writes_the_page_too(self):
        env = make_env()
        engine.run_check(env, self.check("mac.sip", title="System Integrity Protection"))
        status.write(env)
        with open(str(env.paths.status_html)) as f:
            self.assertIn("System Integrity Protection", f.read())
        self.assertEqual(stat.S_IMODE(os.stat(str(env.paths.status_html)).st_mode), 0o600)


class Numbers(PageCase):
    def test_thirty_days_of_findings_by_day_and_severity(self):
        env = make_env()
        box = {"out": []}
        chk = self.check("mac.launch_items", lambda ctx: box["out"])

        def raise_(key, severity):
            box["out"] = [Finding(key, severity, "Finding %s" % key)]
            engine.run_check(env, chk)
        raise_("too-old", "urgent")
        env.time.advance(31 * 86400)
        raise_("a", "note")
        raise_("b", "high")
        env.time.advance(3 * 86400)
        raise_("c", "urgent")
        raise_("d", "note")
        raise_("e", "note")
        data = statuspage.collect(env)
        days = data["timeline"]
        self.assertEqual(len(days), 30)
        self.assertEqual([days[-1][s] for s in ("urgent", "high", "note")], [1, 0, 2])
        self.assertEqual([days[-4][s] for s in ("urgent", "high", "note")], [0, 1, 1])
        self.assertEqual(sum(d["urgent"] + d["high"] + d["note"] for d in days), 5, "day 31 is off the chart")
        self.assertTrue(all(b["start"] - a["start"] in (82800, 86400, 90000) for a, b in zip(days, days[1:])))
        page = statuspage.render(data)
        self.assertIn("5 raised: 1 urgent, 1 to check, 3 notes", page)
        self.assertEqual(page.count('<rect class="b-u"'), 1)
        self.assertEqual(page.count('<rect class="b-h"'), 1)
        self.assertEqual(page.count('<rect class="b-n"'), 2)

    def test_the_attention_budget_against_its_targets(self):
        env = make_env()
        box = {"out": []}
        chk = self.check("mac.launch_items", lambda ctx: box["out"])
        data = statuspage.collect(env)
        self.assertEqual((data["budget"]["urgent_target"], data["budget"]["per_day_target"]), (1, 5))
        page = statuspage.render(data)
        self.assertEqual(page.count("Within the target."), 2)
        self.assertIn("Target: 1 or fewer.", page)
        self.assertIn("Target: 5 or fewer.", page)
        box["out"] = [Finding("old", "urgent", "Old one")]
        engine.run_check(env, chk)
        env.time.advance(8 * 86400)
        for i in range(2):
            box["out"] = [Finding("u%d" % i, "urgent", "Urgent %d" % i)]
            engine.run_check(env, chk)
        for i in range(5):
            box["out"] = [Finding("n%d" % i, "note", "Note %d" % i)]
            engine.run_check(env, chk)
        data = statuspage.collect(env)
        self.assertEqual(data["budget"]["urgent_week"], 2)
        self.assertAlmostEqual(data["budget"]["per_day"], 1.0)
        self.assertEqual(data["budget"]["today"], 7)
        page = statuspage.render(data)
        self.assertEqual(page.count("<b>Over the target.</b>"), 1)
        self.assertEqual(page.count("Within the target."), 1)
        self.assertIn("7 raised today.", page)

    def test_noise_per_check_raised_and_marked_false(self):
        env = make_env()
        box = {"out": []}
        noisy = self.check("mac.listening_ports", lambda ctx: box["out"])
        for i in range(6):
            box["out"] = [Finding("p%d" % i, "high", "New listening port %d" % (3000 + i))]
            engine.run_check(env, noisy)
        for row in env.db.execute("SELECT * FROM findings ORDER BY id LIMIT 4").fetchall():
            cli._close(env, row, "false")
        engine.run_check(env, self.check("mac.crontab", [Finding("a", "note", "A cron job was removed")]))
        data = statuspage.collect(env)
        self.assertEqual(data["noise"][0], {"check_id": "mac.listening_ports", "raised": 6, "false": 4,
                                            "mostly_false": True})
        self.assertEqual(data["noise"][1]["check_id"], "mac.crontab")
        page = statuspage.render(data)
        self.assertIn('<td><code>mac.listening_ports</code></td><td class="num">6</td><td class="num">4</td>', page)
        self.assertIn("<code>checks.mac.listening_ports.max_severity</code>", page)
        self.assertEqual(sorted(c["how"] for c in data["closed"]), ["marked false"] * 4)

    def test_ignore_rules_and_what_they_hid(self):
        env = make_env()
        env.db.execute("INSERT INTO ignores (check_id, pattern, reason, created, hits) VALUES (?,?,?,?,?)",
                       ("mac.listening_ports", "port: node on", "dev servers", env.now(), 3))
        env.db.execute("INSERT INTO ignores (check_id, pattern, reason, created, expires, hits) VALUES (?,?,?,?,?,?)",
                       ("mac.crontab", "an expired rule", "", env.now() - 10, env.now() - 5, 9))
        data = statuspage.collect(env)
        self.assertEqual(data["ignores"], {"rules": 1, "hits": 3})
        self.assertIn("<b>1 ignore rule</b> has hidden 3 findings so far.", statuspage.render(data))

    def test_recent_deliveries_and_a_channel_that_is_failing(self):
        hook = "https://hooks.example.test/alerts"
        run = FakeRun({("/usr/bin/security", "find-generic-password", "-s", "demo-webhook"): hook + "\n",
                       "/usr/bin/osascript": ""})
        http = FakeHTTP({hook: (200, {})})
        env = make_env({"deliver": {"mode": "live", "notification": True,
                                    "webhook": {"enabled": True, "keychain_service": "demo-webhook"}}},
                       run=run, http=http)
        deliver.enqueue(env, "weekly", "tsd-defense weekly: 3 checks reporting", "body", [])
        deliver.flush(env)
        env.time.advance(3600)
        http.table[hook] = (502, {})
        engine.run_check(env, self.check("mac.launch_items", [Finding("a", "urgent", "New launch agent: com.example.x")]))
        deliver.urgent(env)
        for _ in range(3):
            deliver.flush(env)
            env.time.advance(1800)
        data = statuspage.collect(env)
        self.assertEqual([d["kind"] for d in data["deliveries"]], ["urgent", "weekly"])
        urgent = dict((c["channel"], c) for c in data["deliveries"][0]["channels"])
        self.assertEqual(urgent["notification"]["state"], "sent")
        self.assertEqual((urgent["webhook"]["state"], urgent["webhook"]["attempts"]), ("retrying", 3))
        self.assertEqual(data["deliveries"][1]["channels"], [{"channel": "webhook", "state": "sent", "attempts": 1,
                                                              "error": ""}])
        self.assertEqual(len(data["failing"]), 1)
        f = data["failing"][0]
        self.assertEqual((f["channel"], f["waiting"], f["gave_up"], f["tries"]), ("webhook", 1, 0, 3))
        self.assertEqual(f["error"], "the webhook answered 502")
        page = statuspage.render(data)
        self.assert_inert(page)
        self.assertIn("<b>webhook is failing.</b> 1 message waiting since ", page)
        self.assertIn("3 tries so far. Last error: the webhook answered 502.", page)
        self.assertIn('<span class="bad">webhook retrying, 3 tries</span>', page)
        self.assertIn("<span>notification sent</span>", page)
        self.assertIn("Alerts are not getting out by webhook", page, "the monitor's own finding is listed too")
        env.db.execute("UPDATE deliveries SET gave_up=1 WHERE delivered_at IS NULL")
        data = statuspage.collect(env)
        self.assertEqual((data["failing"][0]["waiting"], data["failing"][0]["gave_up"]), (0, 1))
        self.assertIn("<b>webhook gave up</b> on 1 message.", statuspage.render(data))

    def test_only_the_last_eight_messages_are_listed(self):
        env = make_env({"deliver": {"mode": "outbox"}})
        for i in range(11):
            deliver.enqueue(env, "daily", "report %d" % i, "body", [])
            env.time.advance(86400)
        deliver.flush(env)
        data = statuspage.collect(env)
        self.assertEqual([d["subject"] for d in data["deliveries"]], ["report %d" % i for i in range(10, 2, -1)])
        self.assertEqual(data["failing"], [])

    def test_a_broken_config_stops_the_page_from_looking_calm(self):
        env = make_env()
        engine.run_check(env, self.check("mac.sip"))
        page = statuspage.render(statuspage.collect(env, config_errors=["unknown key deliver.emial"]))
        self.assertIn('<span class="lamp">Stopped</span>', page)
        self.assertIn('<body class="is-urgent">', page)
        self.assertIn("Nothing is being checked until the config file is fixed.", page)
        self.assertIn("<li>unknown key deliver.emial</li>", page)
        # status.write() does not pass its errors on, so the page looks for itself.
        with open(str(env.paths.config), "w") as f:
            f.write('{"tiers": ["mac"], "no_such_key": 1}')
        page = self.page(env)
        self.assertIn('<span class="lamp">Stopped</span>', page)
        self.assertIn("no_such_key", page)
        env.config_errors = []
        self.assertIn('<span class="lamp">Quiet</span>', self.page(env), "errors the caller already has win")


class PlainData(PageCase):
    def test_collect_returns_plain_data_and_render_needs_nothing_else(self):
        env = make_env({"deliver": {"mode": "outbox"}})
        grp = {"signer": "TEAM000001", "signer_name": "Example Software Ltd", "label": "Sync Helper"}
        engine.run_check(env, self.check("mac.launch_items", [
            Finding("a", "urgent", "New launch agent", evidence=[("Program", "~/x")], group=dict(grp, what="launch agent")),
            Finding("b", "high", "New login item", group=dict(grp, what="login item"))]))
        engine.run_check(env, self.check("github.keys", Blind("no token")))
        deliver.urgent(env)
        deliver.flush(env)
        data = statuspage.collect(env)
        again = json.loads(json.dumps(data))
        page = statuspage.render(data)
        self.assertEqual(statuspage.render(again), page)
        self.assertEqual(statuspage.render(data), page)
        env.db.close()
        self.assertEqual(statuspage.render(again), page, "render reads no database")

    def test_collect_changes_nothing(self):
        env = make_env({"deliver": {"mode": "outbox"}})
        engine.run_check(env, self.check("mac.launch_items", [Finding("a", "urgent", "New launch agent")]))
        deliver.urgent(env)
        before = "\n".join(env.db.iterdump())
        statuspage.collect(env)
        self.page(env)
        self.assertEqual("\n".join(env.db.iterdump()), before)


if __name__ == "__main__":
    unittest.main()
