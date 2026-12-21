"""DNS checks. dig, the web and RDAP are hand-written fakes over invented names."""
import time
import unittest

from tests.helpers import FakeHTTP, FakeRun, make_env, open_findings

from lib import engine, registry
from lib.util import Blind, Cmd
import checks.dns  # noqa: F401  (registers the checks)

RECORDS, EXPIRY = registry.CHECKS["dns.records"], registry.CHECKS["dns.expiry"]
ONE, TWO = "example.test", "shop-example.test"
NOW = 1800000000  # the test clock: 2027-01-15 08:00 UTC
DAY = 86400
HEADER = {"name": "Server", "contains": "ExampleHost"}
AS_PROVIDER = (200, b"<html>hello</html>", {"server": "ExampleHost", "content-type": "text/html"})
AS_STRANGER = (200, b"<html>parked</html>", {"server": "nginx"})
TIMEOUT = Cmd(9, ";; connection timed out; no servers could be reached\n", "")
SHORT = ["+short", "+time=5", "+tries=1"]
STATUS = ["+noall", "+comments", "+time=5", "+tries=1"]


class Zone(object):
    """A fake dig. `records` maps (type, name) to the lines of a short answer."""

    def __init__(self):
        self.records = {}
        for name in (ONE, TWO):
            self.records.update({
                ("NS", name): ["ns1.dns-host.example.", "ns2.dns-host.example."],
                ("MX", name): ["10 mx1.mail-host.example.", "20 mx2.mail-host.example."],
                ("TXT", name): ['"v=spf1 include:_spf.mail-host.example ~all"', '"site-verification=abc123"'],
                ("TXT", "_dmarc." + name): ['"v=DMARC1; p=reject; rua=mailto:reports@%s"' % name],
                ("A", name): ["203.0.113.10", "203.0.113.11"],
            })
        self.status = {}  # (type, name) -> what the server says about an empty answer
        self.fail = {}    # (type, name) -> a Cmd to give instead
        self.asked = []

    def __call__(self, cmd):
        assert cmd[0] == "/usr/bin/dig" and cmd[1:-2] in (SHORT, STATUS), cmd
        key = (cmd[-2], cmd[-1])
        self.asked.append(key)
        if key in self.fail:
            return self.fail[key]
        if cmd[1:-2] == SHORT:
            return Cmd(0, "".join(v + "\n" for v in self.records.get(key, [])))
        return Cmd(0, ";; Got answer:\n;; ->>HEADER<<- opcode: QUERY, status: %s, id: 4242\n"
                      ";; flags: qr rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 1, ADDITIONAL: 1\n\n" % self.status.get(key, "NOERROR"))


class Web(FakeHTTP):
    """Remembers how each request was sent."""

    def __init__(self, table):
        FakeHTTP.__init__(self, table)
        self.sent = []

    def __call__(self, url, headers=None, timeout=20, data=None, method=None, follow=True):
        self.sent.append({"url": url, "headers": dict(headers or {}), "follow": follow, "method": method, "data": data})
        return FakeHTTP.__call__(self, url, headers=headers, timeout=timeout, data=data, method=method, follow=follow)


def iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


IANA = "https://data.iana.org/rdap/dns.json"
REGISTRY = "https://rdap.nic.example/v1/"
# IANA's list, cut down to the one invented ending these tests use.
LISTED = {"version": "1.0", "publication": "2026-11-02T18:00:00Z",
          "services": [[["example"], ["https://rdap.other.example/"]], [["test"], [REGISTRY.rstrip("/")]]]}


class Registry(object):
    """A fake registry RDAP service: name -> seconds until the registration ends."""

    def __init__(self):
        self.ends = {ONE: 300 * DAY, TWO: 200 * DAY}
        self.answers = {}  # name -> an answer to give instead
        self.asked = []

    def __call__(self, url, data):
        name = url.rsplit("/", 1)[1]
        self.asked.append(name)
        if name in self.answers:
            return self.answers[name]
        if name not in self.ends:
            return 404, b""
        return 200, {"objectClassName": "domain", "ldhName": name.upper(), "status": ["active"], "events": [
            {"eventAction": "registration", "eventDate": "2020-03-01T12:00:00Z"},
            {"eventAction": "expiration", "eventDate": iso(NOW + self.ends[name])},
            {"eventAction": "last changed", "eventDate": "2026-03-01T12:00:00Z"}]}


def env_for(zone, domains=(ONE,), header=HEADER, registry_=None):
    web = Web({"https://captive.apple.com": (200, b"Success"), IANA: (200, LISTED),
               REGISTRY + "domain/": registry_ or Registry()})
    for name in (ONE, TWO):
        web.table["https://%s/" % name] = AS_PROVIDER
    dns = {"domains": list(domains)}
    if header:
        dns["provider_header"] = dict(header)
    env = make_env({"dns": dns}, run=FakeRun({"/usr/bin/dig": zone}), http=web)
    return env


def run(env, chk, days=1):
    env.time.advance(days * DAY)
    env.cache.clear()
    env._net = None
    return engine.run_check(env, chk)[0]


def status(env, chk):
    row = env.db.execute("SELECT state, reason FROM checks WHERE check_id=?", (chk.id,)).fetchone()
    return row["state"], row["reason"]


def found(env):
    return sorted((r["severity"], r["title"]) for r in open_findings(env))


class Unconfigured(unittest.TestCase):
    def test_no_domains_means_no_calls_and_no_findings(self):
        zone = Zone()
        env = env_for(zone, domains=())
        for chk in (RECORDS, EXPIRY):
            self.assertEqual(run(env, chk), "ok")
        self.assertEqual((zone.asked, [s["url"] for s in env.http.sent if "captive" not in s["url"]], found(env)), ([], [], []))


class Records(unittest.TestCase):
    def setUp(self):
        self.zone = Zone()
        self.env = env_for(self.zone)
        self.web = self.env.http.table
        run(self.env, RECORDS)

    def test_first_run_is_silent(self):
        self.assertEqual((status(self.env, RECORDS)[0], found(self.env)), ("ok", []))

    def test_name_server_change_is_urgent(self):
        self.zone.records[("NS", ONE)] = ["ns1.dns-host.example.", "ns7.other-dns.example."]
        run(self.env, RECORDS)
        row = open_findings(self.env)[0]
        self.assertEqual((row["severity"], row["title"]), ("urgent", "Name server (NS) records changed for example.test"))
        self.assertIn('["Added", "ns7.other-dns.example."]', row["evidence"])
        self.assertIn('["Removed", "ns2.dns-host.example."]', row["evidence"])
        self.assertIn('"project": "domain/example.test"', row["grp"])
        st, new = engine.run_check(self.env, RECORDS)
        self.assertEqual(new, [], "told once, not every day")

    def test_mail_server_change_is_urgent(self):
        self.zone.records[("MX", ONE)] = ["5 mx.mail-thief.example."]
        run(self.env, RECORDS)
        self.assertEqual(found(self.env), [("urgent", "Mail (MX) records changed for example.test")])

    def test_txt_and_dmarc_changes_are_high(self):
        self.zone.records[("TXT", ONE)][0] = '"v=spf1 include:_spf.mail-host.example include:spf.other.example ~all"'
        self.zone.records[("TXT", "_dmarc." + ONE)] = ['"v=DMARC1; p=none"']
        run(self.env, RECORDS)
        self.assertEqual(found(self.env), [("high", "TXT records changed for example.test"),
                                           ("high", "The DMARC record changed for example.test")])

    def test_a_second_change_is_a_second_finding(self):
        self.zone.records[("MX", ONE)] = ["5 mx.one.example."]
        run(self.env, RECORDS)
        self.zone.records[("MX", ONE)] = ["5 mx.two.example."]
        st, new = engine.run_check(self.env, RECORDS)
        self.assertEqual(len(new), 1)

    def test_answer_order_and_letter_case_are_not_changes(self):
        self.zone.records[("NS", ONE)] = ["NS2.DNS-Host.example.", "ns1.dns-host.example."]
        self.zone.records[("MX", ONE)].reverse()
        self.zone.records[("TXT", ONE)].reverse()
        run(self.env, RECORDS)
        self.assertEqual((status(self.env, RECORDS)[0], found(self.env)), ("ok", []))

    def test_a_kind_of_record_that_appears_is_reported(self):
        zone = Zone()
        del zone.records[("TXT", "_dmarc." + ONE)]
        zone.status[("TXT", "_dmarc." + ONE)] = "NXDOMAIN"
        env = env_for(zone)
        self.assertEqual(run(env, RECORDS), "ok")
        zone.records[("TXT", "_dmarc." + ONE)] = ['"v=DMARC1; p=none"']
        run(env, RECORDS)
        self.assertEqual(found(env), [("high", "The DMARC record appeared on example.test")])

    def test_records_that_vanish_are_reported_after_two_runs(self):
        del self.zone.records[("MX", ONE)]
        run(self.env, RECORDS)
        self.assertEqual(found(self.env), [])
        run(self.env, RECORDS)
        self.assertEqual(found(self.env), [("urgent", "Mail (MX) records vanished from example.test")])
        self.zone.records[("MX", ONE)] = ["5 mx.mail-thief.example."]
        run(self.env, RECORDS)
        self.assertIn(("urgent", "Mail (MX) records came back on example.test"), found(self.env))

    def test_rotating_addresses(self):
        """Week one: sixteen findings from a host that hands out a different
        address on every lookup. While the host still answers as its
        provider, a new address is not news."""
        for i in range(12):
            self.zone.records[("A", ONE)] = ["203.0.113.%d" % (20 + i), "203.0.113.%d" % (40 + i)]
            self.assertEqual(run(self.env, RECORDS), "ok")
        self.assertEqual((status(self.env, RECORDS)[0], found(self.env)), ("ok", []))

    def test_an_address_that_stops_answering_as_the_provider_is_high(self):
        self.zone.records[("A", ONE)] = ["192.0.2.66"]
        self.web["https://%s/" % ONE] = AS_STRANGER
        run(self.env, RECORDS)
        row = open_findings(self.env)[0]
        self.assertEqual((row["severity"], row["title"]), ("high", "example.test no longer answers as its provider"))
        self.assertIn('["Addresses now", "192.0.2.66"]', row["evidence"])
        self.assertIn('["Provider header", "server does not contain examplehost"]', row["evidence"])
        st, new = engine.run_check(self.env, RECORDS)
        self.assertEqual(new, [], "told once")
        self.web["https://%s/" % ONE] = AS_PROVIDER
        run(self.env, RECORDS)
        self.assertEqual(len(open_findings(self.env)), 1, "going back to the provider is not a second finding")

    def test_a_stranger_without_a_certificate_is_still_judged(self):
        self.zone.records[("A", ONE)] = ["192.0.2.66"]
        self.web["https://%s/" % ONE] = Blind("request failed (SSLCertVerificationError)")
        self.web["http://%s/" % ONE] = AS_STRANGER
        run(self.env, RECORDS)
        self.assertEqual(found(self.env), [("high", "example.test no longer answers as its provider")])

    def test_a_host_that_does_not_answer_is_a_blind_part_and_is_judged_later(self):
        self.zone.records[("A", ONE)] = ["192.0.2.66"]
        self.web["https://%s/" % ONE] = Blind("request failed (timeout)")
        run(self.env, RECORDS)
        state, reason = status(self.env, RECORDS)
        self.assertEqual((state, found(self.env)), ("partial", []))
        self.assertIn("example.test address: the host did not answer", reason)
        self.web["https://%s/" % ONE] = AS_STRANGER
        run(self.env, RECORDS)
        self.assertEqual(found(self.env), [("high", "example.test no longer answers as its provider")])

    def test_the_question_is_asked_without_following_redirects(self):
        probes = [s for s in self.env.http.sent if s["url"] == "https://%s/" % ONE]
        self.assertEqual(len(probes), 1)
        self.assertEqual((probes[0]["follow"], probes[0]["headers"], probes[0]["data"]), (False, {}, None))

    def test_dig_missing_is_blind(self):
        env = make_env({"dns": {"domains": [ONE]}}, run=FakeRun(), http=Web({"https://captive.apple.com": (200, b"Success")}))
        self.assertEqual(run(env, RECORDS), "blind")
        self.assertIn("dig is not available", status(env, RECORDS)[1])

    def test_a_timeout_is_blind_and_never_an_empty_answer(self):
        for key in list(self.zone.records):
            self.zone.fail[key] = TIMEOUT
        for _ in range(3):
            self.assertEqual(run(self.env, RECORDS), "blind")
        self.assertIn("dig timed out", status(self.env, RECORDS)[1])
        self.zone.fail.clear()
        self.assertEqual(run(self.env, RECORDS), "ok")
        self.assertEqual(found(self.env), [])

    def test_a_server_failure_is_not_a_missing_record(self):
        """The short form prints nothing for a failed lookup."""
        del self.zone.records[("MX", ONE)]
        self.zone.status[("MX", ONE)] = "SERVFAIL"
        for _ in range(3):
            run(self.env, RECORDS)
        state, reason = status(self.env, RECORDS)
        self.assertEqual((state, found(self.env)), ("blind", []))
        self.assertIn("the DNS server answered SERVFAIL", reason)

    def test_no_records_at_all_is_blind(self):
        self.zone.records.clear()
        self.assertEqual(run(self.env, RECORDS), "blind")
        self.assertIn("no records came back at all", status(self.env, RECORDS)[1])

    def test_output_that_changed_shape_is_blind(self):
        del self.zone.records[("MX", ONE)]
        self.zone.fail[("MX", ONE)] = Cmd(0, "")  # no answer and no status line either
        self.assertEqual(run(self.env, RECORDS), "blind")
        self.assertIn("dig gave no status", status(self.env, RECORDS)[1])

    def test_a_name_that_is_not_a_domain_never_reaches_dig(self):
        zone = Zone()
        env = env_for(zone, domains=[ONE, "-x example.test", "@192.0.2.1", "example.test/../x", ""])
        run(env, RECORDS)
        state, reason = status(env, RECORDS)
        self.assertEqual(state, "partial")
        self.assertIn("not a domain name", reason)
        self.assertEqual(set(name for _, name in zone.asked), set([ONE, "_dmarc." + ONE]))


class NoDmarc(unittest.TestCase):
    """A domain with no DMARC record at all gets a standing note."""

    SUB = "shop.example.test"

    def start(self, domains=(ONE,), drop=(ONE,)):
        self.zone = Zone()
        for name in drop:
            self.zone.records.pop(("TXT", "_dmarc." + name), None)
        self.env = env_for(self.zone, domains=domains)
        run(self.env, RECORDS)

    def test_a_domain_without_one_is_noted_from_the_first_run(self):
        self.start()
        row = open_findings(self.env)[0]
        self.assertEqual(found(self.env), [("note", "example.test has no DMARC record")])
        self.assertEqual(row["kind"], "condition")
        self.assertIn('["Looked up", "_dmarc.example.test"]', row["evidence"])
        self.assertIn('"project": "domain/example.test"', row["grp"])
        self.assertIn("_dmarc.example.test", row["advice"])

    def test_it_is_one_note_however_many_days_pass(self):
        self.start()
        for _ in range(3):
            run(self.env, RECORDS)
        self.assertEqual(found(self.env), [("note", "example.test has no DMARC record")])
        self.assertEqual(self.env.db.execute("SELECT COUNT(*) FROM findings").fetchone()[0], 1)

    def test_publishing_a_record_clears_it(self):
        self.start()
        self.zone.records[("TXT", "_dmarc." + ONE)] = ['"v=DMARC1; p=none"']
        run(self.env, RECORDS)
        titles = [t for _, t in found(self.env)]
        self.assertNotIn("example.test has no DMARC record", titles)
        self.assertEqual(titles, ["The DMARC record appeared on example.test"], "the new record is still reported as a change")

    def test_a_domain_with_one_is_quiet(self):
        self.start(drop=())
        self.assertEqual(found(self.env), [])
        self.assertNotIn(("TXT", "_dmarc.test"), self.zone.asked, "a name that has its own record asks no parent")

    def test_a_record_that_is_not_dmarc_does_not_count(self):
        self.start(drop=())
        self.zone.records[("TXT", "_dmarc." + ONE)] = ['"v=spf1 -all"']
        run(self.env, RECORDS)
        self.assertIn(("note", "example.test has no DMARC record"), found(self.env))

    def test_spelling_and_spacing_of_the_tag_do_not_matter(self):
        self.start(drop=())
        for text in ('"V=dmarc1; p=reject"', '"v = DMARC1;p=none"', 'v=DMARC1; p=none', '"v=DMARC1; p=reject; " "rua=mailto:r@example.test"'):
            self.zone.records[("TXT", "_dmarc." + ONE)] = [text]
            run(self.env, RECORDS)
            self.assertNotIn(("note", "example.test has no DMARC record"), found(self.env), text)

    def test_a_subdomain_is_covered_by_its_parent(self):
        self.zone = Zone()
        self.zone.records[("A", self.SUB)] = ["203.0.113.20"]
        self.env = env_for(self.zone, domains=(self.SUB,))
        run(self.env, RECORDS)
        self.assertEqual(found(self.env), [])
        self.assertIn(("TXT", "_dmarc.example.test"), self.zone.asked)
        self.assertNotIn(("TXT", "_dmarc.test"), self.zone.asked, "the walk stops at two labels")

    def test_a_subdomain_with_no_record_anywhere_is_noted(self):
        self.zone = Zone()
        self.zone.records[("A", self.SUB)] = ["203.0.113.20"]
        del self.zone.records[("TXT", "_dmarc." + ONE)]
        self.env = env_for(self.zone, domains=(self.SUB,))
        run(self.env, RECORDS)
        row = open_findings(self.env)[0]
        self.assertEqual(found(self.env), [("note", "shop.example.test has no DMARC record")])
        self.assertIn('["Looked up", "_dmarc.shop.example.test, _dmarc.example.test"]', row["evidence"])

    def test_a_parent_that_cannot_be_asked_blinds_the_note_and_nothing_else(self):
        self.zone = Zone()
        self.zone.records[("A", self.SUB)] = ["203.0.113.20"]
        self.zone.fail[("TXT", "_dmarc." + ONE)] = TIMEOUT
        self.env = env_for(self.zone, domains=(self.SUB, TWO))
        run(self.env, RECORDS)
        st, reason = status(self.env, RECORDS)
        self.assertEqual(st, "partial")
        self.assertIn(self.SUB + " DMARC: dig timed out", reason)
        self.assertEqual(found(self.env), [], "no answer is never taken for no record")
        self.zone.records[("MX", self.SUB)] = ["5 mx.mail-thief.example."]
        run(self.env, RECORDS)
        self.assertEqual(found(self.env), [("urgent", "Mail (MX) records appeared on shop.example.test")],
                         "the records of that domain are still judged")

    def test_an_open_note_stays_open_while_the_parent_cannot_be_asked(self):
        self.zone = Zone()
        self.zone.records[("A", self.SUB)] = ["203.0.113.20"]
        del self.zone.records[("TXT", "_dmarc." + ONE)]
        self.env = env_for(self.zone, domains=(self.SUB,), header=None)
        run(self.env, RECORDS)
        self.zone.fail[("TXT", "_dmarc." + ONE)] = TIMEOUT
        run(self.env, RECORDS)
        self.assertEqual(status(self.env, RECORDS), ("partial", "shop.example.test DMARC: dig timed out"))
        self.assertEqual(found(self.env), [("note", "shop.example.test has no DMARC record")])
        self.zone.fail.clear()
        self.zone.records[("TXT", "_dmarc." + ONE)] = ['"v=DMARC1; p=none"']
        run(self.env, RECORDS)
        self.assertEqual(found(self.env), [])

    def test_a_name_a_registry_hands_out_names_under_is_not_asked(self):
        for name, asked in (("shop.co.uk", "_dmarc.shop.co.uk"), ("www.shop.com.au", "_dmarc.www.shop.com.au, _dmarc.shop.com.au")):
            self.zone = Zone()
            self.zone.records[("A", name)] = ["203.0.113.20"]
            self.env = env_for(self.zone, domains=(name,))
            run(self.env, RECORDS)
            row = open_findings(self.env)[0]
            self.assertEqual(found(self.env), [("note", "%s has no DMARC record" % name)])
            self.assertIn('["Looked up", "%s"]' % asked, row["evidence"])
            self.assertEqual([q for q in self.zone.asked if q[1] in ("_dmarc.co.uk", "_dmarc.com.au")], [])
        self.assertFalse(checks.dns._registry_name("example.io"), "a two-letter ending alone is an ordinary domain")

    def test_each_domain_gets_its_own_note(self):
        self.start(domains=(ONE, TWO), drop=(ONE, TWO))
        self.assertEqual(found(self.env), [("note", "example.test has no DMARC record"),
                                           ("note", "shop-example.test has no DMARC record")])


class Pool(unittest.TestCase):
    """No provider header configured."""

    def setUp(self):
        self.zone = Zone()
        self.env = env_for(self.zone, header=None)
        run(self.env, RECORDS)

    def test_rotation_among_known_addresses_is_quiet_and_a_stranger_is_high(self):
        sets = (["203.0.113.12", "203.0.113.13"], ["203.0.113.10", "203.0.113.13"])
        for addrs in sets:
            self.zone.records[("A", ONE)] = addrs
            run(self.env, RECORDS)
        self.env.db.execute("UPDATE findings SET status='closed'")
        for i in range(8):
            self.zone.records[("A", ONE)] = sets[i % 2] if i % 3 else ["203.0.113.10", "203.0.113.11"]
            st, new = engine.run_check(self.env, RECORDS)
            self.assertEqual(new, [], "addresses seen before, in any mix, are not news")
            self.env.time.advance(DAY)
        self.zone.records[("A", ONE)] = ["192.0.2.66", "203.0.113.10"]
        run(self.env, RECORDS)
        row = open_findings(self.env)[0]
        self.assertEqual((row["severity"], row["title"]), ("high", "example.test points at an address not seen before"))
        self.assertIn('["New", "192.0.2.66"]', row["evidence"])
        self.assertNotIn('["New", "203.0.113.10"]', row["evidence"])
        self.assertIn("dns.provider_header", row["detail"])
        self.assertEqual([s for s in self.env.http.sent if ONE in s["url"]], [], "nothing is asked of the host")


class Failures(unittest.TestCase):
    def setUp(self):
        self.zone = Zone()
        self.env = env_for(self.zone, domains=[ONE, TWO])
        run(self.env, RECORDS)

    def test_partial_failure(self):
        """Week one: one failed call mid-run; records were reported removed,
        then new again the next day."""
        self.zone.fail[("TXT", TWO)] = TIMEOUT
        self.zone.records[("MX", ONE)] = ["5 mx.mail-thief.example."]
        for _ in range(3):
            run(self.env, RECORDS)
        state, reason = status(self.env, RECORDS)
        self.assertEqual(state, "partial")
        self.assertIn("shop-example.test: dig timed out", reason)
        self.assertEqual(found(self.env), [("urgent", "Mail (MX) records changed for example.test")],
                         "the domain that answered is still judged; the other reports nothing")
        self.zone.fail.clear()
        run(self.env, RECORDS)
        run(self.env, RECORDS)
        self.assertEqual((status(self.env, RECORDS)[0], len(open_findings(self.env))), ("finding", 1), "nothing removed, nothing new")

    def test_a_failed_domain_keeps_its_baseline(self):
        self.zone.fail[("NS", TWO)] = Cmd(10, "", "dig: couldn't get address for 'resolver'")
        self.zone.records[("NS", TWO)] = ["ns1.other-dns.example."]
        run(self.env, RECORDS)
        self.assertEqual(found(self.env), [])
        self.assertIn("exit 10", status(self.env, RECORDS)[1])
        del self.zone.fail[("NS", TWO)]
        run(self.env, RECORDS)
        self.assertEqual(found(self.env), [("urgent", "Name server (NS) records changed for shop-example.test")])


class Expiry(unittest.TestCase):
    def setUp(self):
        self.waits = []
        self.swap("_pause", self.waits.append)
        self.zone = Zone()
        self.rdap = Registry()
        self.env = env_for(self.zone, domains=[ONE, TWO], registry_=self.rdap)

    def swap(self, name, value):
        self.addCleanup(setattr, checks.dns, name, getattr(checks.dns, name))
        setattr(checks.dns, name, value)

    def drops(self, *names, **kw):
        """A registry that closes the connection on the first tries for these names."""
        left = dict.fromkeys(names, kw.get("times", 1))
        rdap = self.rdap

        def answer(url, data):
            name = url.rsplit("/", 1)[1]
            if left.get(name):
                left[name] -= 1
                rdap.asked.append(name)
                raise Blind("request failed (RemoteDisconnected)")
            return rdap(url, data)
        self.env.http.table[REGISTRY + "domain/"] = answer

    def test_a_dropped_lookup_is_asked_once_more_after_the_others(self):
        """Week two: three registries closed the connection and the check was
        partly blind until the next day."""
        self.drops(ONE)
        self.rdap.ends[ONE] = 5 * DAY + 60
        run(self.env, EXPIRY, days=0)
        self.assertEqual(status(self.env, EXPIRY), ("finding", ""))
        self.assertEqual(found(self.env), [("urgent", "Domain example.test expires in 5 days")])
        self.assertEqual(self.rdap.asked, [ONE, TWO, ONE])
        self.assertEqual(self.waits, [checks.dns.RETRY_PAUSE], "one wait, however many names dropped")

    def test_two_drops_are_blind_and_there_is_no_third_try(self):
        self.drops(ONE, times=5)
        run(self.env, EXPIRY, days=0)
        self.assertEqual(status(self.env, EXPIRY), ("partial", "example.test: request failed (RemoteDisconnected)"))
        self.assertEqual(self.rdap.asked, [ONE, TWO, ONE])

    def test_all_dropped_twice_is_blind(self):
        self.drops(ONE, TWO, times=2)
        self.assertEqual(run(self.env, EXPIRY, days=0), "blind")
        self.assertEqual(self.rdap.asked, [ONE, TWO, ONE, TWO])
        self.assertEqual(len(self.waits), 1)

    def test_an_answer_is_final_whatever_it_says(self):
        for answer in ((429, b""), (503, b""), (404, b""), (200, b"<html>maintenance</html>")):
            self.rdap.asked[:] = []
            self.rdap.answers[ONE] = answer
            run(self.env, EXPIRY)
            self.assertEqual(self.rdap.asked, [ONE, TWO], answer)
        self.assertEqual(self.waits, [])

    def test_a_dropped_lookup_of_the_registered_name_is_not_read_as_no_record(self):
        env = self.env = env_for(self.zone, domains=["www." + ONE, ONE], registry_=self.rdap)
        self.drops(ONE, times=2)
        run(env, EXPIRY, days=0)
        self.assertEqual(status(env, EXPIRY), ("ok", ""))
        self.assertEqual(self.rdap.asked, ["www." + ONE, ONE, ONE, ONE])
        self.drops(ONE, times=9)
        run(env, EXPIRY)
        self.assertNotIn("no record", status(env, EXPIRY)[1])

    def test_no_second_try_when_the_lookups_were_slow(self):
        clock = iter([0.0, checks.dns.RETRY_UNTIL + 1.0])
        self.swap("_clock", lambda: next(clock))
        self.drops(ONE)
        run(self.env, EXPIRY, days=0)
        self.assertEqual(status(self.env, EXPIRY), ("partial", "example.test: request failed (RemoteDisconnected)"))
        self.assertEqual(self.rdap.asked, [ONE, TWO])

    def test_far_away_raises_nothing(self):
        self.assertEqual(run(self.env, EXPIRY, days=0), "ok")
        self.assertEqual((status(self.env, EXPIRY)[0], found(self.env), self.zone.asked), ("ok", [], []))

    def test_under_a_month_is_high_and_under_a_week_is_a_new_urgent(self):
        self.rdap.ends[ONE] = 21 * DAY + 3600
        run(self.env, EXPIRY, days=0)
        row = open_findings(self.env)[0]
        self.assertEqual((row["severity"], row["title"], row["kind"]), ("high", "Domain example.test expires in 21 days", "condition"))
        self.assertIn('["Expires", "2027-02-05"]', row["evidence"])
        self.assertIn('"project": "domain/example.test"', row["grp"])
        st, new = engine.run_check(self.env, EXPIRY)
        self.assertEqual(new, [], "one finding for the month, refreshed each day")
        self.env.time.advance(15 * DAY)
        st, new = engine.run_check(self.env, EXPIRY)
        self.assertEqual(len(new), 1, "crossing into the last week alerts again")
        self.assertEqual(found(self.env), [("urgent", "Domain example.test expires in 6 days")])

    def test_renewal_clears_it(self):
        self.rdap.ends[ONE] = 3 * DAY
        run(self.env, EXPIRY, days=0)
        self.assertEqual(found(self.env), [("urgent", "Domain example.test expires in 3 days")])
        self.rdap.ends[ONE] = 368 * DAY
        run(self.env, EXPIRY)
        self.assertEqual((status(self.env, EXPIRY)[0], found(self.env)), ("ok", []))

    def test_expired_is_urgent(self):
        self.rdap.ends[ONE] = -2 * DAY - 60
        self.rdap.ends[TWO] = 3600
        run(self.env, EXPIRY, days=0)
        self.assertEqual(found(self.env), [("urgent", "Domain example.test expired 2 days ago"),
                                           ("urgent", "Domain shop-example.test expires within a day")])

    def test_dates_with_fractions_and_offsets_are_read(self):
        for text in ("2027-01-25T08:00:00.000Z", "2027-01-25T10:00:00+02:00", "2027-01-25T05:00:00.5-0300", "2027-01-25 08:00:00"):
            rdap = Registry()
            rdap.answers[ONE] = (200, {"ldhName": ONE, "events": [{"eventAction": "Expiration", "eventDate": text}]})
            env = env_for(self.zone, registry_=rdap)
            run(env, EXPIRY, days=0)
            self.assertEqual(found(env), [("high", "Domain example.test expires in 10 days")], text)

    def test_a_name_under_a_registered_domain_uses_the_registered_one(self):
        self.rdap.ends[ONE] = 12 * DAY + 60
        env = env_for(self.zone, domains=["www." + ONE, "api.eu." + ONE, ONE], registry_=self.rdap)
        self.assertEqual(run(env, EXPIRY, days=0), "ok")
        self.assertEqual((status(env, EXPIRY)[0], found(env)), ("finding", [("high", "Domain example.test expires in 12 days")]))
        self.assertEqual(self.rdap.asked.count(ONE), 1, "the registered name is looked up once")

    def test_partial_failure(self):
        """One lookup fails mid-run. The domain that could not be read keeps
        its finding, and the other one is still judged."""
        self.rdap.ends[ONE] = 20 * DAY + 60
        self.rdap.ends[TWO] = 5 * DAY + 60
        run(self.env, EXPIRY, days=0)
        self.assertEqual(len(open_findings(self.env)), 2)
        self.rdap.answers[TWO] = Blind("request failed (timeout)")
        run(self.env, EXPIRY)
        state, reason = status(self.env, EXPIRY)
        self.assertEqual(state, "partial")
        self.assertIn("shop-example.test: request failed (timeout)", reason)
        self.assertEqual(len(open_findings(self.env)), 2, "nothing cleared for the domain that could not be read")
        del self.rdap.answers[TWO]
        run(self.env, EXPIRY)
        self.assertEqual((status(self.env, EXPIRY)[0], len(open_findings(self.env))), ("finding", 2))
        self.assertEqual(self.env.db.execute("SELECT SUM(reopened) FROM findings").fetchone()[0], 0)

    def test_a_name_rdap_does_not_know_is_a_blind_part(self):
        del self.rdap.ends[TWO]
        run(self.env, EXPIRY, days=0)
        state, reason = status(self.env, EXPIRY)
        self.assertEqual(state, "partial")
        self.assertIn("shop-example.test: RDAP has no record of this domain (HTTP 404)", reason)

    def test_no_expiry_date_is_blind_and_never_far_away(self):
        self.rdap.answers[ONE] = (200, {"ldhName": ONE, "events": [{"eventAction": "registration", "eventDate": "2020-03-01T12:00:00Z"}]})
        run(self.env, EXPIRY, days=0)
        self.assertIn("example.test: RDAP gave no expiry date for this domain", status(self.env, EXPIRY)[1])

    def test_answers_that_changed_shape_are_blind(self):
        cases = {
            "RDAP's answer changed shape": (200, {"ldhName": ONE, "expires": "2027-02-01"}),
            "RDAP's answer was not JSON": (200, b"<html>maintenance</html>"),
            "RDAP answered for a different name": (200, {"ldhName": "other.test", "events": []}),
            "RDAP's expiry date could not be read": (200, {"ldhName": ONE, "events": [{"eventAction": "expiration", "eventDate": "next spring"}]}),
            "RDAP answered HTTP 503": (503, b""),
            "RDAP's rate limit was reached": (429, b""),
        }
        for reason, answer in cases.items():
            rdap = Registry()
            rdap.answers[ONE] = answer
            env = env_for(self.zone, registry_=rdap)
            self.assertEqual(run(env, EXPIRY, days=0), "blind", reason)
            self.assertIn(reason, status(env, EXPIRY)[1])

    def test_the_lookup_carries_nothing_but_the_name(self):
        run(self.env, EXPIRY, days=0)
        sent = [s for s in self.env.http.sent if s["url"].startswith(REGISTRY)]
        self.assertEqual([s["url"] for s in sent], [REGISTRY + "domain/example.test", REGISTRY + "domain/shop-example.test"])
        for s in sent:
            self.assertEqual((s["headers"], s["data"], s["method"]), ({"Accept": "application/rdap+json"}, None, None))

    def test_only_the_registry_is_told_the_name(self):
        """The first build asked a public lookup service, which then learned every
        domain. Now IANA is asked for its list, and only the registry sees a name."""
        run(self.env, EXPIRY, days=0)
        others = [s for s in self.env.http.sent if not s["url"].startswith(REGISTRY)]
        self.assertEqual([s["url"].split("/")[2] for s in others], ["captive.apple.com", "data.iana.org"])
        for s in others:
            self.assertNotIn("example.test", s["url"] + repr(s["headers"]) + repr(s["data"]))

    def asked_iana(self):
        return len([s for s in self.env.http.sent if s["url"] == IANA])

    def test_the_list_of_registries_is_kept_for_a_week(self):
        for _ in range(6):
            run(self.env, EXPIRY)
        self.assertEqual(self.asked_iana(), 1)
        run(self.env, EXPIRY, days=2)
        self.assertEqual((self.asked_iana(), status(self.env, EXPIRY)[0]), (2, "ok"))

    def test_an_old_list_still_serves_when_iana_is_down(self):
        run(self.env, EXPIRY, days=0)
        for answer in (Blind("request failed (timeout)"), (503, b""), (200, b"<html>maintenance</html>"), (200, {"services": "soon"})):
            self.env.http.table[IANA] = answer
            self.assertEqual(run(self.env, EXPIRY, days=8), "ok", answer)
        self.assertEqual(found(self.env), [])

    def test_no_list_at_all_is_blind(self):
        for answer, reason in ((Blind("request failed (timeout)"), "request failed (timeout)"),
                               ((503, b""), "IANA's list of RDAP servers could not be read"),
                               ((200, {"services": []}), "IANA's list of RDAP servers could not be read")):
            env = env_for(self.zone, domains=[ONE], registry_=self.rdap)
            env.http.table[IANA] = answer
            run(env, EXPIRY, days=0)
            self.assertEqual(status(env, EXPIRY), ("blind", reason))
            self.assertEqual(self.rdap.asked, [], "no registry is asked without the list")

    def test_an_ending_with_no_rdap_service_is_a_blind_part(self):
        env = env_for(self.zone, domains=[ONE, "shop.invalid"], registry_=self.rdap)
        run(env, EXPIRY, days=0)
        state, reason = status(env, EXPIRY)
        self.assertEqual(state, "partial")
        self.assertIn("shop.invalid: the registry for .invalid publishes no RDAP service", reason)
        self.assertEqual(self.rdap.asked, [ONE])


if __name__ == "__main__":
    unittest.main()
