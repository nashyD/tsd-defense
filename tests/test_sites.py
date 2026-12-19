"""Site checks. The web and openssl are hand-written fakes."""
import time
import unittest

from tests.helpers import FakeHTTP, make_env, open_findings

from lib import engine, registry
from lib.util import Blind, Cmd
import checks.sites  # noqa: F401  (registers the checks)

UPTIME, CERTS = registry.CHECKS["sites.uptime"], registry.CHECKS["sites.certificates"]
SITE, SHOP = "https://example.test/", "https://shop.example.test/"
NOW = 1800000000  # the test clock: 2027-01-15 08:00 UTC
DAY = 86400
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
DOWN = Blind("request failed (timeout)")


def not_after(t):
    """An end date the way openssl prints it, with the day padded by a space."""
    g = time.gmtime(t)
    return "notAfter=%s %2d %02d:%02d:%02d %d GMT" % (MONTHS[g.tm_mon - 1], g.tm_mday, g.tm_hour, g.tm_min, g.tm_sec, g.tm_year)


class Openssl(object):
    """A fake openssl. The first command prints a certificate block that
    carries a marker; the second only knows the certificate it is fed."""

    def __init__(self):
        self.certs = {}    # "host:port" -> {"end", "names", "verify"}
        self.answers = {}  # "host:port" -> a Cmd to give instead
        self.calls = []

    def add(self, where, days=60, names=None, verify=(0, "ok")):
        self.certs[where] = {"end": NOW + int(days * DAY), "verify": verify,
                             "names": names or [where.split(":")[0]]}

    def __call__(self, cmd, timeout=20, input=None):
        cmd = [str(c) for c in cmd]
        self.calls.append((cmd, input))
        if cmd[:3] == ["/usr/bin/openssl", "s_client", "-connect"]:
            where = cmd[3]
            if where in self.answers:
                return self.answers[where]
            if where not in self.certs:
                return Cmd(1, "", "connect: Connection refused\nconnect:errno=61\n")
            cert = self.certs[where]
            text = ("CONNECTED(00000005)\n---\nCertificate chain\n 0 s:/CN=%s\n   i:/C=US/O=Example Trust/CN=Example CA 1\n---\n"
                    "Server certificate\n-----BEGIN CERTIFICATE-----\nFAKE-CERTIFICATE-FOR %s\n-----END CERTIFICATE-----\n"
                    "subject=/CN=%s\nissuer=/C=US/O=Example Trust/CN=Example CA 1\n---\n"
                    "SSL handshake has read 3041 bytes and written 412 bytes\n---\n"
                    "    Verify return code: %d (%s)\n---\n" % (cert["names"][0], where, cert["names"][0], cert["verify"][0], cert["verify"][1]))
            return Cmd(1, text, "")  # this openssl exits 1 when its input ends, even after a good handshake
        if cmd[:2] == ["/usr/bin/openssl", "x509"]:
            marker = [l for l in (input or "").splitlines() if l.startswith("FAKE-CERTIFICATE-FOR ")]
            if not marker:
                return Cmd(1, "", "unable to load certificate\n")
            cert = self.certs[marker[0].split(" ", 1)[1]]
            return Cmd(0, "%s\nCertificate:\n    Data:\n        Version: 3 (0x2)\n        X509v3 extensions:\n"
                          "            X509v3 Subject Alternative Name: \n                %s\n"
                          "            X509v3 Key Usage: critical\n                Digital Signature\n"
                       % (not_after(cert["end"]), ", ".join("DNS:" + n for n in cert["names"])))
        return Cmd(127, "", "not faked")


def env_for(urls, shell=None, **options):
    web = FakeHTTP({"https://captive.apple.com": (200, b"Success")})
    for u in urls:
        if "://" in u:
            web.table[u] = (200, b"<html>hello</html>")
    env = make_env({"sites": dict({"urls": urls}, **options)}, run=shell or Openssl(), http=web)
    return env


def run(env, chk, hours=1):
    env.time.advance(hours * 3600)
    env._net = None
    return engine.run_check(env, chk)[0]


def status(env, chk):
    row = env.db.execute("SELECT state, reason FROM checks WHERE check_id=?", (chk.id,)).fetchone()
    return row["state"], row["reason"]


def found(env):
    return sorted((r["severity"], r["title"]) for r in open_findings(env))


def asked(env):
    return [c[0] for c in env.http.calls if "captive" not in c[0]]


class Unconfigured(unittest.TestCase):
    def test_no_urls_means_no_calls_and_no_findings(self):
        shell = Openssl()
        env = env_for([], shell)
        for chk in (UPTIME, CERTS):
            self.assertEqual(run(env, chk), "ok")
        self.assertEqual((asked(env), shell.calls, found(env)), ([], [], []))


class Uptime(unittest.TestCase):
    def setUp(self):
        self.env = env_for([SITE, SHOP])
        self.web = self.env.http.table
        run(self.env, UPTIME)

    def test_sites_that_answer_raise_nothing(self):
        self.assertEqual((status(self.env, UPTIME)[0], found(self.env)), ("ok", []))

    def test_one_failed_run_is_a_blip(self):
        self.web[SITE] = DOWN
        run(self.env, UPTIME)
        self.assertEqual(found(self.env), [])
        self.web[SITE] = (200, b"ok")
        run(self.env, UPTIME)
        self.web[SITE] = (503, b"busy")
        run(self.env, UPTIME)
        self.assertEqual(found(self.env), [], "two failures with a good run between them are two blips")

    def test_two_failed_runs_in_a_row_are_an_outage_that_clears_by_itself(self):
        self.web[SITE] = DOWN
        run(self.env, UPTIME)
        run(self.env, UPTIME)
        row = open_findings(self.env)[0]
        self.assertEqual((row["severity"], row["title"], row["kind"]), ("urgent", "Site down: example.test", "condition"))
        self.assertIn('["Last answer", "no answer"]', row["evidence"])
        self.assertIn('["Failed runs in a row", "2"]', row["evidence"])
        self.assertIn('"project": "site/example.test"', row["grp"])
        st, new = engine.run_check(self.env, UPTIME)
        self.assertEqual((new, len(open_findings(self.env))), ([], 1), "a third failed run is the same outage")
        self.web[SITE] = (200, b"ok")
        run(self.env, UPTIME)
        self.assertEqual((status(self.env, UPTIME)[0], found(self.env)), ("ok", []))

    def test_server_errors_are_down_and_refusals_are_up(self):
        self.web[SITE] = (502, b"bad gateway")
        self.web[SHOP] = (403, b"sign in first")
        run(self.env, UPTIME)
        run(self.env, UPTIME)
        row = open_findings(self.env)[0]
        self.assertEqual(found(self.env), [("urgent", "Site down: example.test")])
        self.assertIn('["Last answer", "HTTP 502"]', row["evidence"])

    def test_one_site_down_says_nothing_about_another(self):
        self.web[SHOP] = DOWN
        run(self.env, UPTIME)
        run(self.env, UPTIME)
        self.assertEqual(found(self.env), [("urgent", "Site down: shop.example.test")])

    def test_this_mac_being_offline_is_not_an_outage(self):
        self.web[SITE] = self.web[SHOP] = self.web["https://captive.apple.com"] = DOWN
        for _ in range(3):
            self.assertEqual(run(self.env, UPTIME), "blind")
        self.assertEqual(status(self.env, UPTIME)[1], "no network")
        self.web["https://captive.apple.com"] = (200, b"Success")
        run(self.env, UPTIME)
        self.assertEqual(found(self.env), [], "the offline runs did not count as failures")

    def test_a_captive_portal_is_not_an_outage(self):
        self.web["https://captive.apple.com"] = (200, b"<html>Sign in to the hotel network</html>")
        self.web[SITE] = (511, b"sign in")
        for _ in range(3):
            self.assertEqual(run(self.env, UPTIME), "blind")
        self.assertEqual(found(self.env), [])

    def test_a_site_that_never_answered_is_a_wrong_address(self):
        env = env_for([SITE, "https://typo.example.test/"])
        del env.http.table["https://typo.example.test/"]
        run(env, UPTIME)
        run(env, UPTIME)
        row = open_findings(env)[0]
        self.assertEqual((row["severity"], row["title"]), ("high", "Site has not answered since it was added: typo.example.test"))
        self.assertEqual(row["kind"], "condition")

    def test_a_bare_name_means_its_https_front_page(self):
        env = env_for(["example.test"])
        env.http.table[SITE] = (200, b"ok")
        self.assertEqual(run(env, UPTIME), "ok")
        self.assertEqual(asked(env), [SITE])

    def test_an_entry_that_is_not_an_address_is_a_blind_part(self):
        env = env_for([SITE, "ftp://example.test/files"])
        run(env, UPTIME)
        state, reason = status(env, UPTIME)
        self.assertEqual(state, "partial")
        self.assertIn("not a web address", reason)
        self.assertEqual(asked(env), [SITE])

    def test_the_label_keeps_a_path(self):
        env = env_for(["https://example.test/shop/health"])
        env.http.table["https://example.test/shop/health"] = (200, b"ok")
        run(env, UPTIME)
        env.http.table["https://example.test/shop/health"] = (500, b"")
        run(env, UPTIME)
        run(env, UPTIME)
        self.assertEqual(found(env), [("urgent", "Site down: example.test/shop/health")])


class Certificates(unittest.TestCase):
    def setUp(self):
        self.shell = Openssl()
        self.shell.add("example.test:443", names=["example.test", "*.example.test"])
        self.shell.add("shop.example.test:443", names=["example.test", "*.example.test"])
        self.env = env_for([SITE, SHOP], self.shell)
        self.web = self.env.http.table

    def test_good_certificates_raise_nothing(self):
        self.assertEqual(run(self.env, CERTS), "ok")
        self.assertEqual((status(self.env, CERTS)[0], found(self.env)), ("ok", []))

    def test_the_first_output_is_fed_to_the_second_command(self):
        run(self.env, CERTS)
        (first, fed_1), (second, fed_2) = self.shell.calls[:2]
        self.assertEqual(first, ["/usr/bin/openssl", "s_client", "-connect", "example.test:443", "-servername", "example.test"])
        self.assertEqual(fed_1, "", "an empty input, so the command ends after the handshake")
        self.assertEqual(second, ["/usr/bin/openssl", "x509", "-noout", "-enddate", "-text"])
        self.assertIn("FAKE-CERTIFICATE-FOR example.test:443", fed_2)
        self.assertEqual(len(self.shell.calls), 4, "two commands per site and nothing else")

    def test_close_to_expiry_is_high_and_clears_on_renewal(self):
        self.shell.add("example.test:443", days=6.5)
        run(self.env, CERTS, hours=0)
        row = open_findings(self.env)[0]
        self.assertEqual((row["severity"], row["title"], row["kind"]),
                         ("high", "Certificate for example.test expires in 6 days", "condition"))
        self.assertIn('["Expires", "2027-01-21"]', row["evidence"])
        self.assertIn('"project": "site/example.test"', row["grp"])
        self.shell.add("example.test:443", days=90)
        run(self.env, CERTS)
        self.assertEqual(found(self.env), [])

    def test_the_days_are_a_setting(self):
        self.shell.add("example.test:443", days=20)
        run(self.env, CERTS, hours=0)
        self.assertEqual(found(self.env), [])
        env = env_for([SITE], self.shell, cert_days=30)
        run(env, CERTS, hours=0)
        self.assertEqual(found(env), [("high", "Certificate for example.test expires in 20 days")])

    def test_the_last_day_reads_well(self):
        self.shell.add("example.test:443", days=1.5)
        run(self.env, CERTS, hours=0)
        self.assertEqual(found(self.env), [("high", "Certificate for example.test expires in 1 day")])
        run(self.env, CERTS, hours=24)
        self.assertEqual(found(self.env), [("high", "Certificate for example.test expires within a day")])

    def test_expired_is_urgent(self):
        self.shell.add("example.test:443", days=-2, verify=(10, "certificate has expired"))
        run(self.env, CERTS, hours=0)
        row = open_findings(self.env)[0]
        self.assertEqual((row["severity"], row["title"], row["kind"]),
                         ("urgent", "Bad certificate on example.test: it expired on 2027-01-13", "condition"))

    def test_untrusted_is_urgent_when_a_normal_request_fails_too(self):
        self.shell.add("example.test:443", verify=(18, "self signed certificate"))
        self.web[SITE] = Blind("request failed (SSLCertVerificationError)")
        run(self.env, CERTS)
        self.assertEqual(found(self.env), [("urgent", "Bad certificate on example.test: it is not trusted (self signed certificate)")])

    def test_untrusted_by_openssl_alone_is_a_blind_part(self):
        """An old openssl with an out-of-date list of authorities must not wake anyone."""
        self.shell.add("example.test:443", verify=(20, "unable to get local issuer certificate"))
        run(self.env, CERTS)
        state, reason = status(self.env, CERTS)
        self.assertEqual((state, found(self.env)), ("partial", []))
        self.assertIn("example.test: openssl rejects the certificate but a normal request accepts it", reason)

    def test_a_certificate_for_other_names_is_urgent(self):
        self.shell.add("example.test:443", names=["other.example.net", "*.example.test"])
        self.web[SITE] = Blind("request failed (SSLCertVerificationError)")
        run(self.env, CERTS)
        row = open_findings(self.env)[0]
        self.assertEqual((row["severity"], row["title"]), ("urgent", "Bad certificate on example.test: it was issued for other names"))
        self.assertIn("other.example.net, *.example.test", row["evidence"])
        self.assertEqual(len(open_findings(self.env)), 1, "a star covers one label: shop.example.test is fine, example.test is not")

    def test_a_port_is_part_of_the_name(self):
        self.shell.add("example.test:8443", days=3)
        env = env_for(["https://example.test:8443/admin"], self.shell)
        run(env, CERTS, hours=0)
        self.assertEqual(found(env), [("high", "Certificate for example.test:8443 expires in 3 days")])

    def test_plain_http_sites_have_no_certificate_to_check(self):
        env = env_for(["http://example.test/"], self.shell)
        self.assertEqual(run(env, CERTS), "ok")
        self.assertEqual(self.shell.calls, [])

    def test_partial_failure(self):
        """Week one: one failed call mid-run. The site that could not be read
        keeps its finding, and the other one is still judged."""
        self.shell.add("example.test:443", days=5)
        self.shell.add("shop.example.test:443", days=4)
        run(self.env, CERTS, hours=0)
        self.assertEqual(len(open_findings(self.env)), 2)
        self.shell.answers["shop.example.test:443"] = Cmd(124, "", "timeout", True)
        run(self.env, CERTS)
        state, reason = status(self.env, CERTS)
        self.assertEqual(state, "partial")
        self.assertIn("shop.example.test: openssl timed out", reason)
        self.assertEqual(len(open_findings(self.env)), 2, "nothing cleared for the site that could not be read")
        del self.shell.answers["shop.example.test:443"]
        run(self.env, CERTS)
        self.assertEqual((status(self.env, CERTS)[0], len(open_findings(self.env))), ("finding", 2))
        self.assertEqual(self.env.db.execute("SELECT SUM(reopened) FROM findings").fetchone()[0], 0)

    def test_openssl_missing_is_blind(self):
        env = env_for([SITE], lambda cmd, timeout=20, input=None: Cmd(127, "", "not found"))
        self.assertEqual(run(env, CERTS), "blind")
        self.assertIn("openssl is not available", status(env, CERTS)[1])

    def test_a_refused_connection_is_blind_and_never_a_good_certificate(self):
        self.shell.add("example.test:443", days=5)
        run(self.env, CERTS, hours=0)
        del self.shell.certs["example.test:443"]
        del self.shell.certs["shop.example.test:443"]
        self.assertEqual(run(self.env, CERTS), "blind")
        self.assertIn("could not connect to read the certificate", status(self.env, CERTS)[1])
        self.assertEqual(len(open_findings(self.env)), 1, "a blind run clears nothing")

    def test_output_that_changed_shape_is_blind(self):
        good = Openssl()
        good.add("example.test:443")

        def drifted(swap):
            def shell(cmd, timeout=20, input=None):
                c = good(cmd, timeout, input)
                return Cmd(c.rc, swap(cmd, c.out), c.err)
            return shell
        cases = {
            "openssl gave no verify result": lambda cmd, out: out.replace("Verify return code", "Verification"),
            "openssl gave no end date": lambda cmd, out: out.replace("notAfter=", "Not After : "),
            "openssl printed no certificate names": lambda cmd, out: out.replace("Subject Alternative Name", "Alt Names"),
        }
        for reason, swap in cases.items():
            env = env_for([SITE], drifted(swap))
            self.assertEqual(run(env, CERTS), "blind", reason)
            self.assertIn(reason, status(env, CERTS)[1])


if __name__ == "__main__":
    unittest.main()
