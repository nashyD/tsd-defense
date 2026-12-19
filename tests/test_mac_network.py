"""Listening ports, hand-set DNS and system proxies. The netstat, ps,
networksetup and scutil answers are written by hand with invented programs."""
import unittest

from tests.helpers import FakeRun, make_env, open_findings

from lib import engine, registry, state
from lib.util import Cmd
import checks.mac_network  # noqa: F401  (registers the checks)

PORTS = registry.CHECKS["mac.listening_ports"]
DNS = registry.CHECKS["mac.dns_proxy"]

HEAD = ("Active Internet connections (including servers)\n"
        "Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)          rxbytes      txbytes"
        "  rhiwat  shiwat          process:pid    state  options           gencnt    flags   flags1 usecnt rtncnt fltrs\n")
TAIL = "00100 00000006 00000000000a1b2c 00000001 00000800      1      0 000001\n"

DAEMON = "/usr/libexec/exampled"
RECEIVER = "/System/Library/CoreServices/Example Receiver.app/Contents/MacOS/Example Receiver"
APP = "/Applications/Example.app/Contents/MacOS/Example"
OTHER = "/Applications/Other.app/Contents/MacOS/Other"


def row(local, proc, pid, proto="tcp4", status="LISTEN", remote="*.*"):
    who = "%s:%d" % (proc, pid) if proc else ""
    return "%-5s      0      0  %-22s %-22s %-11s 0 0 131072 131072 %s %s" % (proto, local, remote, status, who, TAIL)


def codesign(signers):
    """Fake codesign. signers maps a path to 'apple', or (team, name). Anything else is unsigned."""
    def answer(cmd):
        who = signers.get(cmd[-1], "unsigned")
        if cmd[1] == "-dv":
            if who == "unsigned":
                return Cmd(1, "", "code object is not signed at all")
            if who == "apple":
                return Cmd(0, "", "Identifier=com.apple.exampled\nAuthority=Software Signing\n")
            return Cmd(0, "", "Identifier=com.example.app\nAuthority=Developer ID Application: %s (%s)\n"
                              "TeamIdentifier=%s\n" % (who[1], who[0], who[0]))
        if who == "unsigned":
            return Cmd(1)
        if who == "apple":
            return Cmd(0 if cmd[2] == "-R=anchor apple" else 3)
        return Cmd(3 if cmd[2] == "-R=anchor apple" else 0)
    return answer


class Ports(unittest.TestCase):
    def setUp(self):
        self.procs = {100: DAEMON, 110: RECEIVER, 200: APP}
        self.signers = {DAEMON: "apple", RECEIVER: "apple", APP: ("TEAM000001", "Example Software"),
                        OTHER: ("TEAM000002", "Other Software")}
        self.socks = [row("*.7000", "exampled", 100), row("*.7000", "exampled", 100, proto="tcp6"),
                      row("*.5000", "Example Receiv", 110), row("*.5000", "Example Receiv", 110, proto="tcp6"),
                      row("127.0.0.1.8080", "Example", 200), row("*.51000", "Example", 200),
                      row("192.0.2.10.50123", "Example", 200, status="ESTABLISHED", remote="203.0.113.5.443")]
        self.netstat = lambda cmd: HEAD + "".join(self.socks)
        self.run = FakeRun({
            "/usr/sbin/netstat -anv -p tcp": lambda cmd: self.netstat(cmd),
            "/bin/ps -p": lambda cmd: Cmd(0, self.procs[int(cmd[2])] + "\n") if int(cmd[2]) in self.procs else Cmd(1),
            "/usr/bin/codesign": codesign(self.signers),
            "/usr/bin/mdls": Cmd(0, "(null)"),
        })
        self.env = make_env(run=self.run)
        self.go()

    def go(self):
        self.env.cache.clear()  # a real run starts with an empty cache
        return engine.run_check(self.env, PORTS)[0]

    def found(self):
        return sorted((r["severity"], r["title"]) for r in open_findings(self.env))

    def ledger(self):
        return self.env.db.execute("SELECT COUNT(*) FROM findings").fetchone()[0]

    def listen(self, local, path, pid, proto="tcp4"):
        self.procs[pid] = path
        self.socks.append(row(local, path.rsplit("/", 1)[-1][:14], pid, proto=proto))

    def test_first_run_records_everything_silently(self):
        self.assertEqual(self.ledger(), 0)

    def test_new_listener_on_all_interfaces_is_high_with_program_evidence(self):
        self.listen("*.9000", OTHER, 400)
        self.listen("*.9000", OTHER, 400, proto="tcp6")
        self.go()
        rows = open_findings(self.env)
        self.assertEqual(self.found(), [("high", "New program listening on the network: Other, port 9000")])
        self.assertIn('["Listening on", "port 9000, all interfaces"]', rows[0]["evidence"])
        self.assertIn('["Program", "%s"]' % OTHER, rows[0]["evidence"])
        self.assertIn("Other Software (team TEAM000002)", rows[0]["evidence"])
        self.assertIn('"signer": "TEAM000002"', rows[0]["grp"])
        self.assertIn('"what": "listening port"', rows[0]["grp"])

    def test_an_unsigned_listener_is_high_and_says_unsigned(self):
        self.listen("*.9001", "/private/tmp/example/server", 401)
        self.go()
        row_ = open_findings(self.env)[0]
        self.assertEqual(row_["severity"], "high")
        self.assertIn('["Signed by", "unsigned"]', row_["evidence"])

    def test_a_listener_on_one_network_address_counts_as_open(self):
        self.listen("192.0.2.10.9002", OTHER, 402)
        self.go()
        self.assertEqual(self.found(), [("high", "New program listening on the network: Other, port 9002")])
        self.assertIn("the address 192.0.2.10", open_findings(self.env)[0]["evidence"])

    def test_loopback_only_listener_is_a_note(self):
        self.listen("127.0.0.1.9003", OTHER, 403)
        self.listen("::1.9003", OTHER, 403, proto="tcp6")
        self.go()
        self.assertEqual(self.found(), [("note", "New local-only listener: Other, port 9003")])

    def test_a_known_local_program_that_opens_to_the_network_is_high(self):
        self.socks.append(row("*.8080", "Example", 200))
        self.go()
        self.assertEqual(self.found(), [("high", "New program listening on the network: Example, port 8080")])

    def test_apple_binary_is_a_note_marked_apple(self):
        self.listen("*.3283", "/System/Library/CoreServices/ExampleAgent", 404)
        self.signers["/System/Library/CoreServices/ExampleAgent"] = "apple"
        self.go()
        row_ = open_findings(self.env)[0]
        self.assertEqual((row_["severity"], row_["title"]), ("note", "New system listener: ExampleAgent, port 3283"))
        self.assertIn('"apple": true', row_["grp"])

    def test_a_known_listener_on_a_new_port_is_a_note(self):
        """Seen on a real Mac: a helper picks two fresh ports at every restart.
        Each one read as a new program listening on the network."""
        self.procs[300] = OTHER
        self.socks.append(row("*.31337", "Other", 300))
        self.go()
        self.assertEqual([sev for sev, _ in self.found()], ["high"])
        self.env.db.execute("UPDATE findings SET status='closed', closed_at=0")
        self.socks[-1] = row("*.24680", "Other", 300)
        self.go()
        self.assertEqual(self.found(), [("note", "A program that already listens opened another port: Other, port 24680")])

    def test_port_flapping(self):
        """Week one: ports that closed and reopened, and temporary ports that
        moved on every launch, raised a finding each time."""
        steady = list(self.socks)
        for socks in ([s for s in steady if "8080" not in s and "51000" not in s],     # the app quit
                      [s for s in steady if "8080" not in s and "51000" not in s],     # still gone: a confirmed removal
                      steady[:5] + [row("*.53211", "Example", 200)] + steady[6:],      # back, on a new temporary port
                      steady[:1],                                                       # most listeners gone after a restart
                      steady[:1],
                      steady[:5] + [row("*.60001", "Example", 201)] + steady[6:]):     # all back, new pid, new port
            self.procs[201] = APP
            self.socks = socks
            self.assertEqual(self.go(), "ok")
            self.assertEqual(self.ledger(), 0)

    def test_renamed_system_process(self):
        """Week one: a macOS update renamed the process behind two ports and
        raised four findings, one per port and address family."""
        state.meta_set(self.env.db, "os_update_until", self.env.now() + 7200)
        state.meta_set(self.env.db, "os_update_build", "99A100")
        renamed = "/System/Library/CoreServices/Example Sharing.app/Contents/MacOS/Example Sharing"
        self.signers[renamed] = "apple"
        self.procs[100] = self.procs[110] = renamed
        self.go()
        rows = open_findings(self.env)
        self.assertEqual(self.found(), [("note", "New system listener: Example Sharing, port 5000"),
                                        ("note", "New system listener: Example Sharing, port 7000")])
        self.assertTrue(all('"apple": true' in r["grp"] for r in rows))
        self.assertEqual(len(set(r["incident_id"] for r in rows)), 1, "told as one macOS update story")
        self.assertIsNotNone(rows[0]["incident_id"])

    def test_renamed_system_process_is_a_note_outside_an_update_too(self):
        self.signers["/usr/libexec/exampled2"] = "apple"
        self.procs[100] = "/usr/libexec/exampled2"
        self.go()
        self.assertEqual(self.found(), [("note", "New system listener: exampled2, port 7000")])

    def test_an_app_that_updates_into_a_new_version_folder_is_the_same_program(self):
        old = "/Applications/Other.app/Contents/Frameworks/Other Framework.framework/Versions/1.2.3/Helpers/other-helper"
        self.signers[old] = self.signers[old.replace("1.2.3", "1.2.4")] = ("TEAM000002", "Other Software")
        self.listen("*.9100", old, 500)
        self.go()
        before = self.ledger()
        self.procs[500] = old.replace("1.2.3", "1.2.4")
        self.go()
        self.assertEqual((before, self.ledger()), (1, 1))

    def test_allowlist_by_name_port_and_pair(self):
        for allow in (["Other"], [9000], ["9000"], ["Other:9000"], [OTHER]):
            env = make_env({"mac": {"port_allow": allow}}, run=self.run)
            engine.run_check(env, PORTS)
            self.listen("*.9000", OTHER, 400)
            engine.run_check(env, PORTS)
            self.assertEqual(open_findings(env), [], allow)
            self.socks.pop()
        env = make_env({"mac": {"port_allow": ["Other:9001"]}}, run=self.run)
        engine.run_check(env, PORTS)
        self.listen("*.9000", OTHER, 400)
        engine.run_check(env, PORTS)
        self.assertEqual(len(open_findings(env)), 1, "a pair allows that port only")

    def test_process_name_with_spaces_is_read_from_both_ends(self):
        self.procs[600] = "/Applications/Other.app/Contents/MacOS/Other Sync Helper"
        self.socks.append(row("*.9200", "Other Sync Help", 600))
        self.assertEqual(self.go(), "ok")
        self.assertEqual(self.found(), [("high", "New program listening on the network: Other Sync Helper, port 9200")])

    def test_a_socket_with_no_process_is_still_told(self):
        self.socks.append(row("*.2049", "", 0))
        self.go()
        self.assertEqual(self.found(), [("high", "New program listening on the network: (no process shown), port 2049")])

    def test_header_shape_drift_is_blind(self):
        self.listen("*.9000", OTHER, 400)
        for text in ("Active Internet connections (including servers)\n"
                     "Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)\n"
                     "tcp4       0      0  *.9000                 *.*                    LISTEN\n",
                     HEAD.replace("process:pid", "pid"), HEAD.replace("Proto Recv-Q", "Protocol RecvQ"), "", "netstat: illegal option\n"):
            self.netstat = lambda cmd, text=text: text
            self.assertEqual(self.go(), "blind", text[:60])
        self.assertEqual(self.ledger(), 0)

    def test_a_short_row_is_blind(self):
        self.socks.append("tcp4       0      0  *.9000                 *.*                    LISTEN      0 0 131072\n")
        self.assertEqual(self.go(), "blind")

    def test_netstat_failure_and_timeout_are_blind(self):
        for answer in (Cmd(1, "", "netstat: kvm not available"), Cmd(124, "", "timeout", True), Cmd(127, "", "not there")):
            self.netstat = lambda cmd, answer=answer: answer
            self.assertEqual(self.go(), "blind")
        self.assertEqual(self.ledger(), 0)

    def test_ps_that_names_nothing_is_blind_and_drops_nothing(self):
        self.run.table["/bin/ps -p"] = Cmd(1)
        self.assertEqual(self.go(), "blind")
        self.run.table["/bin/ps -p"] = Cmd(124, "", "timeout", True)
        self.assertEqual(self.go(), "blind")
        self.assertEqual(self.ledger(), 0)

    def test_one_process_that_exits_between_the_two_commands_is_skipped(self):
        self.socks.append(row("*.9300", "gone", 999))
        self.assertEqual(self.go(), "ok")
        self.assertEqual(self.ledger(), 0)


SERVICES = "An asterisk (*) denotes that a network service is disabled.\nExample Ethernet\nWi-Fi\n*Example Bridge\n"
PROXY_OFF = "<dictionary> {\n  ExceptionsList : <array> {\n    0 : *.local\n    1 : 169.254/16\n  }\n  FTPPassive : 1\n}\n"
PROXY_ON = ("<dictionary> {\n  ExceptionsList : <array> {\n    0 : *.local\n  }\n  FTPPassive : 1\n"
            "  HTTPEnable : 1\n  HTTPPort : 8080\n  HTTPProxy : 203.0.113.9\n"
            "  HTTPSEnable : 1\n  HTTPSPort : 8080\n  HTTPSProxy : 203.0.113.9\n  SOCKSEnable : 0\n}\n")


class DnsAndProxy(unittest.TestCase):
    def setUp(self):
        self.services = SERVICES
        self.dns = {"Example Ethernet": [], "Wi-Fi": [], "Example Bridge": []}
        self.proxy = PROXY_OFF
        self.run = FakeRun({
            "/usr/sbin/networksetup -listallnetworkservices": lambda cmd: self.services,
            "/usr/sbin/networksetup -getdnsservers": lambda cmd: self.answer(cmd[2]),
            "/usr/sbin/scutil --proxy": lambda cmd: self.proxy,
        })
        self.env = make_env(run=self.run)
        self.go()

    def answer(self, service):
        servers = self.dns.get(service)
        if isinstance(servers, Cmd):
            return servers
        if servers is None:
            return Cmd(4, "%s is not a recognized network service.\n** Error: The parameters were not valid.\n" % service)
        return "\n".join(servers) + "\n" if servers else "There aren't any DNS Servers set on %s.\n" % service

    def go(self):
        return engine.run_check(self.env, DNS)[0]

    def found(self):
        return sorted((r["severity"], r["title"]) for r in open_findings(self.env))

    def state(self):
        return tuple(self.env.db.execute("SELECT state, reason FROM checks").fetchone())

    def test_first_run_and_steady_state_are_silent(self):
        for _ in range(3):
            self.assertEqual(self.go(), "ok")
        self.assertEqual(self.env.db.execute("SELECT COUNT(*) FROM findings").fetchone()[0], 0)

    def test_resolvers_handed_out_by_a_network_are_never_read(self):
        """They change with every Wi-Fi network, so the check must not ask."""
        asked = set(" ".join(c[:2]) for c in self.run.calls)
        self.assertEqual(asked, {"/usr/sbin/networksetup -listallnetworkservices", "/usr/sbin/networksetup -getdnsservers",
                                 "/usr/sbin/scutil --proxy"})

    def test_hand_set_dns_is_high_with_before_and_after(self):
        self.dns["Wi-Fi"] = ["203.0.113.53", "203.0.113.54"]
        self.go()
        row_ = open_findings(self.env)[0]
        self.assertEqual((row_["severity"], row_["title"]),
                         ("high", "DNS servers set by hand on Wi-Fi: 203.0.113.53, 203.0.113.54"))
        self.assertIn('["Before", "none set by hand"]', row_["evidence"])
        self.assertIn('["Now", "203.0.113.53, 203.0.113.54"]', row_["evidence"])
        self.go()
        self.assertEqual(self.env.db.execute("SELECT COUNT(*) FROM findings").fetchone()[0], 1, "told once")

    def test_a_second_change_is_a_second_finding_and_clearing_is_a_note(self):
        self.dns["Wi-Fi"] = ["203.0.113.53"]
        self.go()
        self.dns["Wi-Fi"] = ["2001:db8::53"]
        self.go()
        self.dns["Wi-Fi"] = []
        self.go()
        self.assertEqual(self.found(), [("high", "DNS servers set by hand on Wi-Fi: 2001:db8::53"),
                                        ("high", "DNS servers set by hand on Wi-Fi: 203.0.113.53"),
                                        ("note", "Hand-set DNS servers removed from Wi-Fi")])

    def test_a_service_that_appears_later_with_dns_already_set_is_told(self):
        self.services += "Example Tunnel\nExample Dongle\n"
        self.dns["Example Tunnel"] = ["203.0.113.99"]
        self.dns["Example Dongle"] = []
        self.go()
        self.assertEqual(self.found(), [("high", "DNS servers set by hand on Example Tunnel: 203.0.113.99")])

    def test_dns_already_set_on_the_first_run_is_recorded_silently(self):
        self.dns["Wi-Fi"] = ["203.0.113.53"]
        env = make_env(run=self.run)
        engine.run_check(env, DNS)
        engine.run_check(env, DNS)
        self.assertEqual(open_findings(env), [])

    def test_service_list_shape_drift_blinds_dns_and_the_proxy_is_still_judged(self):
        self.services = "Example Ethernet\nWi-Fi\n"
        self.proxy = PROXY_ON
        self.assertEqual(self.go(), "ok")
        st, reason = self.state()
        self.assertEqual(st, "partial")
        self.assertIn("dns: the list of network services has changed shape", reason)
        self.assertEqual([f[0] for f in self.found()], ["high"])

    def test_one_failed_service_keeps_its_baseline(self):
        self.dns["Wi-Fi"] = ["203.0.113.53"]
        self.dns["Example Ethernet"] = Cmd(124, "", "timeout", True)
        self.go()
        st, reason = self.state()
        self.assertEqual(st, "partial")
        self.assertIn("dns Example Ethernet", reason)
        self.assertEqual(self.found(), [("high", "DNS servers set by hand on Wi-Fi: 203.0.113.53")])
        self.dns["Example Ethernet"] = ["203.0.113.77"]
        self.go()
        self.assertIn(("high", "DNS servers set by hand on Example Ethernet: 203.0.113.77"), self.found())
        self.assertEqual(self.state()[0], "finding")

    def test_an_answer_that_is_not_a_list_of_addresses_is_blind_for_that_service(self):
        for answer in (None, Cmd(0, "Error: could not read the setting\n"), Cmd(0, "")):
            self.dns["Wi-Fi"] = answer
            self.go()
            self.assertEqual(self.state()[0], "partial")
        self.assertEqual(self.found(), [])

    def test_proxy_turned_on_is_one_high_finding(self):
        self.proxy = PROXY_ON
        self.go()
        row_ = open_findings(self.env)[0]
        self.assertEqual((row_["severity"], row_["title"]), ("high", "System proxy changed: secure web proxy, web proxy"))
        self.assertIn('["web proxy", "203.0.113.9:8080, was off"]', row_["evidence"])
        self.go()
        self.assertEqual(self.env.db.execute("SELECT COUNT(*) FROM findings").fetchone()[0], 1, "told once")
        self.proxy = PROXY_OFF
        self.go()
        self.assertIn(("note", "System proxy turned off: secure web proxy, web proxy"), self.found())

    def test_pac_file_credentials_are_masked_everywhere(self):
        self.proxy = ("<dictionary> {\n  ProxyAutoConfigEnable : 1\n"
                      "  ProxyAutoConfigURLString : http://someone:s3cret@pac.example.test/proxy.pac?token=abc123\n}\n")
        self.go()
        row_ = open_findings(self.env)[0]
        self.assertEqual(row_["title"], "System proxy changed: proxy script (PAC file)")
        self.assertIn("***@pac[.]example[.]test/proxy.pac?***", row_["evidence"])
        dump = " ".join(str(v) for r in self.env.db.execute("SELECT * FROM findings").fetchall() for v in tuple(r))
        dump += " ".join(str(v) for r in self.env.db.execute("SELECT * FROM baseline").fetchall() for v in tuple(r))
        self.assertNotIn("s3cret", dump)
        self.assertNotIn("abc123", dump)

    def test_proxies_scoped_to_one_interface_are_not_the_system_proxy(self):
        self.proxy = ("<dictionary> {\n  FTPPassive : 1\n  __SCOPED__ : <dictionary> {\n    en9 : <dictionary> {\n"
                      "      HTTPEnable : 1\n      HTTPPort : 3128\n      HTTPProxy : 203.0.113.9\n    }\n  }\n}\n")
        self.go()
        self.assertEqual(self.found(), [])

    def test_proxy_shape_drift_is_partly_blind(self):
        self.dns["Wi-Fi"] = ["203.0.113.53"]
        for text in ("No proxy configuration available\n", "<dictionary> {\n  HTTPEnable : 1\n", "", Cmd(124, "", "timeout", True)):
            self.proxy = text
            self.go()
            st, reason = self.state()
            self.assertEqual(st, "partial")
            self.assertIn("proxy: scutil", reason)
        self.assertEqual(self.found(), [("high", "DNS servers set by hand on Wi-Fi: 203.0.113.53")])

    def test_both_sources_failing_is_blind(self):
        self.services = Cmd(124, "", "timeout", True)
        self.proxy = Cmd(1, "", "scutil: could not reach configd")
        self.assertEqual(self.go(), "blind")
        self.assertEqual(self.found(), [])


if __name__ == "__main__":
    unittest.main()
