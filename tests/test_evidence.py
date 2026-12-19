"""Signatures are judged with requirement tests, and a broken seal on an
app's other files is told apart from an unsigned program."""
import unittest

from tests.helpers import FakeRun, ctx_for, make_env

from lib import evidence
from lib.util import Cmd


def codesign(kind):
    """kind: apple, dev, dev-unnotarized, dev-modified, unsigned, hangs."""
    def answer(cmd):
        if kind == "hangs":
            return Cmd(124, "", "timeout", True)
        if cmd[1] == "-dv":
            return Cmd(0, "", "Identifier=com.example.app\nAuthority=Developer ID Application: Example Software (TEAM000001)\n"
                              "Authority=Developer ID Certification Authority\nTeamIdentifier=TEAM000001\n")
        req, loose = cmd[2], "--ignore-resources" in cmd
        if kind == "unsigned":
            return Cmd(1)
        if kind == "apple":
            return Cmd(0 if req == "-R=anchor apple" else 3)
        if kind == "dev-modified" and not loose:
            return Cmd(1, "", "a sealed resource is missing or invalid")
        if req == "-R=anchor apple":
            return Cmd(3)
        if req == "-R=notarized":
            return Cmd(3 if kind == "dev-unnotarized" else 0)
        return Cmd(0)
    return answer


def sign(kind, path="/Applications/Example.app/Contents/MacOS/Example"):
    env = make_env(run=FakeRun({"/usr/bin/codesign": codesign(kind), "/usr/bin/mdls": Cmd(0, "(null)")}))
    ctx = ctx_for(env)
    return ctx, evidence.signing(ctx, path)


class Signing(unittest.TestCase):
    def test_apple(self):
        _, sig = sign("apple", "/bin/ls")
        self.assertTrue(sig["apple"] and sig["signed"] and not sig["modified"])
        self.assertEqual(evidence.signer_line(sig), "Apple")

    def test_developer_signed_and_notarized(self):
        ctx, sig = sign("dev")
        self.assertEqual((sig["team"], sig["name"], sig["notarized"], sig["modified"]), ("TEAM000001", "Example Software", True, False))
        self.assertEqual(evidence.program_severity(ctx, "/Applications/Example.app/Contents/MacOS/Example", sig), "high")

    def test_not_notarized_outside_an_app_is_urgent(self):
        ctx, sig = sign("dev-unnotarized", "/usr/local/bin/helper")
        self.assertIn("not notarized", evidence.signer_line(sig))
        self.assertEqual(evidence.program_severity(ctx, "/usr/local/bin/helper", sig), "urgent")

    def test_a_broken_seal_is_not_unsigned(self):
        """Seen on a real Mac: a notarized app whose bundle lost files read as
        'unsigned'. The signer still checks out, and the evidence says what changed."""
        _, sig = sign("dev-modified")
        self.assertTrue(sig["signed"] and sig["notarized"] and sig["modified"])
        self.assertEqual(evidence.signer_line(sig), "Example Software (team TEAM000001), files inside the app changed after signing")

    def test_unsigned(self):
        ctx, sig = sign("unsigned", "/tmp/updater")
        self.assertFalse(sig["signed"])
        self.assertEqual(evidence.signer_line(sig), "unsigned")
        self.assertEqual(evidence.program_severity(ctx, "/tmp/updater", sig), "urgent")

    def test_a_hung_codesign_is_unknown_not_unsigned(self):
        _, sig = sign("hangs")
        self.assertFalse(sig["known"])
        self.assertEqual(evidence.signer_line(sig), "could not be checked")

    def test_a_signed_shell_is_still_urgent_as_a_launch_program(self):
        ctx, sig = sign("apple", "/bin/sh")
        self.assertEqual(evidence.program_severity(ctx, "/bin/sh", sig), "urgent")

    def test_a_certificate_name_alone_proves_nothing(self):
        """A self-signed certificate can carry any name. Only the requirement
        tests count, so a program that fails them is unsigned whatever -dv prints."""
        _, sig = sign("unsigned")
        self.assertEqual((sig["signed"], sig["name"], sig["team"]), (False, "", ""))


if __name__ == "__main__":
    unittest.main()
