"""Core behavior. Each incident from the first week of running is a named test."""
import time
import unittest

from tests.helpers import Clock, FakeHTTP, FakeRun, make_check, make_env, open_findings, run_fn

from lib import config, deliver, engine, registry, sanitize, state, util, status
from lib.registry import Finding
from lib.util import Blind, Cmd, Missing


def items_check(name, items_by_run, severity="high"):
    """A check that diffs a set that changes from run to run."""
    runs = {"n": 0}

    def fn(ctx):
        cur = items_by_run[min(runs["n"], len(items_by_run) - 1)]
        runs["n"] += 1
        if isinstance(cur, Exception):
            raise cur
        d = ctx.diff(name, cur)
        out = [Finding("add:" + k, severity, "New item: %s" % k) for k in d.added]
        out += [Finding("back:" + k, "note", "Item is back: %s" % k) for k in d.returned]
        out += [Finding("del:" + k, "note", "Item removed: %s" % k) for k in d.removed]
        if d.mass_drop:
            out.append(Finding("drop", "high", "%d of %d items vanished at once" % d.mass_drop))
        return out
    return fn


class ThreeStates(unittest.TestCase):
    def test_blind_creates_nothing_and_closes_nothing(self):
        env = make_env()
        answers = [[Finding("fv", "urgent", "Disk encryption is off", kind="condition")], Blind("fdesetup timed out")]

        def fn(ctx):
            a = answers.pop(0)
            if isinstance(a, Exception):
                raise a
            return a
        chk = make_check(fn)
        self.assertEqual(engine.run_check(env, chk)[0], "ok")
        self.assertEqual(len(open_findings(env)), 1)
        st, new = engine.run_check(env, chk)
        self.assertEqual((st, new), ("blind", []))
        self.assertEqual(len(open_findings(env)), 1, "a blind run must not clear a condition")
        row = env.db.execute("SELECT * FROM checks").fetchone()
        self.assertEqual(row["state"], "blind")
        self.assertIn("timed out", row["reason"])

    def test_timeout_read_as_off(self):
        """Week one: a status command timed out and was reported as 'encryption
        is off', urgent, and stayed open for a week."""
        env = make_env(run=FakeRun({"/usr/bin/fdesetup status": Cmd(124, "", "timeout", True)}))

        def fn(ctx):
            c = ctx.run(["/usr/bin/fdesetup", "status"])
            ctx.expect(c.ok and "FileVault is" in c.out, "fdesetup gave no answer")
            return [] if "On" in c.out else [Finding("fv", "urgent", "Disk encryption is off", kind="condition")]
        self.assertEqual(run_fn(env, fn)[0], "blind")
        self.assertEqual(open_findings(env), [])

    def test_shape_drift_is_blind(self):
        """A tool that changes its output must not read as an empty list."""
        env = make_env(run=FakeRun({"netstat": "a table with different columns\n"}))

        def fn(ctx):
            out = ctx.run(["netstat", "-anv"]).out
            ctx.expect("Proto" in out.splitlines()[0], "netstat header changed")
            return []
        st, _ = run_fn(env, fn)
        self.assertEqual(st, "blind")

    def test_exception_is_blind_and_logged(self):
        env = make_env()
        st, _ = run_fn(env, lambda ctx: 1 / 0)
        self.assertEqual(st, "blind")
        self.assertIn("ZeroDivisionError", env.db.execute("SELECT reason FROM checks").fetchone()[0])

    def test_check_over_budget_is_blind(self):
        env = make_env()
        st, _ = run_fn(env, lambda ctx: time.sleep(5), budget=1)
        self.assertEqual(st, "blind")
        self.assertIn("timed out", env.db.execute("SELECT reason FROM checks").fetchone()[0])

    def test_no_network_is_blind(self):
        env = make_env(http=FakeHTTP({}))
        st, _ = run_fn(env, lambda ctx: [Finding("down", "urgent", "Site is down")], net=True)
        self.assertEqual(st, "blind")
        self.assertEqual(open_findings(env), [])

    def test_keychain_missing_differs_from_locked(self):
        run = FakeRun({("/usr/bin/security", "find-generic-password", "-s", "gone"): Cmd(44),
                       ("/usr/bin/security", "find-generic-password", "-s", "locked"): Cmd(36),
                       ("/usr/bin/security", "find-generic-password", "-s", "there"): "value\n"})
        self.assertEqual(util.keychain("there", run), "value")
        self.assertRaises(Missing, util.keychain, "gone", run)
        self.assertRaises(Blind, util.keychain, "locked", run)


class Baselines(unittest.TestCase):
    def test_empty_first_run(self):
        """Week one: the first scheduled run could not read anything, and the
        next good run reported 313 items as new."""
        env = make_env()
        many = ["item-%03d" % i for i in range(313)]
        chk = make_check(items_check("things", [Blind("Operation not permitted"), many, many]))
        self.assertEqual(engine.run_check(env, chk)[0], "blind")
        self.assertEqual(engine.run_check(env, chk)[0], "ok")
        self.assertEqual(open_findings(env), [], "the first complete answer is recorded silently")
        engine.run_check(env, chk)
        self.assertEqual(open_findings(env), [])

    def test_flood_after_a_falsely_empty_baseline_collapses(self):
        env = make_env()
        many = ["item-%03d" % i for i in range(40)]
        chk = make_check(items_check("things", [[], many]))
        engine.run_check(env, chk)
        engine.run_check(env, chk)
        shown = open_findings(env)
        self.assertEqual(len(shown), 1)
        self.assertIn("40 changes at once", shown[0]["title"])
        members = env.db.execute("SELECT COUNT(*) FROM findings WHERE collapsed_into=?", (shown[0]["id"],)).fetchone()[0]
        self.assertEqual(members, 40)

    def test_partial_failure(self):
        """Week one: one API call failed mid-run; eight items were reported
        removed, then new again the next day."""
        env = make_env()
        fail = {"b": False}

        def fn(ctx):
            out = []
            for part, items in (("a", ["one", "two"]), ("b", ["x", "y", "z", "w", "v", "u", "t", "s"])):
                if part == "b" and fail["b"]:
                    ctx.blind_part(part, "the API answered 500")
                    continue
                d = ctx.diff("vars", items, part=part)
                out += [Finding("add:%s:%s" % (part, k), "high", "New: %s" % k) for k in d.added]
                out += [Finding("del:%s:%s" % (part, k), "note", "Removed: %s" % k) for k in d.removed]
            return out
        chk = make_check(fn)
        engine.run_check(env, chk)
        fail["b"] = True
        engine.run_check(env, chk)
        self.assertEqual(env.db.execute("SELECT state FROM checks").fetchone()[0], "partial")
        fail["b"] = False
        engine.run_check(env, chk)
        engine.run_check(env, chk)
        self.assertEqual(open_findings(env), [])
        self.assertEqual(env.db.execute("SELECT state FROM checks").fetchone()[0], "ok")

    def test_blind_midway_loses_nothing(self):
        """A check that notices a change and then fails must notice it again."""
        env = make_env()
        mode = {"fail": False, "items": ["a"]}

        def fn(ctx):
            d = ctx.diff("things", mode["items"])
            if mode["fail"]:
                raise Blind("second half failed")
            return [Finding("add:" + k, "high", "New item: %s" % k) for k in d.added]
        chk = make_check(fn)
        engine.run_check(env, chk)
        mode.update(fail=True, items=["a", "b"])
        self.assertEqual(engine.run_check(env, chk)[0], "blind")
        mode["fail"] = False
        engine.run_check(env, chk)
        self.assertEqual([r["title"] for r in open_findings(env)], ["New item: b"])

    def test_port_flapping(self):
        """Week one: a music app's port came and went and raised eight findings."""
        env = make_env()
        on, off = ["ssh", "music"], ["ssh"]
        chk = make_check(items_check("ports", [on, off, on, off, on, on]))
        for _ in range(6):
            engine.run_check(env, chk)
        self.assertEqual(open_findings(env), [], "one missing run is never a removal")

    def test_removal_after_two_runs_then_return(self):
        env = make_env()
        chk = make_check(items_check("things", [["a", "b"], ["a"], ["a"], ["a", "b"]]))
        engine.run_check(env, chk)
        engine.run_check(env, chk)
        self.assertEqual(open_findings(env), [])
        engine.run_check(env, chk)
        self.assertEqual([r["title"] for r in open_findings(env)], ["Item removed: b"])
        engine.run_check(env, chk)
        self.assertIn("Item is back: b", [r["title"] for r in open_findings(env)])

    def test_mass_drop_breaker(self):
        env = make_env()
        full = ["a", "b", "c", "d", "e", "f"]
        chk = make_check(items_check("records", [full, ["a", "b"], ["a", "b"]]))
        engine.run_check(env, chk)
        engine.run_check(env, chk)
        self.assertEqual([r["title"] for r in open_findings(env)], ["4 of 6 items vanished at once"])
        engine.run_check(env, chk)
        titles = [r["title"] for r in open_findings(env)]
        self.assertEqual(len([t for t in titles if t.startswith("Item removed")]), 4)

    def test_small_partition_reports_removals_normally(self):
        env = make_env()
        chk = make_check(items_check("records", [["a", "b", "c"], ["a"], ["a"]]))
        for _ in range(2):
            engine.run_check(env, chk)
        self.assertEqual(open_findings(env), [])
        engine.run_check(env, chk)
        self.assertEqual(len(open_findings(env)), 2)

    def test_rotating_addresses(self):
        """Week one: a host's rotating addresses read as records removed and
        added. A changed value is one change, and the check decides if it matters."""
        env = make_env()
        ctx = engine.Ctx(env, make_check(lambda c: []))
        ctx.diff("dns", {"example.test A": "192.0.2.1"})
        d = ctx.diff("dns", {"example.test A": "192.0.2.77"})
        self.assertEqual(d.changed, [("example.test A", "192.0.2.1", "192.0.2.77")])
        self.assertEqual((d.added, d.removed), ([], []))


class Triage(unittest.TestCase):
    def test_event_closes_once_the_owner_was_told(self):
        env = make_env({"deliver": {"mode": "outbox"}})
        chk = make_check(items_check("things", [["a"], ["a", "b"], ["a", "b"]], severity="urgent"))
        engine.run_check(env, chk)
        engine.run_check(env, chk)
        self.assertEqual(len(open_findings(env)), 1)
        deliver.urgent(env)
        self.assertEqual(len(open_findings(env)), 1, "queued is not told")
        deliver.flush(env)
        self.assertEqual(open_findings(env), [])
        self.assertEqual(len(list(env.paths.outbox.glob("*-urgent.txt"))), 1)

    def test_condition_alerts_once_and_clears(self):
        env = make_env({"deliver": {"mode": "outbox"}})
        state_ = {"low": True}

        def fn(ctx):
            return [Finding("low", "urgent", "Disk nearly full", kind="condition")] if state_["low"] else []
        chk = make_check(fn)
        for _ in range(3):
            engine.run_check(env, chk)
            deliver.urgent(env)
            deliver.flush(env)
        self.assertEqual(env.db.execute("SELECT COUNT(*) FROM deliveries").fetchone()[0], 1)
        self.assertEqual(len(open_findings(env)), 1, "a condition stays open while it is true")
        state_["low"] = False
        engine.run_check(env, chk)
        self.assertEqual(open_findings(env), [])
        env.time.advance(7 * 3600)
        state_["low"] = True
        engine.run_check(env, chk)
        deliver.urgent(env)
        self.assertEqual(env.db.execute("SELECT COUNT(*) FROM deliveries").fetchone()[0], 2, "it cleared and came back hours later")

    def test_a_flapping_condition_rings_once(self):
        """Memory under load or a site on the edge clears and returns within
        minutes. It is listed as open each time and alerts once."""
        env = make_env({"deliver": {"mode": "outbox"}})
        low = {"now": True}

        def fn(ctx):
            return [Finding("low", "urgent", "Memory nearly exhausted", kind="condition")] if low["now"] else []
        chk = make_check(fn)
        for flip in (True, False, True, False, True):
            low["now"] = flip
            engine.run_check(env, chk)
            deliver.urgent(env)
            deliver.flush(env)
            env.time.advance(900)
        self.assertEqual(env.db.execute("SELECT COUNT(*) FROM deliveries").fetchone()[0], 1)
        self.assertEqual(len(open_findings(env)), 1, "it is still shown as open while true")

    def test_a_returning_condition_that_got_worse_rings_again(self):
        env = make_env({"deliver": {"mode": "outbox"}})
        level = {"sev": "high"}

        def fn(ctx):
            return [Finding("disk", level["sev"], "Disk low", kind="condition")] if level["sev"] else []
        chk = make_check(fn)
        engine.run_check(env, chk)
        deliver.daily_report(env)
        level["sev"] = None
        engine.run_check(env, chk)
        level["sev"] = "urgent"
        engine.run_check(env, chk)
        self.assertEqual(deliver.urgent(env), 1)

    def test_repeated_event_does_not_ring_twice_in_a_day(self):
        env = make_env({"deliver": {"mode": "outbox"}})
        chk = make_check(lambda ctx: [Finding("same", "urgent", "Same event every run")])
        for _ in range(4):
            engine.run_check(env, chk)
            deliver.urgent(env)
            deliver.flush(env)
            env.time.advance(900)
        self.assertEqual(env.db.execute("SELECT COUNT(*) FROM deliveries").fetchone()[0], 1)

    def test_incident_tells_one_story(self):
        env = make_env({"deliver": {"mode": "outbox"}})
        grp = {"signer": "TEAM123456", "label": "Example Sync", "app": "/Applications/Example Sync.app"}

        def fn(ctx):
            return [Finding("la1", "urgent", "New launch agent: com.example.sync", group=dict(grp, what="launch agent")),
                    Finding("la2", "high", "New launch agent: com.example.update", group=dict(grp, what="launch agent")),
                    Finding("port", "high", "New listening port 5309", group=dict(grp, what="listening port"))]
        run_fn(env, fn)
        deliver.urgent(env)
        row = env.db.execute("SELECT subject, body, finding_ids FROM deliveries").fetchone()
        self.assertIn("New software: Example Sync: 2 launch agents, 1 listening port", row["subject"])
        self.assertEqual(row["body"].count("New software:"), 1)
        self.assertEqual(len(__import__("json").loads(row["finding_ids"])), 3)

    def test_renamed_system_process(self):
        """Week one: a macOS update renamed the process on two ports and
        raised four findings."""
        env = make_env({"deliver": {"mode": "outbox"}},
                       run=FakeRun({"/usr/bin/sw_vers -buildVersion": "25C100\n",
                                    "/usr/sbin/sysctl -n kern.boottime": "{ sec = 1799990000, usec = 0 } now\n"}))
        engine._note_boot(env)
        env.run.table["/usr/bin/sw_vers -buildVersion"] = "25D200\n"
        engine._note_boot(env)

        def fn(ctx):
            return [Finding("p%d" % i, "high", "New listening port %d (system service)" % (5000 + i),
                            group={"apple": True, "what": "listening port"}) for i in range(4)]
        run_fn(env, fn)
        rows = open_findings(env)
        self.assertEqual(set(r["severity"] for r in rows), {"note"})
        self.assertEqual(len(set(r["incident_id"] for r in rows)), 1)
        deliver.daily_report(env)
        body = env.db.execute("SELECT body FROM deliveries").fetchone()[0]
        self.assertIn("macOS updated (build 25D200): 4 system changes", body)

    def test_ignore_rule_hides_and_counts(self):
        env = make_env()
        env.db.execute("INSERT INTO ignores (pattern, created) VALUES ('Example helper', ?)", (env.now(),))
        run_fn(env, lambda ctx: [Finding("a", "high", "New launch agent: Example helper"),
                                 Finding("b", "high", "New launch agent: something else")])
        self.assertEqual([r["title"] for r in open_findings(env)], ["New launch agent: something else"])
        self.assertEqual(env.db.execute("SELECT hits FROM ignores").fetchone()[0], 1)

    def test_expired_ignore_rule_stops_hiding(self):
        env = make_env()
        env.db.execute("INSERT INTO ignores (pattern, created, expires) VALUES ('Example helper', ?, ?)",
                       (env.now() - 100, env.now() - 1))
        run_fn(env, lambda ctx: [Finding("a", "high", "New launch agent: Example helper")])
        self.assertEqual(len(open_findings(env)), 1)

    def test_max_severity_caps(self):
        env = make_env()
        env.cfg["checks"]["test.check"] = {"max_severity": "note"}
        run_fn(env, lambda ctx: [Finding("a", "urgent", "Loud thing")])
        self.assertEqual(open_findings(env)[0]["severity"], "note")

    def test_hostile_text_is_cleaned_before_it_is_stored(self):
        env = make_env()
        run_fn(env, lambda ctx: [Finding("x", "high", "New extension: Evil\u202e\x07 see http://evil.example/x now",
                                         evidence=[("name", "a\nb\x1b[31m")])])
        r = open_findings(env)[0]
        self.assertNotIn("\u202e", r["title"])
        self.assertNotIn("\x07", r["title"])
        self.assertIn("hxxp://evil[.]example/x", r["title"])
        self.assertNotIn("\x1b", r["evidence"])


class Delivery(unittest.TestCase):
    LIVE = {"deliver": {"mode": "live", "notification": True,
                        "email": {"enabled": True, "from": "watch@example.test", "to": "owner@example.test",
                                  "keychain_service": "mail-key"}}}
    KEY = ("/usr/bin/security", "find-generic-password", "-s", "mail-key")

    def test_email_failure(self):
        """Week one: every alert email failed for five days and nothing said so."""
        http = FakeHTTP({"https://api.resend.com/": (500, {})})
        run = FakeRun({self.KEY: "k\n", "/usr/bin/osascript": ""})
        env = make_env(self.LIVE, run=run, http=http)
        run_fn(env, lambda ctx: [Finding("a", "urgent", "New launch agent: com.example.x")])
        deliver.urgent(env)
        for _ in range(3):
            deliver.flush(env)
            env.time.advance(3600)
        mail = env.db.execute("SELECT * FROM deliveries WHERE channel='email'").fetchone()
        self.assertEqual((mail["attempts"], mail["delivered_at"]), (3, None))
        failing = [r for r in open_findings(env, "self")]
        self.assertEqual(len(failing), 1)
        self.assertIn("not getting out by email", failing[0]["title"])
        notes = [c for c in run.calls if c[0] == "/usr/bin/osascript"]
        self.assertTrue(any("is failing" in " ".join(c) for c in notes), "the owner is told locally")
        http.table["https://api.resend.com/"] = (200, {"id": "x"})
        deliver.flush(env)
        mail = env.db.execute("SELECT * FROM deliveries WHERE channel='email' AND kind='urgent'").fetchone()
        self.assertIsNotNone(mail["delivered_at"], "the same message is sent once mail works again")
        self.assertEqual(open_findings(env, "self"), [])

    def test_a_failing_channel_is_not_retried_on_every_run(self):
        """A watched folder can start a run every minute. A message that failed
        waits five minutes, then ten, then twenty, before it is tried again."""
        http = FakeHTTP({"https://api.resend.com/": (500, {})})
        env = make_env(self.LIVE, run=FakeRun({self.KEY: "k\n", "/usr/bin/osascript": ""}), http=http)
        run_fn(env, lambda ctx: [Finding("a", "urgent", "New launch agent: com.example.x")])
        deliver.urgent(env)
        tries = lambda: env.db.execute("SELECT attempts FROM deliveries WHERE channel='email'").fetchone()[0]
        for _ in range(4):
            deliver.flush(env)
            env.time.advance(60)
        self.assertEqual(tries(), 1, "four runs in four minutes make one try")
        env.time.advance(300)
        deliver.flush(env)
        self.assertEqual(tries(), 2)
        env.time.advance(300)
        deliver.flush(env)
        self.assertEqual(tries(), 2, "the second wait is ten minutes")
        env.time.advance(400)
        deliver.flush(env)
        self.assertEqual(tries(), 3)

    def test_a_delivered_alert_stays_listed_until_it_is_answered(self):
        """An event closes once it is delivered. The status still lists an
        urgent one until the owner answers it, so it cannot slip by unread."""
        env = make_env({"deliver": {"mode": "outbox"}})
        run_fn(env, lambda ctx: [Finding("a", "urgent", "New launch agent: com.example.x")])
        deliver.urgent(env)
        deliver.flush(env)
        self.assertEqual(open_findings(env), [])
        text = status.text(env)
        self.assertIn("Told, no answer yet: 1.", text)
        self.assertIn("New launch agent: com.example.x  (urgent", text)
        fid = env.db.execute("SELECT id, fp FROM findings").fetchone()
        env.db.execute("INSERT INTO verdicts(fp, check_id, verdict, at) VALUES(?,?,?,?)",
                       (fid["fp"], "t.check", "ack", env.now()))
        self.assertNotIn("no answer yet", status.text(env))

    def test_notification_crash(self):
        """Week one: a notification timed out and the exception killed the run."""
        run = FakeRun({self.KEY: "k\n", "/usr/bin/osascript": Cmd(124, "", "timeout", True)})
        env = make_env(self.LIVE, run=run, http=FakeHTTP({"https://api.resend.com/": (200, {})}))
        run_fn(env, lambda ctx: [Finding("a", "urgent", "Disk encryption is off", kind="condition")])
        deliver.urgent(env)
        for _ in range(4):
            deliver.flush(env)
            env.time.advance(3600)
        note = env.db.execute("SELECT * FROM deliveries WHERE channel='notification'").fetchone()
        self.assertEqual((note["attempts"], note["gave_up"]), (3, 1))
        self.assertIsNotNone(env.db.execute("SELECT delivered_at FROM deliveries WHERE channel='email'").fetchone()[0])

    def test_notification_text_travels_as_arguments(self):
        run = FakeRun({"/usr/bin/osascript": ""})
        env = make_env(run=run)
        deliver.notify(env, 'title" & do shell script "id', 'body" & (do shell script "id") & "')
        call = run.calls[-1]
        script = [call[i + 1] for i, c in enumerate(call) if c == "-e"]
        self.assertFalse(any("do shell script" in s for s in script))
        self.assertIn("do shell script", call[-1])

    def test_missing_mail_key_is_a_failure_not_a_crash(self):
        run = FakeRun({self.KEY: Cmd(44), "/usr/bin/osascript": ""})
        env = make_env(self.LIVE, run=run)
        run_fn(env, lambda ctx: [Finding("a", "urgent", "Something urgent")])
        deliver.urgent(env)
        deliver.flush(env)
        self.assertIn("missing", env.db.execute("SELECT last_error FROM deliveries WHERE channel='email'").fetchone()[0])

    def test_daily_report_only_when_there_is_news(self):
        env = make_env({"deliver": {"mode": "outbox"}})
        self.assertEqual(deliver.daily_report(env), 0)
        self.assertEqual(env.db.execute("SELECT COUNT(*) FROM deliveries").fetchone()[0], 0)
        run_fn(env, lambda ctx: [Finding("a", "high", "New login item: Example"), Finding("b", "note", "Port closed")])
        deliver.daily_report(env)
        d = env.db.execute("SELECT subject, body FROM deliveries").fetchone()
        self.assertIn("0 urgent, 1 to check, 1 notes", d["subject"])
        self.assertIn("Look at these", d["body"])
        self.assertEqual(deliver.daily_report(env), 0)

    def test_blind_is_reported_once_and_again_after_a_day(self):
        env = make_env({"deliver": {"mode": "outbox"}})
        chk = make_check(lambda ctx: (_ for _ in ()).throw(Blind("cannot list Extensions")), id="mac.extensions")
        engine.run_check(env, chk)
        deliver.daily_report(env)
        self.assertIn("mac.extensions is blind", env.db.execute("SELECT body FROM deliveries").fetchone()[0])
        env.time.advance(3600)
        engine.run_check(env, chk)
        self.assertEqual(deliver.daily_report(env), 0)
        self.assertEqual(env.db.execute("SELECT COUNT(*) FROM deliveries").fetchone()[0], 1)
        env.time.advance(2 * 86400)
        engine.run_check(env, chk)
        deliver.daily_report(env)
        bodies = [r[0] for r in env.db.execute("SELECT body FROM deliveries ORDER BY id")]
        self.assertEqual(len(bodies), 2)
        self.assertIn("is blind for 2d", bodies[1])

    def test_weekly_always_sends(self):
        env = make_env({"deliver": {"mode": "outbox"}})
        deliver.weekly_report(env)
        d = env.db.execute("SELECT subject, body FROM deliveries").fetchone()
        self.assertIn("weekly", d["subject"])
        self.assertIn("This email always sends", d["body"])


class Clocks(unittest.TestCase):
    def test_sleep(self):
        """Week one: a night asleep read as 'watchers did not report in time'."""
        env = make_env()
        chk = make_check(lambda ctx: [])
        engine.run_check(env, chk)
        row = env.db.execute("SELECT * FROM checks").fetchone()
        env.time.advance(60, asleep=10 * 3600)
        self.assertFalse(engine.stale(env, chk, row), "ten hours asleep is not ten hours of silence")
        env.time.advance(3 * 900 + 60)
        self.assertTrue(engine.stale(env, chk, row), "45 awake minutes without a run is")

    def test_restart_does_not_read_as_stale(self):
        env = make_env()
        chk = make_check(lambda ctx: [])
        engine.run_check(env, chk)
        row = env.db.execute("SELECT * FROM checks").fetchone()
        env.boot += 5000
        env.time.a = 30.0
        self.assertFalse(engine.stale(env, chk, row))


class Config(unittest.TestCase):
    def _load(self, text):
        import os
        import tempfile
        d = tempfile.mkdtemp()
        p = os.path.join(d, "config.json")
        with open(p, "w") as f:
            f.write(text)
        return config.load(p, {"mac": {"disk_low_gb": 40}}, {"mac.disk": object()})

    def test_missing_file_is_a_valid_config(self):
        cfg, errors = config.load("/nonexistent/config.json", {}, {})
        self.assertEqual(errors, [])
        self.assertEqual(cfg["tiers"], ["mac"])

    def test_unknown_keys_are_errors(self):
        cfg, errors = self._load('{"deliver": {"emial": {}}, "mac": {"disk_low": 5}, "checks": {"mac.dsk": {}}}')
        self.assertEqual(sorted(errors), ["unknown check mac.dsk", "unknown key deliver.emial", "unknown key mac.disk_low"])

    def test_types_are_checked(self):
        cfg, errors = self._load('{"mac": {"disk_low_gb": "forty"}, "deliver": {"notification": 1}}')
        self.assertEqual(len(errors), 2)

    def test_check_options(self):
        cfg, errors = self._load('{"checks": {"mac.disk": {"enabled": false, "max_severity": "loud"}}}')
        self.assertEqual(len(errors), 1)
        self.assertFalse(cfg["checks"]["mac.disk"]["enabled"])


class Sanitize(unittest.TestCase):
    def test_control_and_hidden_characters_go(self):
        self.assertEqual(sanitize.clean("a\x00b\u200bc\U000e0041d\u202ee"), "abcde")

    def test_urls_are_defanged_and_credentials_masked(self):
        self.assertEqual(sanitize.clean("see https://user:pw@evil.example.com/a?b=1"),
                         "see hxxps://***@evil[.]example[.]com/a?b=1")

    def test_length_cap(self):
        self.assertEqual(len(sanitize.clean("x" * 500, 100)), 100)


class Tick(unittest.TestCase):
    def test_a_whole_run(self):
        import os
        import tempfile
        from lib.paths import Paths
        saved = dict(registry.CHECKS)
        registry.CHECKS.clear()
        try:
            registry.CHECKS["t.quick"] = make_check(lambda ctx: [Finding("u", "urgent", "Quick urgent thing")], id="t.quick")
            registry.CHECKS["t.daily"] = make_check(lambda ctx: [Finding("n", "note", "Daily note")], id="t.daily", every="daily")
            registry.CHECKS["t.blind"] = make_check(lambda ctx: (_ for _ in ()).throw(Blind("nope")), id="t.blind")
            paths = Paths(os.path.join(tempfile.mkdtemp(), "s")).ensure()
            with open(str(paths.config), "w") as f:
                f.write('{"deliver": {"mode": "outbox"}}')
            clock = Clock()
            doors = {"run": FakeRun({"/usr/bin/sw_vers": "25C100\n", "/usr/sbin/sysctl": "{ sec = 1, usec = 0 }\n"}),
                     "http": FakeHTTP(), "clock": clock, "awake": clock.awake}
            self.assertEqual(engine.tick(paths, doors=doors, force_daily=True, force_weekly=True), 0)
            kinds = sorted(p.name.split("-", 2)[2] for p in paths.outbox.glob("*.txt"))
            self.assertEqual(kinds, ["daily.txt", "urgent.txt", "weekly.txt"])
            text = paths.status_txt.read_text()
            self.assertIn("t.blind", text)
            self.assertIn("CHECKS THAT CANNOT SEE", text)
            import json
            import re
            brief = json.loads(paths.status_json.read_text())
            head = re.search(r"Open: (\d+) urgent, (\d+) to check, (\d+) notes?\.(?: Told, no answer yet: (\d+)\.)?"
                             r" Checks: (\d+) seeing, (\d+) blind\.", text)
            self.assertEqual([brief[k] for k in ("urgent", "check", "notes", "waiting", "seeing", "blind")],
                             [int(x or 0) for x in head.groups()], "the summary file and the text header agree")
            self.assertEqual((brief["app"], brief["at"], brief["config_errors"], brief["waiting"]), ("tsd-defense", clock(), 0, 1))
            self.assertGreaterEqual(brief["blind"], 1)
            self.assertEqual(oct(os.stat(str(paths.status_json)).st_mode & 0o777), "0o600")
            self.assertEqual(oct(os.stat(str(paths.db)).st_mode & 0o777), "0o600")
        finally:
            registry.CHECKS.clear()
            registry.CHECKS.update(saved)

    def test_config_error_stops_the_run_loudly(self):
        import os
        import tempfile
        from lib.paths import Paths
        paths = Paths(os.path.join(tempfile.mkdtemp(), "s")).ensure()
        with open(str(paths.config), "w") as f:
            f.write('{"delivr": {}}')
        run = FakeRun({"/usr/bin/osascript": ""})
        self.assertEqual(engine.tick(paths, doors={"run": run, "http": FakeHTTP()}), 2)
        self.assertIn("unknown key delivr", paths.status_txt.read_text())
        import json
        self.assertEqual(json.loads(paths.status_json.read_text())["config_errors"], 1)
        self.assertTrue(any(c[0] == "/usr/bin/osascript" for c in run.calls))


if __name__ == "__main__":
    unittest.main()
