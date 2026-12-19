"""Supabase checks. The API is a hand-written fake with invented projects."""
import json
import unittest

from tests.helpers import FakeHTTP, FakeRun, make_env, open_findings

from lib import engine, registry
from lib.util import Blind, Cmd
import checks.supabase  # noqa: F401  (registers the checks)

PROJECTS, ADVISORS = registry.CHECKS["supabase.projects"], registry.CHECKS["supabase.advisors"]
TOKEN = "sbp-not-a-real-token"
KEY = ("/usr/bin/security", "find-generic-password", "-s", "example-supabase")
API = "https://api.supabase.com"


def project(ref, name, status="ACTIVE_HEALTHY"):
    return {"id": ref, "ref": ref, "name": name, "status": status, "region": "us-east-1",
            "created_at": "2030-01-01T00:00:00Z", "organization_id": "org000001"}


def lint(level, name, title, obj, schema="public"):
    return {"name": name, "title": title, "level": level, "facing": "EXTERNAL", "categories": ["SECURITY"],
            "description": "Detects a risky setting.", "detail": "%s `%s.%s` needs attention." % (title, schema, obj),
            "remediation": "https://docs.example.test/lint/" + name,
            "metadata": {"name": obj, "schema": schema, "type": "table"}, "cache_key": "%s_%s_%s" % (name, schema, obj)}


RLS = ("ERROR", "rls_disabled_in_public", "RLS Disabled in Public")
PATH = ("WARN", "function_search_path_mutable", "Function Search Path Mutable")


class Cloud(object):
    def __init__(self):
        self.projects = [project("refaaaa", "shop"), project("refbbbb", "blog"), project("refcccc", "old", "INACTIVE")]
        self.lints = {"refaaaa": [], "refbbbb": [], "refcccc": []}
        self.fail = {}
        self.asked = []
        self.sent = []

    def __call__(self, url, data):
        path = url[len(API):]
        self.asked.append(path)
        for prefix, answer in self.fail.items():
            if path.startswith(prefix):
                return answer
        if path == "/v1/projects":
            return 200, self.projects
        if path.startswith("/v1/projects/") and path.endswith("/advisors/security"):
            return 200, {"lints": self.lints[path.split("/")[3]]}
        return 404, {"message": "Not found"}


class Web(FakeHTTP):
    def __init__(self, table):
        FakeHTTP.__init__(self, table)
        self.sent = []

    def __call__(self, url, headers=None, timeout=20, data=None, method=None, follow=True):
        self.sent.append({"url": url, "headers": dict(headers or {}), "follow": follow, "method": method, "data": data})
        return FakeHTTP.__call__(self, url, headers=headers, timeout=timeout, data=data, method=method, follow=follow)


def env_for(cloud, key=TOKEN + "\n", service="example-supabase"):
    web = Web({API: cloud, "https://captive.apple.com": (200, b"Success")})
    env = make_env({"supabase": {"keychain_service": service}}, run=FakeRun({KEY: key}), http=web)
    env.web = web
    return env


def run(env, chk):
    env.cache.clear()  # a real run starts with an empty cache
    return engine.run_check(env, chk)[0]


def status(env, chk):
    row = env.db.execute("SELECT state, reason FROM checks WHERE check_id=?", (chk.id,)).fetchone()
    return row["state"], row["reason"]


def found(env):
    return sorted((r["severity"], r["title"]) for r in open_findings(env))


class Unconfigured(unittest.TestCase):
    def test_no_keychain_item_named_means_no_calls(self):
        cloud = Cloud()
        env = env_for(cloud, service="")
        for chk in (PROJECTS, ADVISORS):
            self.assertEqual(run(env, chk), "ok")
        self.assertEqual((cloud.asked, found(env), [c for c in env.run.calls if "security" in c[0]]), ([], [], []))


class Projects(unittest.TestCase):
    def setUp(self):
        self.cloud = Cloud()
        self.env = env_for(self.cloud)
        run(self.env, PROJECTS)

    def test_first_run_is_silent(self):
        self.assertEqual((status(self.env, PROJECTS)[0], found(self.env)), ("ok", []))

    def test_new_project_is_high(self):
        self.cloud.projects.append(project("refdddd", "mystery"))
        run(self.env, PROJECTS)
        row = open_findings(self.env)[0]
        self.assertEqual((row["severity"], row["title"]), ("high", "New Supabase project: mystery"))
        self.assertIn('["Reference", "refdddd"]', row["evidence"])
        self.assertIn('"project": "supabase/mystery"', row["grp"])

    def test_removed_project_is_a_note_after_two_runs(self):
        del self.cloud.projects[1]
        run(self.env, PROJECTS)
        self.assertEqual(found(self.env), [])
        run(self.env, PROJECTS)
        self.assertEqual(found(self.env), [("note", "Supabase project removed: blog")])

    def test_token_goes_out_without_redirects_and_is_never_stored(self):
        self.cloud.projects.append(project("refdddd", "mystery"))
        self.cloud.lints["refaaaa"] = [lint(*RLS, obj="orders")]
        self.cloud.lints["refdddd"] = []
        run(self.env, PROJECTS)
        run(self.env, ADVISORS)
        api = [s for s in self.env.web.sent if s["url"].startswith(API)]
        for s in api:
            self.assertFalse(s["follow"])
            self.assertEqual(s["headers"].get("Authorization"), "Bearer " + TOKEN)
            self.assertEqual((s["method"], s["data"]), (None, None), "read-only: GET requests only")
        rows = [tuple(r) for t in ("findings", "baseline", "kv", "checks") for r in self.env.db.execute("SELECT * FROM %s" % t)]
        self.assertTrue(open_findings(self.env))
        self.assertNotIn(TOKEN, json.dumps(rows, default=str) + repr(self.env.cache))

    def test_missing_keychain_item_is_blind(self):
        env = env_for(self.cloud, key=Cmd(44, "", "could not be found"))
        self.assertEqual(run(env, PROJECTS), "blind")
        self.assertIn("supabase.keychain_service is missing", status(env, PROJECTS)[1])

    def test_locked_keychain_is_blind(self):
        env = env_for(self.cloud, key=Cmd(36, "", "User interaction is not allowed."))
        self.assertEqual(run(env, PROJECTS), "blind")
        self.assertEqual(run(env, ADVISORS), "blind")

    def test_refused_token_is_blind(self):
        self.cloud.fail["/v1/projects"] = (401, {"message": "Unauthorized"})
        self.assertEqual(run(self.env, PROJECTS), "blind")
        self.assertIn("refused the token (HTTP 401)", status(self.env, PROJECTS)[1])

    def test_timeout_is_blind(self):
        self.cloud.fail["/v1/projects"] = Blind("request failed (timeout)")
        self.assertEqual(run(self.env, PROJECTS), "blind")

    def test_shape_drift_is_blind(self):
        for drifted in ((200, {"projects": []}), (200, [{"ref": "refaaaa"}]), (200, b"<html>busy</html>"), (503, {"message": "busy"})):
            self.cloud.fail["/v1/projects"] = drifted
            self.assertEqual(run(self.env, PROJECTS), "blind", drifted)
        self.cloud.fail.clear()
        self.assertEqual(run(self.env, PROJECTS), "ok")
        self.assertEqual(found(self.env), [], "an unreadable list must never pass for an empty one")


class Advisors(unittest.TestCase):
    def setUp(self):
        self.cloud = Cloud()
        self.env = env_for(self.cloud)

    def test_clean_projects_raise_nothing_and_paused_ones_are_not_asked(self):
        self.assertEqual(run(self.env, ADVISORS), "ok")
        self.assertEqual((status(self.env, ADVISORS)[0], found(self.env)), ("ok", []))
        self.assertNotIn("/v1/projects/refcccc/advisors/security", self.cloud.asked)

    def test_error_is_a_high_condition_per_object(self):
        self.cloud.lints["refaaaa"] = [lint(*RLS, obj="orders"), lint(*RLS, obj="customers"),
                                       lint("INFO", "rls_enabled_no_policy", "RLS Enabled No Policy", "drafts")]
        run(self.env, ADVISORS)
        rows = open_findings(self.env)
        self.assertEqual(found(self.env), [("high", "Supabase shop: RLS Disabled in Public (public.customers)"),
                                           ("high", "Supabase shop: RLS Disabled in Public (public.orders)")])
        self.assertEqual(set(r["kind"] for r in rows), set(["condition"]))
        self.assertEqual(set(r["grp"] for r in rows), set(['{"project": "supabase/shop"}']))
        self.assertIn("hxxps://docs[.]example[.]test/lint/rls_disabled_in_public", rows[0]["evidence"])

    def test_fixed_error_clears_and_a_new_one_is_new(self):
        self.cloud.lints["refaaaa"] = [lint(*RLS, obj="orders")]
        run(self.env, ADVISORS)
        self.cloud.lints["refaaaa"] = [lint(*RLS, obj="invoices")]
        st, new = engine.run_check(self.env, ADVISORS)
        self.assertEqual(found(self.env), [("high", "Supabase shop: RLS Disabled in Public (public.invoices)")])
        self.assertEqual(len(new), 1)

    def test_warnings_are_one_note_per_project(self):
        self.cloud.lints["refaaaa"] = [lint(*PATH, obj="fn_%d" % i) for i in range(9)]
        self.cloud.lints["refaaaa"].append(lint("WARN", "extension_in_public", "Extension in Public", "citext"))
        self.cloud.lints["refbbbb"] = [lint(*PATH, obj="touch")]
        run(self.env, ADVISORS)
        rows = dict((r["title"], r) for r in open_findings(self.env))
        self.assertEqual(found(self.env), [("note", "Supabase blog: 1 security warning"), ("note", "Supabase shop: 10 security warnings")])
        shop = rows["Supabase shop: 10 security warnings"]
        self.assertEqual(shop["kind"], "condition")
        self.assertIn('["Function Search Path Mutable", "9: public.fn_0, public.fn_1, public.fn_2, public.fn_3 and more"]', shop["evidence"])
        self.assertIn('["Extension in Public", "1: public.citext"]', shop["evidence"])
        self.cloud.lints["refaaaa"].append(lint(*PATH, obj="fn_new"))
        st, new = engine.run_check(self.env, ADVISORS)
        self.assertEqual(new, [], "one more warning refreshes the note; it is not a new finding")
        self.assertIn(("note", "Supabase shop: 11 security warnings"), found(self.env))

    def test_partial_failure(self):
        """Week one: one API call failed mid-run. The project that could not
        be read keeps what it had, and the other one is still judged."""
        self.cloud.lints["refaaaa"] = [lint(*RLS, obj="orders")]
        self.cloud.lints["refbbbb"] = [lint(*RLS, obj="posts")]
        run(self.env, ADVISORS)
        self.cloud.fail["/v1/projects/refbbbb/advisors"] = (500, {"message": "upstream timed out"})
        self.cloud.lints["refaaaa"].append(lint(*RLS, obj="invoices"))
        run(self.env, ADVISORS)
        state, reason = status(self.env, ADVISORS)
        self.assertEqual(state, "partial")
        self.assertIn("blog: Supabase answered HTTP 500", reason)
        self.assertEqual(len(open_findings(self.env)), 3, "nothing cleared for the project that failed, and the new one is in")
        self.cloud.fail.clear()
        run(self.env, ADVISORS)
        run(self.env, ADVISORS)
        self.assertEqual((status(self.env, ADVISORS)[0], len(open_findings(self.env))), ("finding", 3))
        reopened = self.env.db.execute("SELECT SUM(reopened) FROM findings").fetchone()[0]
        self.assertEqual(reopened, 0, "nothing was cleared and raised again")

    def test_every_project_failing_is_blind(self):
        self.cloud.fail["/v1/projects/ref"] = Blind("request failed (timeout)")
        self.assertEqual(run(self.env, ADVISORS), "blind")

    def test_advisor_shape_drift_is_a_blind_part(self):
        self.cloud.lints["refaaaa"] = [lint(*RLS, obj="orders")]
        run(self.env, ADVISORS)
        for drifted in ((200, {"results": []}), (200, {"lints": [{"title": "no level"}]}), (200, [])):
            self.cloud.fail = {"/v1/projects/refaaaa/advisors": drifted}
            run(self.env, ADVISORS)
            self.assertEqual(status(self.env, ADVISORS)[0], "partial", drifted)
            self.assertEqual(len(open_findings(self.env)), 1, "an unreadable answer must not clear the condition")


if __name__ == "__main__":
    unittest.main()
