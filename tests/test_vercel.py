"""Vercel checks. The API is a hand-written fake with invented teams."""
import json
import re
import unittest
from urllib.parse import parse_qs

from tests.helpers import FakeHTTP, FakeRun, make_env, open_findings

from lib import engine, registry
from lib.util import Blind, Cmd
import checks.vercel as vercel

TEAM, PROJECTS, VARIABLES = (registry.CHECKS["vercel." + n] for n in ("team", "projects", "variables"))
T1, T2 = "TEAM000001", "TEAM000002"
TOKEN_1, TOKEN_2 = "tok-one-not-real", "tok-two-not-real"
VALUE = "VALUE-MUST-NEVER-BE-READ"
TEAMS = [{"name": "studio", "team_id": T1, "keychain_service": "example-team-one"},
         {"name": "side", "team_id": T2, "keychain_service": "example-team-two"}]
KEY = ("/usr/bin/security", "find-generic-password", "-s")


def member(name, role="MEMBER", confirmed=True):
    return {"uid": "uid-" + name, "username": name, "email": name + "@example.test", "role": role,
            "confirmed": confirmed, "createdAt": 1790000000000}


def project(pid, name):
    return {"id": pid, "name": name, "targets": {"production": {"alias": [name + ".vercel.app"]}}}


def var(name, kind="encrypted", target=("production", "preview", "development")):
    return {"id": "env-" + name, "key": name, "type": kind, "target": list(target), "value": VALUE, "decrypted": False}


def domain(name, redirect=None):
    return {"name": name, "apexName": name, "redirect": redirect, "verified": True}


def deploy(who, name, created=1799990000000, target="production"):
    return {"uid": "dpl-%s-%d" % (who, created), "name": name, "url": "%s-abc123.vercel.app" % name, "created": created,
            "target": target, "creator": {"uid": "uid-" + who, "username": who, "email": who + "@example.test"}}


class Cloud(object):
    """A fake Vercel API. Tests change these fields between runs."""

    def __init__(self):
        self.members = {T1: [member("owner-one", "OWNER"), member("dev-two")], T2: [member("owner-one", "OWNER")]}
        self.projects = {T1: [project("prj_site", "site"), project("prj_shop", "shop")], T2: [project("prj_blog", "blog")]}
        self.envs = {"prj_site": [var("DATABASE_URL"), var("NEXT_PUBLIC_SITE_URL", "plain")],
                     "prj_shop": [var("SHOP_%d" % i, "plain") for i in range(8)], "prj_blog": []}
        self.domains = {"prj_site": [domain("site.vercel.app"), domain("example.test")],
                        "prj_shop": [domain("shop.vercel.app")], "prj_blog": [domain("blog.vercel.app")]}
        self.deployments = {T1: [deploy("owner-one", "site")], T2: []}
        self.fail = {}     # path prefix -> an answer to give instead
        self.pages = {}    # path -> list of pages, to test paging
        self.asked = []

    def __call__(self, url, data):
        path, _, query = url[len("https://api.vercel.com"):].partition("?")
        params = parse_qs(query)
        team = params.get("teamId", [""])[0]
        self.asked.append(path)
        for prefix, answer in self.fail.items():
            if path.startswith(prefix):
                return answer
        if path in self.pages:
            pages = self.pages[path]
            i = int(params.get("until", ["0"])[0])
            return 200, dict(pages[i], pagination={"next": i + 1 if i + 1 < len(pages) else None})
        if path == "/v9/projects":
            return 200, {"projects": self.projects[team], "pagination": {"count": len(self.projects[team]), "next": None}}
        if path == "/v6/deployments":
            return 200, {"deployments": self.deployments[team], "pagination": {"next": None}}
        m = re.match(r"^/v3/teams/([^/]+)/members$", path)
        if m:
            return 200, {"members": self.members[m.group(1)], "pagination": {}}
        m = re.match(r"^/v10/projects/([^/]+)/env$", path)
        if m:
            return 200, {"envs": self.envs[m.group(1)], "hiddenProductionEnvCount": 0}
        m = re.match(r"^/v9/projects/([^/]+)/domains$", path)
        if m:
            return 200, {"domains": self.domains[m.group(1)], "pagination": {"next": None}}
        return 404, {"error": {"code": "not_found", "message": "Not found"}}


class Web(FakeHTTP):
    """Remembers how each request was sent."""

    def __init__(self, table):
        FakeHTTP.__init__(self, table)
        self.sent = []

    def __call__(self, url, headers=None, timeout=20, data=None, method=None, follow=True):
        self.sent.append({"url": url, "headers": dict(headers or {}), "follow": follow, "method": method, "data": data})
        return FakeHTTP.__call__(self, url, headers=headers, timeout=timeout, data=data, method=method, follow=follow)


def env_for(cloud, teams=TEAMS, keys=None, **options):
    cfg = {"vercel": dict({"teams": teams}, **options)}
    table = {KEY + ("example-team-one",): TOKEN_1 + "\n", KEY + ("example-team-two",): TOKEN_2 + "\n"}
    table.update(keys or {})
    web = Web({"https://api.vercel.com": cloud, "https://captive.apple.com": (200, b"Success")})
    env = make_env(cfg, run=FakeRun(table), http=web)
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


def everything_stored(env):
    """All text the checks left behind: findings, baselines, small state, check reasons."""
    db = env.db
    rows = [tuple(r) for table in ("findings", "baseline", "kv", "checks") for r in db.execute("SELECT * FROM %s" % table)]
    return json.dumps(rows, default=str) + repr(env.cache)


class Names(unittest.TestCase):
    def test_browser_exposed_names(self):
        cases = {
            "NEXT_PUBLIC_STRIPE_SECRET_KEY": "urgent", "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY": "urgent",
            "VITE_DB_PASSWORD": "urgent", "REACT_APP_PRIVATE_KEY": "urgent", "NUXT_PUBLIC_CLIENT_SECRET": "urgent",
            "PUBLIC_API_TOKEN": "high", "EXPO_PUBLIC_API_KEY": "high", "GATSBY_APIKEY": "high",
            "NEXT_PUBLIC_KEY": "high",  # the prefix's own PUBLIC must not excuse it
            "NEXT_PUBLIC_SUPABASE_ANON_KEY": None, "NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY": None,
            "NEXT_PUBLIC_RECAPTCHA_SITE_KEY": None, "NEXT_PUBLIC_VAPID_PUBLIC_KEY": None,
            "NEXT_PUBLIC_TOKEN_URL": None, "NEXT_PUBLIC_KEY_CLIENT_ID": None, "VITE_TOKEN_MEASUREMENT_ID": None,
            "NEXT_PUBLIC_KEY_DSN": None, "NEXT_PUBLIC_KEY_APP_ID": None,
            "NEXT_PUBLIC_SITE_URL": None, "NEXT_PUBLIC_MONKEY_MODE": None, "VITE_TURKEY": None,
            # services whose browser keys are public by design
            "VITE_FIREBASE_API_KEY": None, "NEXT_PUBLIC_POSTHOG_KEY": None, "NEXT_PUBLIC_GOOGLE_MAPS_API_KEY": None,
            "NEXT_PUBLIC_MAPBOX_TOKEN": None, "REACT_APP_PUSHER_KEY": None, "PUBLIC_WEB3FORMS_ACCESS_KEY": None,
            # and what they never excuse
            "NEXT_PUBLIC_FIREBASE_PRIVATE_KEY": "urgent", "NEXT_PUBLIC_PUSHER_SECRET": "urgent",
            "NEXT_PUBLIC_WEATHER_API_KEY": "high", "NEXT_PUBLIC_SENTRY_AUTH_TOKEN": "high",
            "STRIPE_SECRET_KEY": None,  # a secret, but not one sent to browsers
        }
        for name, want in cases.items():
            hit = vercel.exposed(name)
            self.assertEqual(hit[0] if hit else None, want, name)

    def test_secret_shaped_names(self):
        for name in ("STRIPE_SECRET_KEY", "API_TOKEN", "JWT_PRIVATE_KEY", "DB_PASSWORD", "SUPABASE_SERVICE_ROLE_KEY", "OPENAI_APIKEY"):
            self.assertTrue(vercel.secret_shaped(name), name)
        for name in ("DATABASE_URL", "SUPABASE_ANON_KEY", "STRIPE_PUBLISHABLE_KEY", "NODE_ENV", "SENTRY_DSN", "MONKEY"):
            self.assertFalse(vercel.secret_shaped(name), name)


class Unconfigured(unittest.TestCase):
    def test_no_teams_means_no_calls_and_no_findings(self):
        cloud = Cloud()
        env = env_for(cloud, teams=[])
        for chk in (TEAM, PROJECTS, VARIABLES):
            self.assertEqual(run(env, chk), "ok")
        self.assertEqual((cloud.asked, found(env), [c for c in env.run.calls if "security" in c[0]]), ([], [], []))


class Team(unittest.TestCase):
    def setUp(self):
        self.cloud = Cloud()
        self.env = env_for(self.cloud)
        run(self.env, TEAM)

    def test_first_run_is_silent(self):
        self.assertEqual((status(self.env, TEAM)[0], found(self.env)), ("ok", []))

    def test_new_member_is_urgent(self):
        self.cloud.members[T1].append(member("stranger", "DEVELOPER"))
        run(self.env, TEAM)
        row = open_findings(self.env)[0]
        self.assertEqual((row["severity"], row["title"]), ("urgent", "New member on Vercel team studio: stranger (DEVELOPER)"))
        self.assertIn('["State", "member"]', row["evidence"])

    def test_pending_invite_is_urgent_and_its_acceptance_is_a_note(self):
        self.cloud.members[T1].append(member("stranger", confirmed=False))
        run(self.env, TEAM)
        self.assertIn("invited, not yet accepted", open_findings(self.env)[0]["evidence"])
        self.cloud.members[T1][-1] = member("stranger")
        run(self.env, TEAM)
        self.assertEqual(found(self.env), [("note", "Invite accepted on Vercel team studio: stranger"),
                                           ("urgent", "New member on Vercel team studio: stranger (MEMBER)")])

    def test_role_change_is_high(self):
        self.cloud.members[T1][1] = member("dev-two", "OWNER")
        run(self.env, TEAM)
        self.assertEqual(found(self.env), [("high", "Role changed on Vercel team studio: dev-two is now OWNER")])

    def test_removed_member_is_a_note_after_two_runs(self):
        del self.cloud.members[T1][1]
        run(self.env, TEAM)
        self.assertEqual(found(self.env), [])
        run(self.env, TEAM)
        self.assertEqual(found(self.env), [("note", "Member removed from Vercel team studio: dev-two")])

    def test_new_deployer_is_high_and_is_told_with_its_project(self):
        self.cloud.deployments[T1].append(deploy("stranger", "shop"))
        run(self.env, TEAM)
        row = open_findings(self.env)[0]
        self.assertEqual((row["severity"], row["title"]), ("high", "Deploy by an unexpected account: stranger on shop"))
        self.assertIn('"project": "vercel/shop"', row["grp"])
        self.assertIn("It has not deployed to this team before.", row["detail"])

    def test_known_deployer_coming_back_is_not_news(self):
        """The deploy list is a moving window. Someone who deploys once a
        month leaves it and comes back, and that is never a finding."""
        for deployments in ([], [], [], [deploy("owner-one", "site")], []):
            self.cloud.deployments[T1] = deployments
            self.env.time.advance(86400)
            run(self.env, TEAM)
        self.assertEqual(found(self.env), [])

    def test_the_window_reaches_back_to_the_last_look(self):
        self.env.time.advance(3 * 86400)
        run(self.env, TEAM)
        since = [int(parse_qs(s["url"].split("?")[1])["since"][0]) for s in self.env.web.sent if "/v6/deployments" in s["url"]]
        self.assertEqual(since[0], (1800000000 - 7 * 86400) * 1000, "the first look covers a week")
        self.assertEqual(since[-1], (1800000000 - 3600) * 1000, "later looks start an hour before the last one")


class ExpectedDeployers(unittest.TestCase):
    def test_declared_list_is_judged_from_the_first_look(self):
        cloud = Cloud()
        cloud.deployments[T1] = [deploy("owner-one", "site"), deploy("stranger", "shop", 1799990500000),
                                 deploy("stranger", "shop", 1799990900000, "preview")]
        env = env_for(cloud, expected_deployers=["Owner-One"])
        run(env, TEAM)
        row = open_findings(env)[0]
        self.assertEqual(found(env), [("high", "Deploy by an unexpected account: stranger on shop")])
        self.assertIn("vercel.expected_deployers", row["detail"])
        self.assertIn('["Deploys since the last look", "2"]', row["evidence"])
        run(env, TEAM)
        self.assertEqual(len(open_findings(env)), 1, "the same deployer is one finding, not one a day")

    def test_without_a_list_the_first_look_only_learns(self):
        cloud = Cloud()
        cloud.deployments[T1].append(deploy("stranger", "shop"))
        env = env_for(cloud)
        run(env, TEAM)
        self.assertEqual(found(env), [])


class Requests(unittest.TestCase):
    def test_token_goes_out_without_redirects_and_is_never_stored(self):
        cloud = Cloud()
        cloud.members[T1].append(member("stranger"))
        env = env_for(cloud)
        for chk in (TEAM, PROJECTS, VARIABLES):
            run(env, chk)
        cloud.members[T1].append(member("another"))
        cloud.envs["prj_site"].append(var("NEXT_PUBLIC_API_SECRET"))
        for chk in (TEAM, PROJECTS, VARIABLES):
            run(env, chk)
        api = [s for s in env.web.sent if s["url"].startswith("https://api.vercel.com")]
        self.assertTrue(api)
        for s in api:
            self.assertFalse(s["follow"], "a request that carries a token must not follow redirects")
            self.assertIn(s["headers"].get("Authorization"), ("Bearer " + TOKEN_1, "Bearer " + TOKEN_2))
            self.assertEqual((s["method"], s["data"]), (None, None), "read-only: GET requests only")
            self.assertNotIn("tok-", s["url"])
        stored = everything_stored(env)
        self.assertTrue(open_findings(env))
        for secret in (TOKEN_1, TOKEN_2, VALUE):
            self.assertNotIn(secret, stored)

    def test_each_team_is_asked_with_its_own_token(self):
        cloud = Cloud()
        env = env_for(cloud)
        run(env, PROJECTS)
        for s in env.web.sent:
            if "teamId=" + T2 in s["url"]:
                self.assertEqual(s["headers"]["Authorization"], "Bearer " + TOKEN_2)
            elif "teamId=" + T1 in s["url"]:
                self.assertEqual(s["headers"]["Authorization"], "Bearer " + TOKEN_1)


class Projects(unittest.TestCase):
    def setUp(self):
        self.cloud = Cloud()
        self.env = env_for(self.cloud)
        run(self.env, PROJECTS)

    def test_first_run_is_silent(self):
        self.assertEqual((status(self.env, PROJECTS)[0], found(self.env)), ("ok", []))

    def test_new_project_is_a_note_and_its_custom_domain_is_high(self):
        self.cloud.projects[T1].append(project("prj_new", "landing"))
        self.cloud.envs["prj_new"] = [var("API_TOKEN")]
        self.cloud.domains["prj_new"] = [domain("landing.vercel.app"), domain("shop.example.test")]
        run(self.env, PROJECTS)
        self.assertEqual(found(self.env), [("high", "New domain on Vercel project landing: shop.example.test"),
                                           ("note", "New Vercel project in studio: landing")])
        rows = open_findings(self.env)
        self.assertEqual(set(r["grp"] for r in rows), set(['{"project": "vercel/landing"}']))
        self.assertEqual(len(set(r["incident_id"] for r in rows)), 1, "one project, one story")

    def test_new_custom_domain_is_high_and_the_providers_own_is_a_note(self):
        self.cloud.domains["prj_site"] += [domain("www.example.test", "example.test"), domain("site-git-main.vercel.app")]
        run(self.env, PROJECTS)
        self.assertEqual(found(self.env), [("high", "New domain on Vercel project site: www.example.test"),
                                           ("note", "New domain on Vercel project site: site-git-main.vercel.app")])

    def test_changed_redirect_is_high(self):
        self.cloud.domains["prj_site"][1] = domain("example.test", "elsewhere.example.net")
        run(self.env, PROJECTS)
        self.assertEqual(found(self.env), [("high", "Domain example.test on Vercel project site now redirects to elsewhere.example.net")])

    def test_new_variable_names_are_one_note_per_project(self):
        self.cloud.envs["prj_site"] += [var("STRIPE_SECRET_KEY", "sensitive"), var("FEATURE_FLAG", "plain"),
                                        var("FEATURE_FLAG", "plain", ("preview",))]
        run(self.env, PROJECTS)
        row = open_findings(self.env)[0]
        self.assertEqual(found(self.env), [("note", "2 new variables on Vercel project site: FEATURE_FLAG, STRIPE_SECRET_KEY")])
        self.assertIn('"project": "vercel/site"', row["grp"])
        self.assertNotIn(VALUE, everything_stored(self.env))

    def test_removed_variable_is_a_note_after_two_runs(self):
        del self.cloud.envs["prj_site"][0]
        run(self.env, PROJECTS)
        self.assertEqual(found(self.env), [])
        run(self.env, PROJECTS)
        self.assertEqual(found(self.env), [("note", "1 variable removed from Vercel project site: DATABASE_URL")])

    def test_removed_project_is_a_note_after_two_runs(self):
        del self.cloud.projects[T1][1]
        run(self.env, PROJECTS)
        run(self.env, PROJECTS)
        self.assertEqual(found(self.env), [("note", "Vercel project removed from studio: shop")])


class Variables(unittest.TestCase):
    def setUp(self):
        self.cloud = Cloud()
        self.env = env_for(self.cloud)

    def test_clean_projects_raise_nothing(self):
        self.assertEqual(run(self.env, VARIABLES), "ok")
        self.assertEqual(found(self.env), [])

    def test_exposed_secret_is_urgent_and_exposed_key_is_high(self):
        self.cloud.envs["prj_site"] += [var("NEXT_PUBLIC_STRIPE_SECRET_KEY", "plain"), var("NEXT_PUBLIC_WEATHER_API_KEY", "plain"),
                                        var("NEXT_PUBLIC_SUPABASE_ANON_KEY", "plain"), var("NEXT_PUBLIC_WEATHER_API_KEY", "plain", ("preview",))]
        run(self.env, VARIABLES)
        rows = open_findings(self.env)
        self.assertEqual(found(self.env), [
            ("high", "Secret-shaped name is sent to browsers: NEXT_PUBLIC_WEATHER_API_KEY on Vercel project site"),
            ("urgent", "Secret-shaped name is sent to browsers: NEXT_PUBLIC_STRIPE_SECRET_KEY on Vercel project site")])
        self.assertEqual(set(r["kind"] for r in rows), set(["condition"]), "shown on the first run, cleared when fixed")
        self.assertEqual(set(r["grp"] for r in rows), set(['{"project": "vercel/site"}']))

    def test_renaming_the_variable_clears_it(self):
        self.cloud.envs["prj_site"].append(var("VITE_ADMIN_PASSWORD"))
        run(self.env, VARIABLES)
        self.assertEqual(len(open_findings(self.env)), 1)
        self.cloud.envs["prj_site"][-1] = var("ADMIN_PASSWORD", "sensitive")
        run(self.env, VARIABLES)
        self.assertEqual(found(self.env), [])

    def test_owner_can_accept_a_public_name(self):
        self.cloud.envs["prj_site"].append(var("NEXT_PUBLIC_WEATHER_API_KEY"))
        env = env_for(self.cloud, env_public_ok=["NEXT_PUBLIC_WEATHER_API_KEY"])
        run(env, VARIABLES)
        self.assertEqual(found(env), [])

    def test_not_sensitive_is_one_note_per_project_that_lists_the_names(self):
        self.cloud.envs["prj_site"] += [
            var("STRIPE_SECRET_KEY"), var("API_TOKEN", "plain", ("production",)),
            var("WEBHOOK_SECRET", "sensitive"),                 # already Sensitive
            var("LOCAL_DB_PASSWORD", "plain", ("development",)),  # never reaches a server
            var("SUPABASE_ANON_KEY"),                           # public by design
            var("VERCEL_OIDC_TOKEN", "system")]
        self.cloud.envs["prj_blog"] = [var("SESSION_SECRET")]
        run(self.env, VARIABLES)
        rows = dict((r["title"], r) for r in open_findings(self.env))
        self.assertEqual(found(self.env), [
            ("note", "1 secret-shaped variable on Vercel project blog is not marked Sensitive: SESSION_SECRET"),
            ("note", "2 secret-shaped variables on Vercel project site are not marked Sensitive: API_TOKEN, STRIPE_SECRET_KEY")])
        site = rows["2 secret-shaped variables on Vercel project site are not marked Sensitive: API_TOKEN, STRIPE_SECRET_KEY"]
        self.assertEqual(site["kind"], "condition")
        self.assertIn('["Variable", "API_TOKEN (plain)"]', site["evidence"])
        self.assertIn('["Variable", "STRIPE_SECRET_KEY (encrypted)"]', site["evidence"])
        for quiet in ("WEBHOOK_SECRET", "LOCAL_DB_PASSWORD", "SUPABASE_ANON_KEY", "VERCEL_OIDC_TOKEN"):
            self.assertNotIn(quiet, site["evidence"])
        self.cloud.envs["prj_site"].append(var("JWT_PRIVATE_KEY"))
        run(self.env, VARIABLES)
        self.assertEqual(len(open_findings(self.env)), 2, "a third name updates the same finding")
        self.assertIn("3 secret-shaped variables on Vercel project site", [r["title"][:48] for r in open_findings(self.env)])

    def test_marking_them_sensitive_clears_the_note(self):
        self.cloud.envs["prj_site"].append(var("STRIPE_SECRET_KEY"))
        run(self.env, VARIABLES)
        self.cloud.envs["prj_site"][-1] = var("STRIPE_SECRET_KEY", "sensitive")
        run(self.env, VARIABLES)
        self.assertEqual(found(self.env), [])


class Failures(unittest.TestCase):
    def setUp(self):
        self.cloud = Cloud()
        self.env = env_for(self.cloud)

    def test_partial_failure(self):
        """Week one: one API call failed mid-run; eight variables were
        reported removed, then new again the next day."""
        run(self.env, PROJECTS)
        self.cloud.fail["/v10/projects/prj_shop/env"] = (500, {"error": {"code": "internal_server_error"}})
        run(self.env, PROJECTS)
        state, reason = status(self.env, PROJECTS)
        self.assertEqual(state, "partial")
        self.assertIn("studio/shop variables", reason)
        self.assertNotIn("studio/site", reason)
        run(self.env, PROJECTS)
        self.cloud.fail.clear()
        run(self.env, PROJECTS)
        run(self.env, PROJECTS)
        self.assertEqual((status(self.env, PROJECTS)[0], found(self.env)), ("ok", []), "nothing removed, nothing new")

    def test_a_failed_project_keeps_its_conditions(self):
        self.cloud.envs["prj_shop"].append(var("VITE_ADMIN_PASSWORD"))
        run(self.env, VARIABLES)
        self.cloud.fail["/v10/projects/prj_shop/env"] = (500, {})
        run(self.env, VARIABLES)
        self.assertEqual(status(self.env, VARIABLES)[0], "partial")
        self.assertEqual(len(open_findings(self.env)), 1, "a project that could not be read clears nothing")

    def test_a_change_elsewhere_is_still_reported_during_a_failure(self):
        run(self.env, PROJECTS)
        self.cloud.fail["/v10/projects/prj_shop/env"] = Blind("request failed (timeout)")
        self.cloud.domains["prj_blog"].append(domain("blog.example.test"))
        run(self.env, PROJECTS)
        self.assertEqual(found(self.env), [("high", "New domain on Vercel project blog: blog.example.test")])

    def test_missing_keychain_item_blinds_that_team_only(self):
        env = env_for(self.cloud, keys={KEY + ("example-team-two",): Cmd(44, "", "could not be found")})
        self.assertEqual(run(env, PROJECTS), "ok")
        state, reason = status(env, PROJECTS)
        self.assertEqual(state, "partial")
        self.assertIn("side: the Keychain item for this team is missing", reason)
        self.assertNotIn("example-team-two", reason)
        self.assertIn("/v10/projects/prj_site/env", self.cloud.asked)

    def test_locked_keychain_is_blind(self):
        locked = Cmd(36, "", "User interaction is not allowed.")
        env = env_for(self.cloud, keys={KEY + ("example-team-one",): locked, KEY + ("example-team-two",): locked})
        for chk in (TEAM, PROJECTS, VARIABLES):
            self.assertEqual(run(env, chk), "blind")
        self.assertEqual(self.cloud.asked, [])

    def test_refused_token_is_blind(self):
        self.cloud.fail["/v"] = (403, {"error": {"code": "forbidden", "message": "Not authorized", "invalidToken": True}})
        for chk in (TEAM, PROJECTS, VARIABLES):
            self.assertEqual(run(self.env, chk), "blind")
            self.assertIn("refused the token", status(self.env, chk)[1])

    def test_shape_drift_is_blind(self):
        run(self.env, PROJECTS)
        for drifted in ((200, {"items": []}), (200, {"projects": {"prj_site": {}}}), (200, [1, 2]), (200, b"<html>maintenance</html>"),
                        (200, {"projects": [{"id": "prj_site"}]})):
            self.cloud.fail = {"/v9/projects": drifted}
            self.assertEqual(run(self.env, PROJECTS), "blind", drifted)
        self.cloud.fail.clear()
        self.assertEqual(run(self.env, PROJECTS), "ok")
        self.assertEqual(found(self.env), [], "an unreadable list must never pass for an empty one")

    def test_variable_list_shape_drift_is_a_blind_part(self):
        self.cloud.fail["/v10/projects/prj_site/env"] = (200, {"envs": [{"name": "X"}]})
        run(self.env, VARIABLES)
        state, reason = status(self.env, VARIABLES)
        self.assertEqual(state, "partial")
        self.assertIn("studio/site", reason)

    def test_pages_are_followed(self):
        page_1 = {"projects": [project("prj_site", "site")]}
        page_2 = {"projects": [project("prj_shop", "shop")]}
        self.cloud.pages["/v9/projects"] = [page_1, page_2]
        self.cloud.projects[T2] = []
        env = env_for(self.cloud, teams=TEAMS[:1])
        run(env, PROJECTS)
        self.assertIn("/v10/projects/prj_shop/env", self.cloud.asked)
        del self.cloud.pages["/v9/projects"]
        run(env, PROJECTS)
        self.assertEqual(found(env), [], "the second page was part of the baseline")

    def test_a_list_that_never_ends_is_blind(self):
        self.cloud.pages["/v9/projects"] = [{"projects": [project("prj_%d" % i, "p%d" % i)]} for i in range(40)]
        self.assertEqual(run(self.env, PROJECTS), "blind")
        self.assertIn("longer than this check reads", status(self.env, PROJECTS)[1])

    def test_three_failures_in_a_row_mean_vercel_is_down(self):
        run(self.env, PROJECTS)
        self.cloud.fail["/v10/projects/"] = Blind("request failed (timeout)")
        self.cloud.fail["/v9/projects/"] = Blind("request failed (timeout)")
        del self.cloud.asked[:]
        self.assertEqual(run(self.env, PROJECTS), "blind")
        self.assertIn("stopped answering", status(self.env, PROJECTS)[1])
        self.assertEqual(len(self.cloud.asked), 4, "the project list, then three failures, then it stops")

    def test_unusable_team_entry_is_a_blind_part(self):
        env = env_for(self.cloud, teams=[TEAMS[0], {"name": "broken"}])
        run(env, PROJECTS)
        state, reason = status(env, PROJECTS)
        self.assertEqual(state, "partial")
        self.assertIn("team 2", reason)

    def test_personal_account_without_a_team_id(self):
        self.cloud.projects[""] = [project("prj_own", "own")]
        self.cloud.envs["prj_own"], self.cloud.domains["prj_own"], self.cloud.deployments[""] = [], [], []
        env = env_for(self.cloud, teams=[{"name": "me", "team_id": "", "keychain_service": "example-team-one"}])
        for chk in (TEAM, PROJECTS, VARIABLES):
            self.assertEqual(run(env, chk), "ok")
        self.assertEqual([p for p in self.cloud.asked if "members" in p], [], "no team, no member list")
        self.assertEqual([s for s in env.web.sent if "teamId" in s["url"]], [])


if __name__ == "__main__":
    unittest.main()
