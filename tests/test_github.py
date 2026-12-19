"""GitHub checks. Every answer is a hand-written fake of what gh prints."""
import base64
import json
import unittest

from tests.helpers import FakeHTTP, FakeRun, make_env, open_findings, write

from lib import engine, registry
from lib.util import Cmd
import checks.github  # noqa: F401  (registers the checks)

REPOS, DEPENDABOT, KEYS, ACTIONS = (registry.CHECKS["github." + n] for n in ("repos", "dependabot", "keys", "actions"))
NET = {"https://captive.apple.com": (200, b"Success")}
PUBLIC_KEY = "ssh-ed25519 " + base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + b"k" * 32).decode()
A, B, C = "a" * 40, "b" * 40, "c" * 40
CI = ".github/workflows/ci.yml"


def repo(n, name, public=False, pushed="2030-01-01T00:00:00Z", archived=False, admin=True):
    return {"id": n, "full_name": name, "private": not public, "archived": archived, "pushed_at": pushed,
            "permissions": {"admin": admin, "push": True, "pull": True}}


def fail(status, message):
    """What gh prints when GitHub answers with an error."""
    return Cmd(1, json.dumps({"message": message, "status": str(status)}), "gh: %s (HTTP %d)\n" % (message, status))


def alert(pkg, severity="high", ghsa="GHSA-aaaa-bbbb-0001", summary="Prototype pollution", fixed="4.17.21"):
    return {"number": 1, "state": "open",
            "dependency": {"package": {"ecosystem": "npm", "name": pkg}, "manifest_path": "package-lock.json"},
            "security_advisory": {"ghsa_id": ghsa, "summary": summary, "severity": severity},
            "security_vulnerability": {"first_patched_version": {"identifier": fixed}},
            "html_url": "https://github.com/octo/site/security/dependabot/1"}


def workflow(path, sha):
    return {"name": path.split("/")[-1], "path": path, "sha": sha, "type": "file", "size": 120}


class Hub(object):
    """A fake account behind the gh command. `answers` maps an API path to
    one JSON value, or to a Cmd for a failure."""

    def __init__(self):
        self.login = "octo"
        self.repos = [repo(1, "octo/site"), repo(2, "octo/tools", public=True, pushed="2029-06-01T00:00:00Z")]
        self.answers = {}
        self.asked = []

    def __call__(self, cmd):
        assert cmd[1:5] == ["api", "--method", "GET", "--paginate"], cmd
        path = cmd[-1].split("?")[0]
        self.asked.append(path)
        if path in self.answers:
            a = self.answers[path]
            return a if isinstance(a, Cmd) else Cmd(0, json.dumps(a))
        if path == "user":
            return Cmd(0, json.dumps({"login": self.login}))
        if path == "user/repos":
            return Cmd(0, json.dumps(self.repos))
        if path in ("user/keys", "user/gpg_keys"):
            return fail(404, "Not Found")
        tail = path.split("/", 3)[3] if path.startswith("repos/") else ""
        if tail == "dependabot/alerts":
            return fail(403, "Dependabot alerts are disabled for this repository.")
        if tail == "keys":
            return Cmd(0, "[]")
        if tail == "actions/runners":
            return Cmd(0, json.dumps({"total_count": 0, "runners": []}))
        if tail == "actions/secrets":
            return Cmd(0, json.dumps({"total_count": 0, "secrets": []}))
        if tail == "contents/.github/workflows":
            return fail(404, "Not Found")
        return Cmd(127, "", "not faked")


def env_for(hub, extra_run=None, **options):
    cfg = {"github": dict({"account": "octo"}, **options.pop("github", {}))}
    cfg.update(options)
    table = {"gh": hub}
    table.update(extra_run or {})
    return make_env(cfg, run=FakeRun(table), http=FakeHTTP(NET))


def run(env, chk):
    env.cache.clear()  # a real run starts with an empty cache
    return engine.run_check(env, chk)[0]


def status(env, chk):
    row = env.db.execute("SELECT state, reason FROM checks WHERE check_id=?", (chk.id,)).fetchone()
    return row["state"], row["reason"]


def found(env):
    return sorted((r["severity"], r["title"]) for r in open_findings(env))


class Unconfigured(unittest.TestCase):
    def test_no_account_means_no_calls_and_no_findings(self):
        hub = Hub()
        env = make_env(run=FakeRun({"gh": hub}), http=FakeHTTP(NET))
        for chk in (REPOS, DEPENDABOT, KEYS, ACTIONS):
            self.assertEqual(run(env, chk), "ok")
        self.assertEqual((hub.asked, found(env)), ([], []))


class Repos(unittest.TestCase):
    def setUp(self):
        self.hub = Hub()
        self.env = env_for(self.hub, github={"expected_public": ["octo/blog"]})
        run(self.env, REPOS)

    def test_first_run_is_silent(self):
        self.assertEqual((status(self.env, REPOS)[0], found(self.env)), ("ok", []))

    def test_private_repo_turned_public_is_urgent(self):
        self.hub.repos[0] = repo(1, "octo/site", public=True)
        run(self.env, REPOS)
        row = open_findings(self.env)[0]
        self.assertEqual((row["severity"], row["title"]), ("urgent", "A private repo is now public: octo/site"))
        self.assertIn('["Before", "private"]', row["evidence"])
        self.assertIn('"project": "github/octo/site"', row["grp"])

    def test_new_public_repo_is_urgent_unless_it_was_expected(self):
        self.hub.repos += [repo(3, "octo/leak", public=True), repo(4, "octo/blog", public=True), repo(5, "octo/notes")]
        run(self.env, REPOS)
        self.assertEqual(found(self.env), [("note", "New public repo, as expected: octo/blog"),
                                           ("urgent", "New public repo: octo/leak")])

    def test_expected_repo_turning_public_is_only_a_note(self):
        self.hub.repos.append(repo(4, "octo/blog"))
        run(self.env, REPOS)
        self.hub.repos[-1] = repo(4, "octo/blog", public=True)
        run(self.env, REPOS)
        self.assertEqual(found(self.env), [("note", "A private repo is now public, as expected: octo/blog")])

    def test_renamed_public_repo_is_quiet(self):
        self.hub.repos[1] = repo(2, "octo/toolbox", public=True)
        run(self.env, REPOS)
        self.assertEqual(found(self.env), [])

    def test_removed_repo_is_named_after_two_runs(self):
        del self.hub.repos[0]
        run(self.env, REPOS)
        self.assertEqual(found(self.env), [])
        run(self.env, REPOS)
        self.assertEqual(found(self.env), [("note", "A repo is gone from the account: octo/site")])

    def test_pages_are_joined(self):
        """gh prints one JSON value per page, back to back."""
        many = [repo(i, "octo/r%02d" % i) for i in range(10, 16)]
        self.hub.answers["user/repos"] = Cmd(0, json.dumps(self.hub.repos + many[:3]) + json.dumps(many[3:]))
        run(self.env, REPOS)
        many[5] = repo(15, "octo/r15", public=True)
        self.hub.answers["user/repos"] = Cmd(0, json.dumps(self.hub.repos + many[:3]) + "\n" + json.dumps(many[3:]))
        run(self.env, REPOS)
        self.assertEqual(found(self.env), [("urgent", "A private repo is now public: octo/r15")])

    def test_a_token_that_lost_a_scope_is_one_finding(self):
        self.hub.repos += [repo(i, "octo/r%02d" % i) for i in range(10, 16)]
        run(self.env, REPOS)
        self.hub.repos = self.hub.repos[1:2]
        run(self.env, REPOS)
        self.assertEqual(found(self.env), [("high", "7 of 8 repos vanished from the account at once")])

    def test_gh_missing_is_blind(self):
        env = make_env({"github": {"account": "octo"}}, run=FakeRun(), http=FakeHTTP(NET))
        self.assertEqual(run(env, REPOS), "blind")
        self.assertIn("not installed", status(env, REPOS)[1])

    def test_logged_out_is_blind(self):
        self.hub.answers["user"] = Cmd(4, "", "To get started with GitHub CLI, please run:  gh auth login\n")
        self.assertEqual(run(self.env, REPOS), "blind")
        self.assertIn("not logged in", status(self.env, REPOS)[1])

    def test_refused_login_is_blind(self):
        self.hub.answers["user"] = fail(401, "Bad credentials")
        self.assertEqual(run(self.env, REPOS), "blind")
        self.assertIn("HTTP 401", status(self.env, REPOS)[1])

    def test_another_account_is_blind_and_changes_nothing(self):
        """Switching the gh account must not read as every repo vanishing."""
        self.hub.login, kept = "someone-else", self.hub.repos
        self.hub.repos = [repo(90, "someone-else/thing", public=True)]
        for _ in range(3):
            self.assertEqual(run(self.env, REPOS), "blind")
        self.assertIn("different account", status(self.env, REPOS)[1])
        self.hub.login, self.hub.repos = "octo", kept
        self.assertEqual(run(self.env, REPOS), "ok")
        self.assertEqual(found(self.env), [])

    def test_timeout_is_blind(self):
        self.hub.answers["user/repos"] = Cmd(124, "", "timeout", True)
        self.assertEqual(run(self.env, REPOS), "blind")
        self.assertIn("timed out", status(self.env, REPOS)[1])

    def test_shape_drift_is_blind(self):
        for drifted in ({"repositories": []}, [{"id": 1, "name": "site"}], Cmd(0, ""), Cmd(0, "<html>busy</html>")):
            self.hub.answers["user/repos"] = drifted
            self.assertEqual(run(self.env, REPOS), "blind", drifted)
        del self.hub.answers["user/repos"]
        self.assertEqual(run(self.env, REPOS), "ok")
        self.assertEqual(found(self.env), [], "an unreadable list must never pass for an empty one")


class Dependabot(unittest.TestCase):
    def setUp(self):
        self.hub = Hub()
        self.env = env_for(self.hub)
        self.alerts = "repos/octo/site/dependabot/alerts"

    def test_switched_off_alerts_are_an_empty_answer(self):
        self.assertEqual(run(self.env, DEPENDABOT), "ok")
        self.assertEqual((status(self.env, DEPENDABOT)[0], found(self.env)), ("ok", []))

    def test_one_high_condition_per_repo_and_package(self):
        self.hub.answers[self.alerts] = [alert("lodash", "critical"), alert("lodash", ghsa="GHSA-aaaa-bbbb-0002"), alert("axios")]
        run(self.env, DEPENDABOT)
        rows = open_findings(self.env)
        self.assertEqual(found(self.env), [("high", "octo/site: 2 advisories in lodash, worst critical"),
                                           ("high", "octo/site: high advisory in axios")])
        self.assertEqual(set(r["kind"] for r in rows), set(["condition"]))
        self.assertIn("GHSA-aaaa-bbbb-0001: Prototype pollution", rows[0]["evidence"] + rows[1]["evidence"])
        self.assertIn('["Fixed in", "4.17.21"]', rows[0]["evidence"])

    def test_fixed_alert_clears_by_itself(self):
        self.hub.answers[self.alerts] = [alert("lodash")]
        run(self.env, DEPENDABOT)
        self.hub.answers[self.alerts] = []
        run(self.env, DEPENDABOT)
        self.assertEqual(found(self.env), [])

    def test_refused_repo_is_a_blind_part_and_its_condition_stays(self):
        self.hub.answers[self.alerts] = [alert("lodash")]
        run(self.env, DEPENDABOT)
        self.hub.answers[self.alerts] = fail(403, "Resource not accessible by personal access token")
        run(self.env, DEPENDABOT)
        state, reason = status(self.env, DEPENDABOT)
        self.assertEqual(state, "partial")
        self.assertIn("octo/site", reason)
        self.assertEqual(found(self.env), [("high", "octo/site: high advisory in lodash")])

    def test_alert_shape_drift_is_blind_for_that_repo(self):
        self.hub.answers[self.alerts] = [{"number": 1, "state": "open"}]
        run(self.env, DEPENDABOT)
        self.assertEqual((status(self.env, DEPENDABOT)[0], found(self.env)), ("partial", []))

    def test_repo_with_open_alerts_stays_watched_past_the_limit(self):
        """A repo that drops out of the most recently pushed must not have its
        alerts clear and then come back."""
        env = env_for(self.hub, github={"repo_limit": 1})
        self.hub.answers[self.alerts] = [alert("lodash")]
        run(env, DEPENDABOT)
        self.hub.repos[1] = repo(2, "octo/tools", public=True, pushed="2031-01-01T00:00:00Z")
        del self.hub.asked[:]
        run(env, DEPENDABOT)
        self.assertIn(self.alerts, self.hub.asked)
        self.assertEqual(found(env), [("high", "octo/site: high advisory in lodash")])


class Keys(unittest.TestCase):
    def setUp(self):
        self.hub = Hub()
        self.hub.answers.update({"user/keys": [{"id": 1, "title": "laptop", "key": PUBLIC_KEY}], "user/gpg_keys": []})
        self.env = env_for(self.hub)
        run(self.env, KEYS)

    def test_first_run_is_silent(self):
        self.assertEqual((status(self.env, KEYS)[0], found(self.env)), ("ok", []))

    def test_new_deploy_key_is_high(self):
        self.hub.answers["repos/octo/site/keys"] = [{"id": 11, "title": "ci", "key": PUBLIC_KEY, "read_only": False,
                                                     "added_by": "octo", "created_at": "2030-01-02T00:00:00Z"}]
        run(self.env, KEYS)
        row = open_findings(self.env)[0]
        self.assertEqual((row["severity"], row["title"]), ("high", "New deploy key on octo/site: ci"))
        self.assertIn('["Access", "can push"]', row["evidence"])
        self.assertIn('["Fingerprint", "SHA256:', row["evidence"])
        self.assertIn('"project": "github/octo/site"', row["grp"])

    def test_new_ssh_key_on_the_account_is_urgent(self):
        self.hub.answers["user/keys"].append({"id": 2, "title": "unknown-host", "key": PUBLIC_KEY, "created_at": "2030-01-02T00:00:00Z"})
        run(self.env, KEYS)
        self.assertEqual(found(self.env), [("urgent", "New SSH key on the GitHub account: unknown-host")])

    def test_new_gpg_key_on_the_account_is_urgent(self):
        self.hub.answers["user/gpg_keys"] = [{"id": 3, "key_id": "3AA5C34371567BD2", "emails": [{"email": "octo@example.test"}]}]
        run(self.env, KEYS)
        row = open_findings(self.env)[0]
        self.assertEqual((row["severity"], row["title"]), ("urgent", "New GPG key on the GitHub account: 3AA5C34371567BD2"))
        self.assertIn('["Emails", "octo@example.test"]', row["evidence"])

    def test_missing_scopes_are_a_blind_part_that_names_the_fix(self):
        hub = Hub()  # this account answers 404 for both key lists
        env = env_for(hub)
        run(env, KEYS)
        state, reason = status(env, KEYS)
        self.assertEqual(state, "partial")
        self.assertIn("gh auth refresh -s read:public_key,read:gpg_key", reason)
        self.assertIn("account SSH keys", reason)
        self.assertIn("account GPG keys", reason)
        hub.answers["repos/octo/site/keys"] = [{"id": 11, "title": "ci", "key": PUBLIC_KEY, "read_only": True}]
        run(env, KEYS)
        self.assertEqual(found(env), [("high", "New deploy key on octo/site: ci")], "deploy keys are still watched")
        hub.answers.update({"user/keys": [{"id": 9, "title": "old", "key": PUBLIC_KEY}], "user/gpg_keys": []})
        run(env, KEYS)
        self.assertEqual(status(env, KEYS)[0], "finding")
        self.assertEqual(len(found(env)), 1, "keys seen for the first time after the scopes arrive are recorded silently")

    def test_forbidden_is_treated_like_missing_scopes(self):
        self.hub.answers["user/keys"] = fail(403, "Forbidden")
        run(self.env, KEYS)
        self.assertIn("gh auth refresh", status(self.env, KEYS)[1])

    def test_repo_you_do_not_administer_is_left_alone(self):
        self.hub.repos.append(repo(3, "club/shared", admin=False))
        del self.hub.asked[:]
        run(self.env, KEYS)
        self.assertNotIn("repos/club/shared/keys", self.hub.asked)
        self.assertIn("repos/octo/site/keys", self.hub.asked)


class Actions(unittest.TestCase):
    def setUp(self):
        self.hub = Hub()
        self.known = set([A, B])

        def git(cmd):
            self.assertEqual(cmd[:2] + cmd[3:5], ["/usr/bin/git", "-C", "cat-file", "-e"])
            return Cmd(0) if cmd[5] in self.known else Cmd(128, "", "fatal: Not a valid object name")
        self.wf = "repos/octo/site/contents/.github/workflows"
        self.hub.answers[self.wf] = [workflow(CI, A), {"name": "notes", "path": ".github/workflows/notes", "sha": C, "type": "dir"}]
        self.env = env_for(self.hub, {"/usr/bin/git": git}, secrets={"roots": ["~/code"]})
        write(self.env.home / "code" / "site" / ".git" / "config",
              '[core]\n\tbare = false\n[remote "origin"]\n\turl = git@github.com:octo/site.git\n')
        run(self.env, ACTIONS)

    def test_first_run_is_silent(self):
        self.assertEqual((status(self.env, ACTIONS)[0], found(self.env)), ("ok", []))

    def test_new_runner_is_urgent(self):
        self.hub.answers["repos/octo/site/actions/runners"] = {"total_count": 1, "runners": [
            {"id": 7, "name": "build-box", "os": "Linux", "status": "online", "labels": [{"name": "self-hosted"}]}]}
        run(self.env, ACTIONS)
        row = open_findings(self.env)[0]
        self.assertEqual((row["severity"], row["title"]), ("urgent", "New self-hosted runner on octo/site: build-box"))
        self.assertIn('["Labels", "self-hosted"]', row["evidence"])

    def test_new_workflow_file_is_high(self):
        self.hub.answers[self.wf].append(workflow(".github/workflows/deploy.yaml", B))
        run(self.env, ACTIONS)
        row = open_findings(self.env)[0]
        self.assertEqual((row["severity"], row["title"]),
                         ("high", "New workflow file in octo/site: .github/workflows/deploy.yaml"),
                         "a new file is high even when a local clone has it")
        self.assertIn("a local clone has this version", row["evidence"])

    def test_change_that_is_in_a_local_clone_is_a_note(self):
        self.hub.answers[self.wf][0] = workflow(CI, B)
        run(self.env, ACTIONS)
        self.assertEqual(found(self.env), [("note", "Workflow file changed in octo/site: " + CI)])

    def test_change_that_no_local_clone_has_is_high(self):
        self.hub.answers[self.wf][0] = workflow(CI, C)
        run(self.env, ACTIONS)
        row = open_findings(self.env)[0]
        self.assertEqual((row["severity"], row["title"]), ("high", "Workflow file changed outside this Mac in octo/site: " + CI))
        self.assertIn("no local clone has this version", row["evidence"])

    def test_change_in_a_repo_with_no_local_clone_is_high(self):
        other = "repos/octo/fresh/contents/.github/workflows"
        self.hub.repos.append(repo(3, "octo/fresh"))
        self.hub.answers[other] = [workflow(CI, A)]
        run(self.env, ACTIONS)
        self.assertEqual(found(self.env), [], "first sight of a repo is recorded silently")
        self.hub.answers[other] = [workflow(CI, B)]
        run(self.env, ACTIONS)
        row = open_findings(self.env)[0]
        self.assertEqual(row["severity"], "high")
        self.assertIn("no local clone of this repo was found", row["evidence"])

    def test_the_commit_author_is_never_asked(self):
        self.hub.answers[self.wf][0] = workflow(CI, C)
        del self.hub.asked[:]
        run(self.env, ACTIONS)
        self.assertEqual([p for p in self.hub.asked if "commit" in p], [])

    def test_a_blob_name_that_is_not_a_hash_never_reaches_git(self):
        self.hub.answers[self.wf][0] = workflow(CI, "--upload-pack=x")
        run(self.env, ACTIONS)
        self.assertEqual([c for c in self.env.run.calls if c[0] == "/usr/bin/git"], [])
        self.assertEqual(found(self.env)[0][0], "high")

    def test_removed_workflow_file_is_a_note_after_two_runs(self):
        self.hub.answers[self.wf] = fail(404, "Not Found")
        run(self.env, ACTIONS)
        self.assertEqual(found(self.env), [])
        run(self.env, ACTIONS)
        self.assertEqual(found(self.env), [("note", "Workflow file removed from octo/site: " + CI)])

    def test_new_secret_name_is_a_note(self):
        self.hub.answers["repos/octo/site/actions/secrets"] = {"total_count": 1, "secrets": [{"name": "DEPLOY_TOKEN"}]}
        run(self.env, ACTIONS)
        self.assertEqual(found(self.env), [("note", "New Actions secret name on octo/site: DEPLOY_TOKEN")])

    def test_runner_list_shape_drift_is_blind_for_that_repo(self):
        self.hub.answers["repos/octo/site/actions/runners"] = {"total": 0, "items": []}
        run(self.env, ACTIONS)
        state, reason = status(self.env, ACTIONS)
        self.assertEqual(state, "partial")
        self.assertIn("octo/site", reason)


class Failures(unittest.TestCase):
    def setUp(self):
        self.hub = Hub()
        self.hub.answers.update({"user/keys": [], "user/gpg_keys": []})
        for name in ("site", "tools"):
            self.hub.answers["repos/octo/%s/keys" % name] = [{"id": i, "title": "key-%d" % i, "key": PUBLIC_KEY} for i in range(1, 6)]
            self.hub.answers["repos/octo/%s/actions/secrets" % name] = {
                "total_count": 5, "secrets": [{"name": "SECRET_%d" % i} for i in range(5)]}
            self.hub.answers["repos/octo/%s/contents/.github/workflows" % name] = [workflow(CI, A)]
        self.env = env_for(self.hub)

    def test_partial_failure(self):
        """Week one: one API call failed mid-run; eight items were reported
        removed, then new again the next day."""
        for chk, path in ((KEYS, "repos/octo/tools/keys"), (ACTIONS, "repos/octo/tools/actions/secrets")):
            good = self.hub.answers[path]
            run(self.env, chk)
            self.hub.answers[path] = fail(502, "Server Error")
            run(self.env, chk)
            state, reason = status(self.env, chk)
            self.assertEqual(state, "partial")
            self.assertIn("octo/tools", reason)
            self.assertNotIn("octo/site", reason)
            run(self.env, chk)
            self.hub.answers[path] = good
            run(self.env, chk)
            run(self.env, chk)
            self.assertEqual((status(self.env, chk)[0], found(self.env)), ("ok", []), "nothing removed, nothing new")

    def test_a_failure_does_not_hide_a_change_seen_before_it(self):
        run(self.env, ACTIONS)
        self.hub.answers["repos/octo/tools/contents/.github/workflows"] = [workflow(CI, A), workflow(".github/workflows/x.yml", B)]
        self.hub.answers["repos/octo/tools/actions/secrets"] = Cmd(124, "", "timeout", True)
        run(self.env, ACTIONS)
        self.assertEqual(status(self.env, ACTIONS)[0], "partial")
        self.assertEqual(found(self.env), [("high", "New workflow file in octo/tools: .github/workflows/x.yml")])

    def test_three_failures_in_a_row_mean_github_is_down(self):
        self.hub.repos += [repo(i, "octo/r%d" % i) for i in range(10, 14)]
        run(self.env, KEYS)
        for r in self.hub.repos:
            self.hub.answers["repos/%s/keys" % r["full_name"]] = Cmd(124, "", "timeout", True)
        del self.hub.asked[:]
        self.assertEqual(run(self.env, KEYS), "blind")
        self.assertIn("stopped answering", status(self.env, KEYS)[1])
        self.assertEqual(len([p for p in self.hub.asked if p.endswith("/keys") and p.startswith("repos/")]), 3)

    def test_rate_limit_is_blind(self):
        for name in ("site", "tools"):
            self.hub.answers["repos/octo/%s/keys" % name] = fail(403, "API rate limit exceeded for user ID 1.")
        self.assertEqual(run(self.env, KEYS), "blind")
        self.assertIn("rate limit", status(self.env, KEYS)[1])

    def test_limit_caps_the_calls_to_the_most_recently_pushed(self):
        self.hub.repos = [repo(i, "octo/r%d" % i, pushed="2030-01-%02dT00:00:00Z" % i) for i in range(1, 8)]
        self.hub.repos.append(repo(8, "octo/old", pushed="2031-01-01T00:00:00Z", archived=True))
        env = env_for(self.hub, github={"repo_limit": 2})
        for chk in (KEYS, ACTIONS, DEPENDABOT):
            del self.hub.asked[:]
            run(env, chk)
            asked = sorted(set(p.split("/")[2] for p in self.hub.asked if p.startswith("repos/")))
            self.assertEqual(asked, ["r6", "r7"], chk.id)


if __name__ == "__main__":
    unittest.main()
