"""Secrets in commits and shell history, and commit identity. git and gitleaks
are faked; reports, reflogs and keys are written by hand. Key-shaped strings
are built from pieces so this file holds none."""
import json
import os
import unittest

from tests.helpers import FakeRun, make_env, open_findings, write

from lib import engine, registry
from lib.util import Cmd
import checks.secrets as secrets

COMMITS = registry.CHECKS["secrets.commits"]
HISTORY = registry.CHECKS["secrets.history"]
IDENTITY = registry.CHECKS["secrets.identity"]
GITLEAKS = "/opt/homebrew/bin/gitleaks"
ROOTS = {"secrets": {"roots": ["~/code"]}}
LEAKED = "LEAKED-" + "VALUE-0001"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
GITHUB_TOKEN = "ghp_" + "a1B2c3D4" * 5
AWS_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"


def leak(path="config/prod.env", line=3, rule="generic-api-key", commit=COMMIT):
    """One gitleaks report entry. A real one is redacted; this one is not, to
    prove the value is never read."""
    return {"Description": "Generic API Key", "StartLine": line, "EndLine": line, "StartColumn": 1, "EndColumn": 40,
            "Match": "key = " + LEAKED, "Secret": LEAKED, "File": path, "SymlinkFile": "", "Commit": commit, "Entropy": 4.1,
            "Author": "Someone", "Email": "someone@example.test", "Date": "2030-01-05T10:00:00Z", "Message": "add config",
            "Tags": [], "RuleID": rule, "Fingerprint": "%s:%s:%s:%d" % (commit, path, rule, line)}


class Tools(object):
    """Fake git and gitleaks, keyed by repo folder name."""

    def __init__(self):
        self.recent = {}     # repo -> False when nothing was committed in the window
        self.reports = {}    # repo -> list of leaks, or a Cmd to return as is
        self.branches = {}   # short commit -> output of `git branch -r --contains`
        self.remotes = {}    # repo -> output of `git remote -v`
        self.reflogs = {}    # repo -> output of the reflog walk, or a Cmd
        self.scans = []

    def git(self, cmd):
        repo, verb = os.path.basename(cmd[2]), cmd[3]
        if verb == "log" and "-g" in cmd:
            answer = self.reflogs.get(repo, "")
            return answer if isinstance(answer, Cmd) else Cmd(0, answer)
        if verb == "log":
            return Cmd(0, COMMIT + "\n" if self.recent.get(repo, True) else "")
        if verb == "branch":
            answer = self.branches.get(cmd[-1], "")
            return answer if isinstance(answer, Cmd) else Cmd(0, answer)
        if verb == "remote":
            answer = self.remotes.get(repo, "")
            return answer if isinstance(answer, Cmd) else Cmd(0, answer)
        if verb == "rev-parse":
            return Cmd(1)
        return Cmd(129, "", "unknown")

    def gitleaks(self, cmd):
        self.scans.append(cmd)
        answer = self.reports.get(os.path.basename(cmd[2]), [])
        return answer if isinstance(answer, Cmd) else Cmd(0, json.dumps(answer))

    def table(self, installed=True):
        t = {"/usr/bin/git": self.git}
        if installed:
            t[GITLEAKS + " version"] = Cmd(0, "8.0.0\n")
            t[GITLEAKS + " git"] = self.gitleaks
        return t


def repo(env, rel):
    os.makedirs(str(env.home / rel / ".git"))
    return env.home / rel


def run(env, chk):
    env.cache.clear()  # a real run starts with an empty cache
    return engine.run_check(env, chk)[0]


def titles(env):
    return sorted(r["title"] for r in open_findings(env))


def state_of(env, chk):
    row = env.db.execute("SELECT state, reason FROM checks WHERE check_id=?", (chk.id,)).fetchone()
    return row["state"], row["reason"]


def stored(env):
    out = []
    for table in ("findings", "baseline", "kv", "checks"):
        for row in env.db.execute("SELECT * FROM %s" % table):
            out.append(" ".join(str(v) for v in tuple(row)))
    return "\n".join(out)


def tell(env):
    """What delivery does: the owner was told, so open events close."""
    env.db.execute("UPDATE findings SET status='closed', closed_at=?, told=1 WHERE kind='event' AND status='open'", (env.now(),))


class Commits(unittest.TestCase):
    def setUp(self):
        self.tools = Tools()
        self.env = make_env(ROOTS, run=FakeRun(self.tools.table()))
        repo(self.env, "code/app")
        repo(self.env, "code/site")

    def test_no_roots_means_nothing_runs(self):
        env = make_env(run=FakeRun(self.tools.table()))
        self.assertEqual(run(env, COMMITS), "ok")
        self.assertEqual(env.run.calls, [])

    def test_clean_repos_are_ok(self):
        self.assertEqual(run(self.env, COMMITS), "ok")
        self.assertEqual(titles(self.env), [])
        self.assertEqual(len(self.tools.scans), 2)

    def test_missing_gitleaks_is_blind_with_a_clear_message(self):
        env = make_env(ROOTS, run=FakeRun(self.tools.table(installed=False)))
        repo(env, "code/app")
        self.assertEqual(run(env, COMMITS), "blind")
        self.assertIn("gitleaks is not installed", state_of(env, COMMITS)[1])

    def test_gitleaks_in_the_other_homebrew_folder_is_found(self):
        env = make_env(ROOTS, run=FakeRun({"/usr/bin/git": self.tools.git, "/usr/local/bin/gitleaks version": Cmd(0, "8.0.0"),
                                           "/usr/local/bin/gitleaks git": self.tools.gitleaks}))
        repo(env, "code/app")
        self.assertEqual(run(env, COMMITS), "ok")
        self.assertEqual(self.tools.scans[0][0], "/usr/local/bin/gitleaks")

    def test_pushed_leak_is_urgent_and_holds_no_value(self):
        self.tools.reports["app"] = [leak()]
        self.tools.branches[COMMIT[:8]] = "  origin/HEAD -> origin/main\n  origin/main\n"
        run(self.env, COMMITS)
        row = open_findings(self.env)[0]
        self.assertEqual(row["severity"], "urgent")
        self.assertEqual(row["title"], "Secret committed in app: generic-api-key in config/prod.env line 3")
        self.assertIn('["Repo", "~/code/app"]', row["evidence"])
        self.assertIn('["Commit", "01234567"]', row["evidence"])
        self.assertIn('["Pushed", "yes, on origin/main"]', row["evidence"])
        saved = stored(self.env)
        for private in (LEAKED, "someone@example.test", "add config"):
            self.assertNotIn(private, saved)

    def test_local_only_leak_is_high(self):
        self.tools.reports["app"] = [leak()]
        run(self.env, COMMITS)
        row = open_findings(self.env)[0]
        self.assertEqual(row["severity"], "high")
        self.assertIn('["Pushed", "no, local only"]', row["evidence"])

    def test_gitleaks_always_runs_redacted_over_the_window(self):
        env = make_env({"secrets": {"roots": ["~/code"], "days": 5}}, run=FakeRun(self.tools.table()))
        repo(env, "code/app")
        run(env, COMMITS)
        cmd = self.tools.scans[0]
        self.assertIn("--redact", cmd)
        self.assertIn("--log-opts=--all --since=5.days.ago --no-textconv", cmd)
        self.assertNotIn("--config", cmd)

    def test_same_leak_is_not_told_again_while_it_stays_in_the_window(self):
        self.tools.reports["app"] = [leak()]
        run(self.env, COMMITS)
        self.assertEqual(len(open_findings(self.env)), 1)
        tell(self.env)
        for _ in range(3):
            self.env.time.advance(86400)
            run(self.env, COMMITS)
        self.assertEqual(titles(self.env), [])

    def test_a_local_leak_that_gets_pushed_is_told_as_urgent(self):
        self.tools.reports["app"] = [leak()]
        run(self.env, COMMITS)
        tell(self.env)
        self.env.time.advance(86400)
        self.tools.branches[COMMIT[:8]] = "  origin/main\n"
        run(self.env, COMMITS)
        self.assertEqual([r["severity"] for r in open_findings(self.env)], ["urgent"])

    def test_repo_with_no_recent_commits_is_not_scanned(self):
        self.tools.recent["app"] = False
        self.tools.reports["app"] = [leak()]
        run(self.env, COMMITS)
        self.assertEqual([os.path.basename(c[2]) for c in self.tools.scans], ["site"])
        self.assertEqual(titles(self.env), [])

    def test_timeout_on_one_repo_is_partly_blind_and_the_rest_is_kept(self):
        self.tools.reports["app"] = Cmd(124, "", "timeout", True)
        self.tools.reports["site"] = [leak(path="keys.txt", line=1)]
        self.assertEqual(run(self.env, COMMITS), "ok")
        st, reason = state_of(self.env, COMMITS)
        self.assertEqual(st, "partial")
        self.assertIn("~/code/app: gitleaks timed out", reason)
        self.assertEqual(titles(self.env), ["Secret committed in site: generic-api-key in keys.txt line 1"])

    def test_report_that_changed_shape_is_blind_never_empty(self):
        for report in ({"findings": []}, [{"rule": "x", "path": "y"}], Cmd(0, "no leaks found"), Cmd(1, "", "fatal")):
            tools = Tools()
            tools.reports["app"] = report
            env = make_env(ROOTS, run=FakeRun(tools.table()))
            repo(env, "code/app")
            run(env, COMMITS)
            self.assertEqual(state_of(env, COMMITS)[0], "partial", report)
            self.assertEqual(titles(env), [])

    def test_git_failure_is_partly_blind(self):
        self.tools.recent["app"] = True
        self.env.run.table["/usr/bin/git"] = lambda cmd: Cmd(128, "", "fatal: detected dubious ownership")
        run(self.env, COMMITS)
        st, reason = state_of(self.env, COMMITS)
        self.assertEqual(st, "partial")
        self.assertIn("git log failed (exit 128)", reason)

    def test_private_allowlist_config_is_passed(self):
        env = make_env({"secrets": {"roots": ["~/code"], "gitleaks_config": "~/private/gitleaks.toml"}},
                       run=FakeRun(self.tools.table()))
        repo(env, "code/app")
        self.assertEqual(run(env, COMMITS), "blind", "a config file that is named but missing must not be skipped")
        write(env.home / "private/gitleaks.toml", "[extend]\nuseDefault = true\n")
        self.assertEqual(run(env, COMMITS), "ok")
        cmd = self.tools.scans[-1]
        self.assertEqual(cmd[cmd.index("--config") + 1], str(env.home / "private/gitleaks.toml"))

    def test_walk_skips_packages_hidden_folders_and_depth(self):
        for rel in ("code/app/node_modules/dep", "code/.cache/tool", "code/a/b/c/d/deep", "code/group/lib"):
            repo(self.env, rel)
        write(self.env.home / "code/linked/.git", "gitdir: ../app/.git/worktrees/linked\n")
        run(self.env, COMMITS)
        self.assertEqual(sorted(os.path.basename(c[2]) for c in self.tools.scans), ["app", "lib", "site"])

    def test_missing_root_is_partly_blind(self):
        env = make_env({"secrets": {"roots": ["~/code", "~/gone"]}}, run=FakeRun(self.tools.table()))
        repo(env, "code/app")
        run(env, COMMITS)
        st, reason = state_of(env, COMMITS)
        self.assertEqual(st, "partial")
        self.assertIn("~/gone: the folder does not exist", reason)


class ShellHistory(unittest.TestCase):
    def setUp(self):
        self.env = make_env()
        self.path = self.env.home / ".zsh_history"

    def test_keys_are_a_condition_named_by_rule_and_line(self):
        write(self.path, "ls\nexport GH_TOKEN=%s\ncurl -H 'Authorization: Bearer %s' https://api.example.test\n"
                         "aws configure set aws_access_key_id %s\n" % (GITHUB_TOKEN, "t0k3n" * 6, AWS_KEY))
        run(self.env, HISTORY)
        row = open_findings(self.env)[0]
        self.assertEqual((row["severity"], row["kind"]), ("high", "condition"))
        self.assertEqual(row["title"], "3 key-shaped strings in ~/.zsh_history")
        self.assertIn('["GitHub token", "line 2"]', row["evidence"])
        self.assertIn('["Bearer token", "line 3"]', row["evidence"])
        self.assertIn('["AWS access key id", "line 4"]', row["evidence"])
        saved = stored(self.env)
        for value in (GITHUB_TOKEN, AWS_KEY, "t0k3n" * 6):
            self.assertNotIn(value, saved)

    def test_condition_clears_when_the_lines_are_gone(self):
        write(self.path, "export GH_TOKEN=%s\n" % GITHUB_TOKEN)
        run(self.env, HISTORY)
        self.assertEqual(len(open_findings(self.env)), 1)
        run(self.env, HISTORY)
        self.assertEqual(len(open_findings(self.env)), 1)
        write(self.path, "ls\n")
        run(self.env, HISTORY)
        self.assertEqual(titles(self.env), [])

    def test_ordinary_history_raises_nothing(self):
        write(self.path, "git commit -m 'fix'\nexport PATH=/opt/tools/bin:$PATH\nssh host.example.test\n"
                         "echo sk-ant-short ghp_short re_initialize_everything\n")
        self.assertEqual(run(self.env, HISTORY), "ok")
        self.assertEqual(titles(self.env), [])

    def test_no_history_file_is_ok(self):
        self.assertEqual(run(self.env, HISTORY), "ok")

    @unittest.skipIf(os.getuid() == 0, "root can read any file")
    def test_unreadable_history_is_blind_and_keeps_the_condition(self):
        write(self.path, "export GH_TOKEN=%s\n" % GITHUB_TOKEN)
        run(self.env, HISTORY)
        os.chmod(str(self.path), 0)
        try:
            run(self.env, HISTORY)
        finally:
            os.chmod(str(self.path), 0o600)
        self.assertEqual(state_of(self.env, HISTORY)[0], "partial")
        self.assertEqual(len(open_findings(self.env)), 1)

    def test_rule_names(self):
        made = {"Anthropic API key": "sk-ant-" + "api03-" + "Ab1" * 10, "OpenAI API key": "sk-proj-" + "Ab1" * 10,
                "Stripe live key": "sk_" + "live_" + "Ab1" * 8, "GitHub token": "github_pat_" + "Ab1_" * 10,
                "Supabase token": "sbp_" + "0a1b" * 10, "Slack token": "xoxb-" + "1234567890-abcdef",
                "Google API key": "AIza" + "Ab1-" * 8 + "xyz", "Resend API key": "re_" + "Ab1Cd2Ef" + "_" + "Gh3" * 8,
                "Private key block": "-----BEGIN OPENSSH " + "PRIVATE KEY-----"}
        for name, value in made.items():
            self.assertEqual(secrets.key_rules_in("export X=" + value), [name])


def reflog(*entries):
    """Lines as `git log -g --format=%h%x09%ae%x09%ct%x09%gs` prints them."""
    return "".join("%s\t%s\t%d\t%s\n" % e for e in entries)


GITHUB = "origin\thttps://github.com/example-owner/app.git (fetch)\norigin\thttps://github.com/example-owner/app.git (push)\n"
NOW = 1800000000
ALLOWED = {"secrets": {"roots": ["~/code"], "allowed_emails": ["dev@example.test", "*@users.noreply.example.test"]}}


class Identity(unittest.TestCase):
    def setUp(self):
        self.tools = Tools()
        self.env = make_env(ALLOWED, run=FakeRun(self.tools.table()))
        repo(self.env, "code/app")
        self.tools.remotes["app"] = GITHUB

    def test_empty_allowlist_skips_the_check(self):
        env = make_env(ROOTS, run=FakeRun(self.tools.table()))
        repo(env, "code/app")
        self.assertEqual(run(env, IDENTITY), "ok")
        self.assertEqual(env.run.calls, [])

    def test_email_outside_the_list_is_high_and_masked(self):
        self.tools.reflogs["app"] = reflog(("aaa1111", "private.person@home.example.test", NOW - 3600, "commit: add page"),
                                           ("bbb2222", "private.person@home.example.test", NOW - 7200, "commit (amend): fix"),
                                           ("ccc3333", "dev@example.test", NOW - 9000, "commit: ok"))
        run(self.env, IDENTITY)
        row = open_findings(self.env)[0]
        self.assertEqual(row["severity"], "high")
        self.assertEqual(row["title"], "Commits in app use an email outside your list: p***@home.example.test")
        self.assertIn('["Commits", "2, newest aaa1111"]', row["evidence"])
        self.assertIn('["Remote", "github.com/example-owner/app"]', row["evidence"])
        self.assertNotIn("private.person", stored(self.env))

    def test_allowed_emails_and_patterns_raise_nothing(self):
        self.tools.reflogs["app"] = reflog(("aaa1111", "Dev@Example.test", NOW - 3600, "commit: add page"),
                                           ("bbb2222", "12345+dev@users.noreply.example.test", NOW - 7200, "commit (initial): start"))
        self.assertEqual(run(self.env, IDENTITY), "ok")
        self.assertEqual(titles(self.env), [])

    def test_commits_by_other_people_are_not_yours(self):
        """A pull or a rebase brings in commits with other people's
        addresses. Only commits made in this clone count."""
        self.tools.reflogs["app"] = reflog(("aaa1111", "stranger@elsewhere.example.test", NOW - 3600, "pull: Fast-forward"),
                                           ("bbb2222", "stranger@elsewhere.example.test", NOW - 3700, "rebase (pick): their change"),
                                           ("ccc3333", "stranger@elsewhere.example.test", NOW - 3800, "checkout: moving from a to b"))
        run(self.env, IDENTITY)
        self.assertEqual(titles(self.env), [])

    def test_old_commits_are_outside_the_window(self):
        self.tools.reflogs["app"] = reflog(("aaa1111", "private.person@home.example.test", NOW - 10 * 86400, "commit: old"))
        run(self.env, IDENTITY)
        self.assertEqual(titles(self.env), [])

    def test_repo_without_a_github_remote_is_skipped(self):
        self.tools.remotes["app"] = "origin\tgit@git.example.test:team/app.git (fetch)\norigin\tgit@git.example.test:team/app.git (push)\n"
        self.tools.reflogs["app"] = reflog(("aaa1111", "private.person@home.example.test", NOW - 3600, "commit: add"))
        run(self.env, IDENTITY)
        self.assertEqual(titles(self.env), [])
        self.assertFalse([c for c in self.env.run.calls if "-g" in c], "the reflog is not read for such a repo")

    def test_ssh_remote_and_token_in_url(self):
        self.assertEqual(secrets.github_remotes("origin\tgit@github.com:example-owner/app.git (fetch)\n"),
                         ["github.com/example-owner/app"])
        self.assertEqual(secrets.github_remotes("origin\thttps://user:%s@github.com/example-owner/app (push)\n" % LEAKED),
                         ["github.com/example-owner/app"])

    def test_every_line_git_prints_for_a_remote_is_read(self):
        """Lines copied from git 2.55. Week two: a partial clone's filter
        after "(fetch)" made the whole repo unreadable."""
        text = ("lim\thttps://github.com/example-owner/lim.git (fetch) [combine:blob:limit=1m+tree:2]\n"
                "lim\thttps://github.com/example-owner/lim.git (push)\n"
                "nourl\t\n"
                "origin\thttps://github.com/example-owner/app.git (fetch) [blob:none]\n"
                "origin\thttps://github.com/example-owner/app.git (push)\n"
                "spaced\t/Volumes/Backup Disk/My Repo.git (fetch)\n"
                "spaced\t/Volumes/Backup Disk/My Repo.git (push)\n")
        self.assertEqual(secrets.github_remotes(text), ["github.com/example-owner/lim", "github.com/example-owner/app"])

    def test_a_partial_clone_is_judged_like_any_other_repo(self):
        self.tools.remotes["app"] = ("origin\thttps://github.com/example-owner/app.git (fetch) [blob:none]\n"
                                     "origin\thttps://github.com/example-owner/app.git (push)\n")
        self.tools.reflogs["app"] = reflog(("aaa1111", "private.person@home.example.test", NOW - 3600, "commit: add page"))
        run(self.env, IDENTITY)
        self.assertEqual(state_of(self.env, IDENTITY)[1], "")
        self.assertEqual(len(titles(self.env)), 1)

    def test_a_remote_line_of_another_shape_is_still_blind(self):
        for line in ("origin https://github.com/example-owner/app.git\n", "origin\thttps://github.com/example-owner/app.git (mirror)\n",
                     "warning: something about a config file\n", "origin\n"):
            self.tools.remotes["app"] = line
            run(self.env, IDENTITY)
            self.assertIn("git remote gave a line that could not be read", state_of(self.env, IDENTITY)[1], line)

    def test_told_once(self):
        self.tools.reflogs["app"] = reflog(("aaa1111", "private.person@home.example.test", NOW - 3600, "commit: add page"))
        run(self.env, IDENTITY)
        tell(self.env)
        self.env.time.advance(86400)
        self.tools.reflogs["app"] = reflog(("ddd4444", "private.person@home.example.test", NOW + 80000, "commit: more"),
                                           ("aaa1111", "private.person@home.example.test", NOW - 3600, "commit: add page"))
        run(self.env, IDENTITY)
        self.assertEqual(titles(self.env), [])

    def test_git_failures_are_partly_blind(self):
        self.tools.remotes["app"] = Cmd(128, "", "fatal")
        run(self.env, IDENTITY)
        st, reason = state_of(self.env, IDENTITY)
        self.assertEqual(st, "partial")
        self.assertIn("git remote failed", reason)

    def test_reflog_of_the_wrong_shape_is_blind(self):
        self.tools.reflogs["app"] = "aaa1111 private.person@home.example.test commit: add\n"
        run(self.env, IDENTITY)
        self.assertEqual(state_of(self.env, IDENTITY)[0], "partial")
        self.assertEqual(titles(self.env), [])

    def test_repo_with_no_commits_yet_is_an_answer(self):
        self.tools.reflogs["app"] = Cmd(128, "", "fatal: your current branch does not have any commits yet")
        self.assertEqual(run(self.env, IDENTITY), "ok")
        self.assertEqual(state_of(self.env, IDENTITY)[0], "ok")


if __name__ == "__main__":
    unittest.main()


class Hardened(unittest.TestCase):
    def test_every_git_and_gitleaks_call_switches_off_repo_programs(self):
        """A cloned repository's config can name a program for git to run.
        Each call made in a repository carries settings that outrank it."""
        import inspect
        from checks import secrets as mod
        self.assertEqual(mod.GIT_ENV["GIT_CONFIG_VALUE_0"], "false")
        self.assertEqual(mod.GIT_ENV["GIT_CONFIG_KEY_1"], "core.hooksPath")
        src = inspect.getsource(mod)
        calls = [line for line in src.splitlines() if "ctx.run(" in line and ("GIT" in line or "cmd" in line)]
        self.assertTrue(calls)
        for line in calls:
            if "--version" in line or "version" in line:
                continue
            self.assertIn("env=GIT_ENV", line, line)
