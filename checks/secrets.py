"""Secrets that reached git or the shell history, and commits made under the
wrong email.

Three daily checks:

  secrets.commits   gitleaks over the last few days of commits in every repo
                    under the configured roots
  secrets.history   key-shaped strings left in shell history
  secrets.identity  recent commits, in repos that have a GitHub remote, made
                    with an author email outside your list

gitleaks always runs with --redact, and only the file, line, rule and short
commit are read from its report. A finding never holds a secret: it names the
place where one sits.
"""
import fnmatch
import json
import os
import re

from lib import util
from lib.registry import Finding, check, section
from lib.util import Blind

section("secrets", {"roots": [], "depth": 3, "days": 3, "gitleaks_config": "", "allowed_emails": []})
section("shell", {"history_files": ["~/.zsh_history", "~/.bash_history"]})

GIT = "/usr/bin/git"
GITLEAKS = ("/opt/homebrew/bin/gitleaks", "/usr/local/bin/gitleaks")
SKIP_DIRS = frozenset(("node_modules", "bower_components", "build", "dist", "target", "vendor", "venv",
                       "__pycache__", "Pods", "DerivedData"))
MAX_HISTORY = 64 * 1024 * 1024
TELL_AGAIN_AFTER = 30 * 86400
_HASH = re.compile(r"^[0-9a-f]{7,64}$")


def _plural(n, word):
    return "%d %s%s" % (n, word, "" if n == 1 else "s")


# ---------------------------------------------------------------- finding repos

def _walk(folder, depth, found, bad):
    """Collect folders that hold a .git folder. Hidden folders, package
    folders and build output are not entered. False when `folder` itself
    cannot be listed."""
    try:
        with os.scandir(folder) as it:
            entries = sorted(it, key=lambda e: e.name)
    except OSError:
        return False
    inside = []
    for e in entries:
        try:
            if not e.is_dir(follow_symlinks=False):
                continue
        except OSError:
            continue
        if e.name == ".git":
            found.append(folder)
        elif not e.name.startswith(".") and e.name not in SKIP_DIRS:
            inside.append(e.path)
    if depth > 0:
        for sub in inside:
            if not _walk(sub, depth - 1, found, bad):
                bad.append(sub)
    return True


def _discover(ctx, roots, depth):
    repos, walked, trouble, seen = [], [], [], set()
    for root in roots:
        base = str(ctx.path(root))
        if not os.path.isdir(base):
            trouble.append((root, "the folder does not exist"))
            continue
        found, bad = [], []
        if not _walk(base, depth, found, bad):
            trouble.append((root, "the folder cannot be listed"))
            continue
        walked.append(root)
        if bad:
            trouble.append((root, "%s inside could not be listed" % _plural(len(bad), "folder")))
        for path in found:
            real = os.path.realpath(path)
            if real in seen:
                continue
            seen.add(real)
            rel = os.path.relpath(path, base)
            repos.append((root, path, root.rstrip("/") if rel == "." else "%s/%s" % (root.rstrip("/"), rel)))
    return repos, walked, trouble


def find_repos(ctx):
    """(repos, roots that were walked). Each repo is (root as written in the
    config, path on disk, path to show). The walk happens once per run and is
    shared by the checks that need it. A root that could not be walked is
    marked blind for the check that asked."""
    roots = [str(r) for r in ctx.opt("secrets", "roots", [])]
    depth = max(0, int(ctx.opt("secrets", "depth", 3)))
    key = ("git-repos", tuple(roots), depth)
    if key not in ctx.cache:
        ctx.cache[key] = _discover(ctx, roots, depth)
    repos, walked, trouble = ctx.cache[key]
    for part, why in trouble:
        ctx.blind_part(part, why)
    return repos, walked


# A repository's own config can name programs for git to run. These settings
# outrank the repository's and switch those off for every git call made here,
# the ones gitleaks makes included. Nothing is fetched and nothing is locked.
GIT_ENV = {"GIT_CONFIG_COUNT": "3",
           "GIT_CONFIG_KEY_0": "core.fsmonitor", "GIT_CONFIG_VALUE_0": "false",
           "GIT_CONFIG_KEY_1": "core.hooksPath", "GIT_CONFIG_VALUE_1": "/dev/null",
           "GIT_CONFIG_KEY_2": "core.pager", "GIT_CONFIG_VALUE_2": "cat",
           "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"}


def git(ctx, repo, *args, **kw):
    return ctx.run([GIT, "-C", str(repo)] + list(args), timeout=kw.get("timeout", 20), env=GIT_ENV)


def _why(c):
    return "timed out" if c.timed_out else "failed (exit %d)" % c.rc


def _days(ctx):
    return max(1, int(ctx.opt("secrets", "days", 3)))


def _told_once(ctx, keys_now):
    """Remember what the owner was told, so a commit that stays inside the
    scan window is not reported again on every daily run. Returns the keys
    that are new."""
    told = ctx.get("told", {})
    fresh = [k for k in keys_now if k not in told]
    for k in fresh:
        told[k] = ctx.now
    ctx.put("told", dict((k, t) for k, t in told.items() if ctx.now - t < TELL_AGAIN_AFTER))
    return set(fresh)


# ---------------------------------------------------------------- gitleaks

def _gitleaks(ctx):
    broken = None
    for path in GITLEAKS:
        c = ctx.run([path, "version"], timeout=15)
        if c.ok:
            return path
        if c.rc != 127:
            broken = c
    if broken is not None:
        raise Blind("gitleaks is installed but %s" % _why(broken))
    raise Blind("gitleaks is not installed (looked in /opt/homebrew/bin and /usr/local/bin). Install it with Homebrew.")


def _scan(ctx, tool, repo, days, config):
    """[(file, line, rule, short commit)] from one gitleaks run."""
    cmd = [tool, "git", str(repo), "--log-opts=--all --since=%d.days.ago --no-textconv" % days, "--redact",
           "--no-banner", "--no-color", "--log-level", "error", "--report-format", "json", "--report-path", "-",
           "--exit-code", "0"]
    if config:
        cmd += ["--config", config]
    c = ctx.run(cmd, timeout=180, env=GIT_ENV)
    util.expect(c.ok, "gitleaks %s" % _why(c))
    try:
        report = json.loads(c.out)
    except ValueError:
        raise Blind("the gitleaks report was not JSON")
    util.expect(isinstance(report, list), "the gitleaks report was not a list")
    leaks = []
    for item in report:
        util.expect(isinstance(item, dict) and all(k in item for k in ("File", "StartLine", "RuleID", "Commit")),
                    "the gitleaks report has changed shape")
        leaks.append((str(item["File"]), str(item["StartLine"]), str(item["RuleID"]), str(item["Commit"])[:8]))
    return sorted(set(leaks))


@check("secrets.commits", every="daily", tier="git", title="Secrets in recent commits", budget=900)
def commits(ctx):
    if not ctx.opt("secrets", "roots", []):
        return []
    tool = _gitleaks(ctx)
    config = str(ctx.opt("secrets", "gitleaks_config", "") or "")
    if config:
        ctx.expect(os.path.isfile(str(ctx.path(config))), "the file named in secrets.gitleaks_config does not exist")
        config = str(ctx.path(config))
    days = _days(ctx)
    repos, _ = find_repos(ctx)
    found = {}
    for _, repo, shown in repos:
        c = git(ctx, repo, "log", "--all", "--since=%d.days.ago" % days, "--format=%H", "-n", "1")
        if not c.ok:
            ctx.blind_part(shown, "git log %s" % _why(c))
            continue
        if not c.out.strip():
            continue  # nothing committed in the window
        if not _HASH.match(c.out.strip()):
            ctx.blind_part(shown, "git log gave an answer that is not a commit")
            continue
        try:
            leaks = _scan(ctx, tool, repo, days, config)
        except Blind as e:
            ctx.blind_part(shown, str(e))
            continue
        name = os.path.basename(shown.rstrip("/")) or shown
        on_remote = {}
        for path, line, rule, commit in leaks:
            if commit not in on_remote:
                c = git(ctx, repo, "branch", "-r", "--contains", commit)
                on_remote[commit] = [b.strip() for b in c.out.splitlines() if b.strip() and "->" not in b] if c.ok else None
            branches = on_remote[commit]
            if branches is None:
                ctx.blind_part(shown, "could not tell whether commit %s was pushed" % commit)
                pushed, where = "unknown", "could not be checked"
            elif branches:
                pushed, where = "pushed", "yes, on %s" % ", ".join(branches[:3])
            else:
                pushed, where = "local", "no, local only"
            detail = {"pushed": "The commit is already on a remote branch. Treat the key as exposed and rotate it.",
                      "local": "The commit is local only. Rotate the key if in doubt and remove it before you push.",
                      "unknown": "It could not be checked whether the commit was pushed."}[pushed]
            key = "leak:%s:%s:%s:%s:%s:%s" % (shown, commit, path, line, rule, pushed)
            found[key] = Finding(key, "urgent" if pushed == "pushed" else "high",
                                 "Secret committed in %s: %s in %s line %s" % (name, rule, path, line), detail,
                                 evidence=[("Repo", shown), ("File", "%s line %s" % (path, line)), ("Rule", rule),
                                           ("Commit", commit), ("Pushed", where), ("Value", "redacted, never read")])
    fresh = _told_once(ctx, sorted(found))
    return [found[k] for k in sorted(found) if k in fresh]


# ---------------------------------------------------------------- shell history

KEY_RULES = (
    ("Anthropic API key", r"sk-ant-[A-Za-z0-9_-]{20,}"),
    ("OpenAI API key", r"sk-proj-[A-Za-z0-9_-]{20,}"),
    ("Stripe live key", r"\b[sr]k_live_[A-Za-z0-9]{16,}"),
    ("GitHub token", r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})"),
    ("Supabase token", r"\bsbp_[a-f0-9]{30,}"),
    ("AWS access key id", r"\bAKIA[0-9A-Z]{16}\b"),
    ("Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    ("Google API key", r"\bAIza[0-9A-Za-z_-]{35}"),
    ("Resend API key", r"\bre_[A-Za-z0-9]{6,12}_[A-Za-z0-9]{16,}"),
    ("Bearer token", r"\bBearer\s+[A-Za-z0-9._~+/-]{20,}"),
    ("Private key block", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)
_KEY_RULES = tuple((name, re.compile(rx)) for name, rx in KEY_RULES)
_ANY_KEY = re.compile("|".join("(?:%s)" % rx for _, rx in KEY_RULES))


def key_rules_in(text):
    """Names of the key shapes found in one line. The match itself is dropped."""
    if not _ANY_KEY.search(text):
        return []
    return [name for name, rx in _KEY_RULES if rx.search(text)]


def _line_list(nums, limit=12):
    text = ", ".join(str(n) for n in nums[:limit])
    if len(nums) > limit:
        text += " and %d more" % (len(nums) - limit)
    return "%s %s" % ("line" if len(nums) == 1 else "lines", text)


def _read(path, limit):
    """File bytes, None when there is no such file, blind when it cannot be read."""
    name = os.path.basename(str(path))
    try:
        with open(str(path), "rb") as f:
            data = f.read(limit + 1)
    except (FileNotFoundError, NotADirectoryError, IsADirectoryError):
        return None
    except OSError as e:
        raise Blind("cannot read %s (%s)" % (name, type(e).__name__))
    if len(data) > limit:
        raise Blind("%s is larger than %d MB" % (name, limit // (1024 * 1024)))
    return data


@check("secrets.history", every="daily", tier="git", title="Keys in shell history")
def history(ctx):
    out = []
    for spec in ctx.opt("shell", "history_files", []):
        spec = str(spec)
        try:
            data = _read(ctx.path(spec), MAX_HISTORY)
        except Blind as e:
            ctx.blind_part(spec, str(e))
            continue
        if data is None:
            continue
        hits = {}
        for number, line in enumerate(data.split(b"\n"), 1):
            for name in key_rules_in(line.decode("utf-8", "replace")):
                hits.setdefault(name, []).append(number)
        if hits:
            total = sum(len(nums) for nums in hits.values())
            out.append(Finding("history:%s" % spec, "high", "%s in %s" % (_plural(total, "key-shaped string"), spec),
                               "Anything that can read your shell history can lift these keys. The values are not copied here.",
                               kind="condition",
                               evidence=[("File", spec)] + [(name, _line_list(nums)) for name, nums in sorted(hits.items())]))
    return out


# ---------------------------------------------------------------- commit identity

# "name<tab>address (fetch)". A partial clone adds its filter at the end, as in
# "[blob:none]", and an address that is a local path can hold spaces.
_REMOTE_LINE = re.compile(r"^\S+\s+(\S.*?)\s+\((?:fetch|push)\)(?:\s+\[.*\])?$")
_NO_ADDRESS = re.compile(r"^\S+\t\s*$")
_GITHUB = re.compile(r"github\.com[:/]+([\w.-]+)/([\w.-]+?)(?:\.git)?/?$", re.I)
# Reflog entries written when a commit is made here. Fetched and rebased
# commits carry other people's addresses and are left out.
_MADE_HERE = re.compile(r"^commit( \((initial|amend|merge)\))?:")


def mask_email(email):
    local, at, domain = str(email).partition("@")
    return "%s***@%s" % (local[:1], domain) if at else "***"


def github_remotes(text):
    """["github.com/owner/repo", ...] from `git remote -v`, credentials dropped."""
    out = []
    for line in text.splitlines():
        if not line.strip() or _NO_ADDRESS.match(line):
            continue
        m = _REMOTE_LINE.match(line.strip())
        util.expect(m is not None, "git remote gave a line that could not be read")
        g = _GITHUB.search(m.group(1))
        if g and "github.com/%s/%s" % g.groups() not in out:
            out.append("github.com/%s/%s" % g.groups())
    return out


def _own_commits(ctx, repo, since):
    """[(short hash, author email)] for commits made in this clone since a time."""
    c = git(ctx, repo, "log", "-g", "-n", "400", "--format=%h%x09%ae%x09%ct%x09%gs", "HEAD")
    if not c.ok:
        # A repo with no commits yet has no HEAD to walk. That is an answer.
        probe = git(ctx, repo, "rev-parse", "--verify", "--quiet", "HEAD")
        util.expect(probe.rc == 1 and not probe.timed_out, "git log %s" % _why(c))
        return []
    out = []
    for line in c.out.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t", 3)
        util.expect(len(parts) == 4 and _HASH.match(parts[0]) and parts[2].isdigit(), "git log gave a line that could not be read")
        if int(parts[2]) >= since and _MADE_HERE.match(parts[3]) and (parts[0], parts[1]) not in out:
            out.append((parts[0], parts[1].strip().lower()))
    return out


@check("secrets.identity", every="daily", tier="git", title="Commit author email")
def identity(ctx):
    allowed = [str(a).strip().lower() for a in ctx.opt("secrets", "allowed_emails", []) if str(a).strip()]
    if not ctx.opt("secrets", "roots", []) or not allowed:
        return []
    since = ctx.now - _days(ctx) * 86400
    repos, _ = find_repos(ctx)
    found = {}
    for _, repo, shown in repos:
        c = git(ctx, repo, "remote", "-v")
        if not c.ok:
            ctx.blind_part(shown, "git remote %s" % _why(c))
            continue
        try:
            remotes = github_remotes(c.out)
            made = _own_commits(ctx, repo, since) if remotes else []
        except Blind as e:
            ctx.blind_part(shown, str(e))
            continue
        odd = {}
        for short, email in made:
            if not any(fnmatch.fnmatchcase(email, pattern) for pattern in allowed):
                odd.setdefault(email, []).append(short)
        name = os.path.basename(shown.rstrip("/")) or shown
        for email, hashes in sorted(odd.items()):
            key = "id:%s:%s" % (shown, util.sha(email)[:10])
            found[key] = Finding(key, "high", "Commits in %s use an email outside your list: %s" % (name, mask_email(email)),
                                 "The repo has a GitHub remote, so the address is public as soon as the repo is.",
                                 evidence=[("Repo", shown), ("Author email", mask_email(email)),
                                           ("Commits", "%d, newest %s" % (len(hashes), hashes[0])), ("Remote", remotes[0])])
    fresh = _told_once(ctx, sorted(found))
    return [found[k] for k in sorted(found) if k in fresh]
