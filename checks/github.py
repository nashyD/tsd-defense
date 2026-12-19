"""GitHub: what the account publishes, who else can push, and what runs in Actions.

Four checks share one repo list, read through the `gh` command line tool:

  github.repos       a private repo that turns public, or a new public repo
  github.dependabot  open critical and high Dependabot alerts
  github.keys        deploy keys on repos, SSH and GPG keys on the account
  github.actions     self-hosted runners, workflow files, Actions secret names

Nothing runs until `github.account` names the login to watch. When gh is
logged in as someone else the checks are blind, so switching accounts never
reads as every repo vanishing. Only GET requests are made.
"""
import base64
import hashlib
import json
import os
import re

from lib import registry
from lib.registry import Finding, check, section
from lib.util import Blind

section("github", {"account": "", "expected_public": [], "repo_limit": 40, "affiliation": "owner"})
# The secrets checks own this option. Declared here too so this module loads alone.
if "roots" not in registry.SECTIONS.get("secrets", {}):
    section("secrets", {"roots": []})

GH_PLACES = ("/opt/homebrew/bin/gh", "/usr/local/bin/gh", "/usr/bin/gh")
AFFILIATIONS = ("owner", "collaborator", "organization_member")
SCOPE_HINT = "gh lacks the read scopes; run: gh auth refresh -s read:public_key,read:gpg_key"
CLONE_DEPTH = 3
CLONE_FOLDER_CAP = 4000
SKIP_FOLDERS = ("node_modules", "Library", "venv", "__pycache__")
_STATUS = re.compile(r"\(HTTP (\d{3})\)")
_REMOTE = re.compile(r"github\.com[:/]+([^/\s]+)/([^/\s]+?)(?:\.git)?/?$", re.I)
_HEX = re.compile(r"^[0-9a-f]{40,64}$")


# ------------------------------------------------------------------ asking

def _gh_path(ctx):
    for place in GH_PLACES:
        if os.path.exists(str(ctx.path(place))):
            return str(ctx.path(place))
    return "gh"


def _values(text):
    """gh prints one JSON value per page, back to back."""
    dec, i, out = json.JSONDecoder(), 0, []
    try:
        while True:
            while i < len(text) and text[i] in " \t\r\n":
                i += 1
            if i >= len(text):
                break
            value, i = dec.raw_decode(text, i)
            out.append(value)
    except ValueError:
        raise Blind("gh printed something that is not JSON")
    if not out:
        raise Blind("gh printed nothing")
    return out


def _gh(ctx, path, timeout=30):
    """One GET through gh. Returns (200, [one value per page]) or (status,
    GitHub's message). Raises Blind when gh could not ask at all."""
    c = ctx.run([_gh_path(ctx), "api", "--method", "GET", "--paginate", path], timeout=timeout)
    if c.rc == 127:
        raise Blind("the gh command line tool is not installed")
    if c.timed_out:
        raise Blind("gh timed out")
    if c.ok:
        return 200, _values(c.out)
    err = c.err or ""
    m = _STATUS.search(err)
    if not m:
        if "gh auth login" in err:
            raise Blind("gh is not logged in; run gh auth login")
        raise Blind("gh could not reach GitHub (exit %d)" % c.rc)
    status = int(m.group(1))
    message = _STATUS.sub("", err.strip().splitlines()[0].replace("gh:", "", 1)).strip()
    if status == 401:
        raise Blind("GitHub refused gh's login (HTTP 401); run gh auth login")
    if "rate limit" in message.lower():
        raise Blind("GitHub's rate limit was reached")
    return status, message


def _rows(ctx, pages, inner=None):
    """Flatten gh's pages into one list of objects, asserting the shape."""
    out = []
    for page in pages:
        if inner is not None:
            ctx.expect(isinstance(page, dict) and isinstance(page.get(inner), list),
                       "GitHub's %s list changed shape" % inner)
            page = page[inner]
        ctx.expect(isinstance(page, list), "GitHub's answer changed shape")
        for row in page:
            ctx.expect(isinstance(row, dict), "GitHub's answer changed shape")
            out.append(row)
    return out


def _listing(ctx, path, what, inner=None, need=()):
    status, pages = _gh(ctx, path)
    ctx.expect(status == 200, "GitHub would not list %s (HTTP %s)" % (what, status))
    rows = _rows(ctx, pages, inner)
    for row in rows:
        ctx.expect(all(k in row for k in need), "GitHub's %s list changed shape" % what)
    return rows


def _account(ctx):
    return str(ctx.opt("github", "account", "") or "").strip()


def _repos(ctx):
    """Every repo of the watched account. Read once per run: four checks use it."""
    key = ("github", "repos")
    if key in ctx.cache:
        return ctx.cache[key]
    status, who = _gh(ctx, "user")
    ctx.expect(status == 200, "GitHub would not say who gh is logged in as (HTTP %s)" % status)
    ctx.expect(len(who) == 1 and isinstance(who[0], dict) and who[0].get("login"),
               "GitHub's account answer changed shape")
    ctx.expect(str(who[0]["login"]).lower() == _account(ctx).lower(),
               "gh is logged in as a different account than github.account")
    wanted = re.split(r"[\s,]+", str(ctx.opt("github", "affiliation", "owner")))
    kinds = [k for k in wanted if k in AFFILIATIONS] or ["owner"]
    status, pages = _gh(ctx, "user/repos?affiliation=%s&sort=pushed&per_page=100" % ",".join(kinds), timeout=120)
    ctx.expect(status == 200, "GitHub would not list repos (HTTP %s)" % status)
    repos = []
    for r in _rows(ctx, pages):
        ctx.expect(all(k in r for k in ("id", "full_name", "private", "archived", "permissions")),
                   "GitHub's repo list changed shape")
        repos.append({"id": str(r["id"]), "name": str(r["full_name"]), "public": not r["private"],
                      "archived": bool(r["archived"]) or bool(r.get("disabled")),
                      "pushed": str(r.get("pushed_at") or ""),
                      "admin": bool((r.get("permissions") or {}).get("admin"))})
    ctx.cache[key] = repos
    return repos


def _watched(ctx, repos, keep=()):
    """The repos that get their own API calls: the most recently pushed, up to
    the configured limit, plus any named in `keep`."""
    limit = max(0, int(ctx.opt("github", "repo_limit", 40)))
    live = sorted((r for r in repos if not r["archived"]), key=lambda r: r["pushed"], reverse=True)
    top = live[:limit]
    names = set(r["name"] for r in top)
    return top + [r for r in live[limit:] if r["name"] in keep and r["name"] not in names]


def _each_repo(ctx, repos, fn):
    """Call fn(repo) for each repo. A repo that fails is one blind part. Three
    failures in a row mean GitHub stopped answering, so the check is blind."""
    ok, streak, first = 0, 0, ""
    for r in repos:
        try:
            fn(r)
        except Blind as e:
            ctx.blind_part(r["name"], str(e))
            streak, first = streak + 1, first or str(e)
            if streak >= 3:
                raise Blind("GitHub stopped answering (%s)" % first)
            continue
        ok, streak = ok + 1, 0
    if first and not ok:
        raise Blind(first)


def _project(repo):
    return {"project": "github/%s" % repo}


def _changes(out, d, part, what, where):
    """The quiet half of a diff: things that came back, went away, or vanished together."""
    for k in d.removed:
        out.append(Finding("gone:%s:%s:%s" % (what, part, k), "note", "%s removed from %s: %s" % (what.capitalize(), where, k),
                           group=_project(where)))
    if d.mass_drop:
        out.append(Finding("drop:%s:%s" % (what, part), "high",
                           "%d of %d %ss vanished from %s at once" % (d.mass_drop + (what, where)),
                           "Removals are confirmed on the next run.", group=_project(where)))


# ------------------------------------------------------------------- repos

@check("github.repos", every="daily", net=True, tier="git", title="GitHub repos turning public")
def repos(ctx):
    account = _account(ctx)
    if not account:
        return []
    listed = _repos(ctx)
    expected = set(str(n).lower() for n in ctx.opt("github", "expected_public", []) or [])
    cur = dict((r["id"], {"name": r["name"], "public": r["public"]}) for r in listed)
    by_id = dict((r["id"], r) for r in listed)
    names = ctx.get("names", {})
    d = ctx.diff("repos", cur, part=account.lower())
    out = []

    def planned(name):
        return name.lower() in expected or name.split("/")[-1].lower() in expected

    def public(rid, key, title, before):
        r = by_id[rid]
        lines = [("Repo", r["name"]), ("Visibility", "public"), ("Before", before), ("Last push", r["pushed"] or "never")]
        if planned(r["name"]):
            out.append(Finding(key, "note", "%s, as expected: %s" % (title, r["name"]), evidence=lines, group=_project(r["name"])))
        else:
            out.append(Finding(key, "urgent", "%s: %s" % (title, r["name"]),
                               "Anyone can read it now, with its whole history. Stolen tokens have been used to publish private repos.",
                               evidence=lines, group=_project(r["name"])))

    for rid in d.added + d.returned:
        if cur[rid]["public"]:
            public(rid, "public:%s" % rid, "New public repo", "not on the account")
    for rid, old_text, _ in d.changed:
        if cur[rid]["public"] and not json.loads(old_text).get("public"):
            public(rid, "flip:%s" % rid, "A private repo is now public", "private")
    for rid in d.removed:
        out.append(Finding("gone:%s" % rid, "note", "A repo is gone from the account: %s" % names.get(rid, "id %s" % rid)))
    if d.mass_drop:
        out.append(Finding("drop", "high", "%d of %d repos vanished from the account at once" % d.mass_drop,
                           "Removals are confirmed on the next run. A token that lost a scope looks like this too."))
    # Names are kept so a repo that disappears can be named when it is reported.
    waiting = dict((rid, n) for rid, n in names.items() if rid not in cur and rid not in d.removed)
    waiting.update((rid, v["name"]) for rid, v in cur.items())
    ctx.put("names", waiting)
    return out


# -------------------------------------------------------------- dependabot

def _alerts(ctx, repo):
    status, pages = _gh(ctx, "repos/%s/dependabot/alerts?state=open&severity=critical,high&per_page=100" % repo)
    if status == 403 and any(w in str(pages).lower() for w in ("disabled", "not available", "not enabled")):
        return []  # alerts are switched off for this repo: an answer, and an empty one
    ctx.expect(status == 200, "GitHub would not list Dependabot alerts (HTTP %s)" % status)
    rows = _rows(ctx, pages)
    for a in rows:
        ctx.expect(isinstance(a.get("dependency"), dict) and isinstance(a["dependency"].get("package"), dict)
                   and isinstance(a.get("security_advisory"), dict), "GitHub's alert list changed shape")
    return rows


@check("github.dependabot", every="daily", net=True, tier="git", title="GitHub Dependabot alerts")
def dependabot(ctx):
    if not _account(ctx):
        return []
    listed = _repos(ctx)
    # A repo with open alerts stays on the list after it drops out of the most
    # recently pushed, or its alerts would clear and come back as it moved.
    sticky = set(ctx.get("repos_with_alerts", []))
    out, still = [], set()

    def one(r):
        try:
            alerts = _alerts(ctx, r["name"])
        except Blind:
            if r["name"] in sticky:
                still.add(r["name"])
            raise
        packages = {}
        for a in alerts:
            pkg = a["dependency"]["package"]
            packages.setdefault((str(pkg.get("ecosystem", "")), str(pkg.get("name", ""))), []).append(a)
        for (eco, name), group in sorted(packages.items()):
            worst = "critical" if any(a["security_advisory"].get("severity") == "critical" for a in group) else "high"
            if len(group) == 1:
                title = "%s: %s advisory in %s" % (r["name"], worst, name)
            else:
                title = "%s: %d advisories in %s, worst %s" % (r["name"], len(group), name, worst)
            lines = [("Package", "%s (%s)" % (name, eco))]
            for a in group[:3]:
                adv = a["security_advisory"]
                lines.append(("Advisory", "%s: %s" % (adv.get("ghsa_id", ""), adv.get("summary", ""))))
            first = group[0]
            if first["dependency"].get("manifest_path"):
                lines.append(("Manifest", first["dependency"]["manifest_path"]))
            fixed = ((first.get("security_vulnerability") or {}).get("first_patched_version") or {}).get("identifier")
            if fixed:
                lines.append(("Fixed in", fixed))
            if first.get("html_url"):
                lines.append(("Link", first["html_url"]))
            out.append(Finding("dep:%s:%s/%s" % (r["name"], eco, name), "high", title, kind="condition",
                               evidence=lines, group=_project(r["name"])))
        if packages:
            still.add(r["name"])

    _each_repo(ctx, _watched(ctx, listed, keep=sticky), one)
    ctx.put("repos_with_alerts", sorted(still))
    return out


# -------------------------------------------------------------------- keys

def _fingerprint(key):
    """The SHA256 fingerprint `ssh-add -l` prints, from a public key line."""
    parts = str(key).split()
    try:
        blob = base64.b64decode(parts[1] if len(parts) > 1 else parts[0])
    except Exception:
        return ""
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def _account_keys(ctx, path, what):
    status, pages = _gh(ctx, path)
    if status in (403, 404):
        raise Blind(SCOPE_HINT)
    ctx.expect(status == 200, "GitHub would not list %ss (HTTP %s)" % (what, status))
    rows = _rows(ctx, pages)
    for row in rows:
        ctx.expect("id" in row, "GitHub's %s list changed shape" % what)
    return rows


def _ssh_lines(k):
    lines = [("Title", k.get("title") or "(none)"), ("Fingerprint", _fingerprint(k.get("key", "")) or "unknown")]
    if k.get("created_at"):
        lines.append(("Added", k["created_at"]))
    return lines


def _gpg_lines(k):
    emails = ", ".join(str(e.get("email", "")) for e in k.get("emails") or [] if isinstance(e, dict))
    lines = [("Key id", k.get("key_id") or "unknown"), ("Emails", emails or "(none)")]
    if k.get("created_at"):
        lines.append(("Added", k["created_at"]))
    if k.get("expires_at"):
        lines.append(("Expires", k["expires_at"]))
    return lines


ACCOUNT_KEYS = (("ssh", "user/keys?per_page=100", "SSH key", "title", _ssh_lines),
                ("gpg", "user/gpg_keys?per_page=100", "GPG key", "key_id", _gpg_lines))


@check("github.keys", every="daily", net=True, tier="git", title="GitHub deploy keys and account keys")
def keys(ctx):
    account = _account(ctx)
    if not account:
        return []
    listed = _repos(ctx)
    out = []
    for kind, path, what, label, lines in ACCOUNT_KEYS:
        try:
            rows = _account_keys(ctx, path, what)
        except Blind as e:
            ctx.blind_part("account %ss" % what, str(e))
            continue
        cur = dict((str(k["id"]), k) for k in rows)
        d = ctx.diff("account-%s" % kind, dict((i, str(k.get(label) or "")) for i, k in cur.items()), part=account.lower())
        for i in d.added + d.returned:
            out.append(Finding("%s:%s" % (kind, i), "urgent",
                               "New %s on the GitHub account: %s" % (what, cur[i].get(label) or i),
                               "Whoever holds the other half of this key can act as the account.",
                               evidence=lines(cur[i])))
        for i in d.removed:
            out.append(Finding("gone:%s:%s" % (kind, i), "note", "%s removed from the GitHub account (id %s)" % (what, i)))
        if d.mass_drop:
            out.append(Finding("drop:%s" % kind, "high", "%d of %d %ss vanished from the GitHub account at once" % (d.mass_drop + (what,))))

    def one(r):
        rows = _listing(ctx, "repos/%s/keys?per_page=100" % r["name"], "deploy keys", need=("id",))
        cur = dict((str(k["id"]), k) for k in rows)
        d = ctx.diff("deploy-keys", dict((i, str(k.get("title") or "")) for i, k in cur.items()), part=r["name"])
        for i in d.added + d.returned:
            k = cur[i]
            lines = [("Repo", r["name"]), ("Access", "read only" if k.get("read_only") else "can push")] + _ssh_lines(k)
            if k.get("added_by"):
                lines.append(("Added by", k["added_by"]))
            out.append(Finding("deploy:%s:%s" % (r["name"], i), "high",
                               "New deploy key on %s: %s" % (r["name"], k.get("title") or i),
                               "A deploy key lets its holder pull this repo, and push to it when it has write access.",
                               evidence=lines, group=_project(r["name"])))
        _changes(out, d, r["name"], "deploy key", r["name"])

    _each_repo(ctx, [r for r in _watched(ctx, listed) if r["admin"]], one)
    return out


# ----------------------------------------------------------------- actions

def _remotes(config_file):
    """The GitHub repos a local clone points at, as lower-case owner/name."""
    try:
        with open(config_file, errors="replace") as f:
            text = f.read(200000)
    except OSError:
        return []
    out = []
    for line in text.splitlines():
        name, _, value = line.partition("=")
        if name.strip() == "url":
            m = _REMOTE.search(value.strip())
            if m:
                out.append(("%s/%s" % (m.group(1), m.group(2))).lower())
    return out


def _clones(ctx):
    """Local clones under secrets.roots: {owner/name: [folder, ...]}."""
    key = ("github", "clones")
    if key in ctx.cache:
        return ctx.cache[key]
    found, budget = {}, [CLONE_FOLDER_CAP]

    def walk(folder, depth):
        budget[0] -= 1
        if budget[0] < 0:
            return
        try:
            names = ctx.listdir(folder)
        except Blind:
            return
        if ".git" in names:
            for repo in _remotes(os.path.join(str(folder), ".git", "config")):
                found.setdefault(repo, []).append(str(folder))
            return
        if depth <= 0:
            return
        for n in names:
            full = os.path.join(str(folder), n)
            if n.startswith(".") or n in SKIP_FOLDERS or os.path.islink(full) or not os.path.isdir(full):
                continue
            walk(full, depth - 1)

    depth = max(0, int(ctx.opt("secrets", "depth", CLONE_DEPTH)))
    for root in ctx.opt("secrets", "roots", []) or []:
        walk(ctx.path(root), depth)
    ctx.cache[key] = found
    return found


def _in_local_clone(ctx, repo, sha):
    """True when a local clone holds this blob, False when none does, None
    when there is no local clone to ask. The commit author is never used: a
    stolen token pushes as the owner."""
    folders = _clones(ctx).get(repo.lower(), [])
    if not folders or not _HEX.match(sha):
        return None
    for folder in folders:
        if ctx.run(["/usr/bin/git", "-C", folder, "cat-file", "-e", sha], timeout=10).ok:
            return True
    return False


def _workflows(ctx, repo):
    status, pages = _gh(ctx, "repos/%s/contents/.github/workflows" % repo)
    if status == 404:
        return {}  # no workflows folder
    ctx.expect(status == 200, "GitHub would not list workflow files (HTTP %s)" % status)
    cur = {}
    for row in _rows(ctx, pages):
        ctx.expect(all(k in row for k in ("path", "sha", "type")), "GitHub's file list changed shape")
        if row["type"] == "file" and str(row["path"]).lower().endswith((".yml", ".yaml")):
            cur[str(row["path"])] = str(row["sha"])
    return cur


LOCAL = {True: "a local clone has this version", False: "no local clone has this version",
         None: "no local clone of this repo was found"}


@check("github.actions", every="daily", net=True, tier="git", title="GitHub Actions runners, workflows and secrets")
def actions(ctx):
    if not _account(ctx):
        return []
    listed = _repos(ctx)
    out = []

    def one(r):
        repo, grp = r["name"], _project(r["name"])
        if r["admin"]:
            rows = _listing(ctx, "repos/%s/actions/runners?per_page=100" % repo, "runners", inner="runners", need=("name",))
            cur = dict((str(x["name"]), x) for x in rows)
            d = ctx.diff("runners", dict((n, str(x.get("os") or "")) for n, x in cur.items()), part=repo)
            for n in d.added + d.returned:
                x = cur[n]
                labels = ", ".join(str(l.get("name", "")) for l in x.get("labels") or [] if isinstance(l, dict))
                out.append(Finding("runner:%s:%s" % (repo, n), "urgent", "New self-hosted runner on %s: %s" % (repo, n),
                                   "Workflow jobs can now run on that machine, with this repo's secrets.",
                                   evidence=[("Repo", repo), ("Runner", n), ("System", x.get("os") or "unknown"),
                                             ("Status", x.get("status") or "unknown"), ("Labels", labels or "(none)")],
                                   group=grp))
            _changes(out, d, repo, "runner", repo)

        files = _workflows(ctx, repo)
        d = ctx.diff("workflows", files, part=repo)
        for path in d.added + d.returned:
            local = _in_local_clone(ctx, repo, files[path])
            out.append(Finding("wf-new:%s:%s:%s" % (repo, path, files[path][:12]), "high",
                               "New workflow file in %s: %s" % (repo, path),
                               "A workflow runs code on every push, with the repo's secrets.",
                               evidence=[("Repo", repo), ("File", path), ("Blob", files[path][:12]), ("Local clone", LOCAL[local])],
                               group=grp))
        for path, old, new in d.changed:
            local = _in_local_clone(ctx, repo, new)
            lines = [("Repo", repo), ("File", path), ("Blob", "%s, was %s" % (new[:12], old[:12])), ("Local clone", LOCAL[local])]
            key = "wf:%s:%s:%s" % (repo, path, new[:12])
            if local:
                out.append(Finding(key, "note", "Workflow file changed in %s: %s" % (repo, path),
                                   "The new version exists in a local clone, so it was most likely pushed from this Mac.",
                                   evidence=lines, group=grp))
            else:
                out.append(Finding(key, "high", "Workflow file changed outside this Mac in %s: %s" % (repo, path),
                                   "The new version is in no local clone. If you did not edit it on GitHub or another machine, read it now.",
                                   evidence=lines, group=grp))
        _changes(out, d, repo, "workflow file", repo)

        if r["admin"]:
            rows = _listing(ctx, "repos/%s/actions/secrets?per_page=100" % repo, "secrets", inner="secrets", need=("name",))
            d = ctx.diff("secrets", [str(x["name"]) for x in rows], part=repo)
            for n in d.added + d.returned:
                out.append(Finding("secret:%s:%s" % (repo, n), "note", "New Actions secret name on %s: %s" % (repo, n), group=grp))
            _changes(out, d, repo, "Actions secret name", repo)

    _each_repo(ctx, _watched(ctx, listed), one)
    return out
