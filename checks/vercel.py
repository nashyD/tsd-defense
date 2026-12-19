"""Vercel: who is on each team, who deploys, and what each project serves.

Three checks share one read of each team's projects:

  vercel.team       team members, and deploys by accounts outside the expected list
  vercel.projects   new projects, domains and environment variable names
  vercel.variables  variable names that look like secrets and are sent to
                    browsers, or are not marked Sensitive

`vercel.teams` lists the teams to watch. Each entry names the team, its id
and the Keychain item that holds a read token. Only the name, targets and
type of a variable are used; the value field is never read. Only GET requests
are made.
"""
import json
import re
import time
from urllib.parse import quote

from lib import util
from lib.registry import Finding, check, section
from lib.util import Blind, Missing

section("vercel", {"teams": [], "expected_deployers": [], "env_public_ok": []})

API = "https://api.vercel.com"
MAX_PAGES = 20
FIRST_WINDOW = 7 * 86400
LONGEST_WINDOW = 14 * 86400

# A name with one of these prefixes is built into the pages every visitor downloads.
BROWSER_PREFIXES = ("NEXT_PUBLIC_", "NUXT_PUBLIC_", "EXPO_PUBLIC_", "REACT_APP_", "GATSBY_", "VITE_", "PUBLIC_")
STRONG_WORDS = ("SECRET", "SERVICE_ROLE", "SERVICEROLE", "PRIVATE", "PASSWORD")
WEAK_WORDS = ("_KEY_", "_KEYS_", "APIKEY", "TOKEN")
# Kinds of key that are meant to be public.
PUBLIC_KINDS = ("ANON", "PUBLISHABLE", "PUBLIC_KEY", "PUBKEY", "SITE_KEY", "SITEKEY", "CLIENT_ID",
                "MEASUREMENT_ID", "DSN", "APP_ID", "URL")
# Services whose browser keys are public by design. They excuse a KEY or a
# TOKEN behind a browser prefix, and never a SECRET, PRIVATE or PASSWORD.
PUBLIC_VENDORS = ("FIREBASE", "POSTHOG", "WEB3FORMS", "MAPS", "GMAPS", "MAPBOX", "ALGOLIA_SEARCH", "SEGMENT_WRITE",
                  "MIXPANEL", "AMPLITUDE", "PUSHER", "RECAPTCHA", "TURNSTILE", "HCAPTCHA", "CLOUDINARY_API")
SERVER_TARGETS = ("production", "preview")


# ----------------------------------------------------------- name judgment

def _norm(name):
    """FOO-bar.baz becomes _FOO_BAR_BAZ_, so whole words can be matched."""
    return "_%s_" % "_".join(w for w in re.split(r"[^A-Z0-9]+", str(name).upper()) if w)


def secret_word(name):
    """(word, strong) for the word that makes a name look like a secret."""
    n = _norm(name)
    for w in STRONG_WORDS:
        if w in n:
            return w, True
    for w in WEAK_WORDS:
        if w in n:
            return w.strip("_"), False
    return "", False


def public_by_design(name):
    n = _norm(name)
    return any("_%s_" % kind in n for kind in PUBLIC_KINDS)


def browser_prefix(name):
    up = str(name).upper()
    for p in BROWSER_PREFIXES:
        if up.startswith(p):
            return p
    return ""


def exposed(name):
    """(severity, word, prefix) when a browser-exposed name looks like a secret, else None."""
    prefix = browser_prefix(name)
    if not prefix:
        return None
    rest = str(name)[len(prefix):]
    word, strong = secret_word(rest)
    if strong:
        return "urgent", word, prefix
    if word and not public_by_design(rest) and not any("_%s_" % v in _norm(rest) for v in PUBLIC_VENDORS):
        return "high", word, prefix
    return None


def secret_shaped(name):
    word, strong = secret_word(name)
    return bool(word) and (strong or not public_by_design(name))


# ------------------------------------------------------------------ asking

class _Down(Blind):
    """Vercel stopped answering. The whole check is blind."""


class _Streak(object):
    """Three failed calls in a row end the check, so an outage is reported in
    seconds and not one timeout per project."""

    def __init__(self):
        self.n = 0

    def ok(self):
        self.n = 0

    def fail(self, reason):
        self.n += 1
        if self.n >= 3:
            raise _Down("Vercel stopped answering (%s)" % reason)


def _teams(ctx):
    """The configured teams. An entry that is not usable is a blind part."""
    out = []
    for i, t in enumerate(ctx.opt("vercel", "teams", []) or []):
        if not (isinstance(t, dict) and t.get("name") and t.get("keychain_service")):
            ctx.blind_part("team %d" % (i + 1), "this vercel.teams entry needs a name and a keychain_service")
            continue
        out.append({"name": str(t["name"]), "team_id": str(t.get("team_id") or ""), "service": str(t["keychain_service"])})
    return out


def _token(ctx, team):
    try:
        return ctx.keychain(team["service"])
    except Missing:
        raise Blind("the Keychain item for this team is missing")


def _get(ctx, team, token, path):
    url = API + path
    if team["team_id"]:
        url += ("&" if "?" in path else "?") + "teamId=" + quote(team["team_id"], safe="")
    code, data = ctx.http_json(url, headers={"Authorization": "Bearer " + token}, timeout=20, follow=False)
    if code in (401, 403):
        raise Blind("Vercel refused the token (HTTP %d)" % code)
    if code == 429:
        raise Blind("Vercel's rate limit was reached")
    ctx.expect(code == 200, "Vercel answered HTTP %d" % code)
    ctx.expect(isinstance(data, dict), "Vercel's answer changed shape")
    return data


def _list(ctx, team, token, path, key):
    """Every item of a paged list. A list longer than this reads is blind:
    a cut-off answer must never pass for a complete one."""
    items, until = [], None
    for _ in range(MAX_PAGES):
        page = path if until is None else "%s%suntil=%d" % (path, "&" if "?" in path else "?", until)
        data = _get(ctx, team, token, page)
        ctx.expect(isinstance(data.get(key), list), "Vercel's %s list changed shape" % key)
        items += data[key]
        until = (data.get("pagination") or {}).get("next")
        if not until:
            return items
        ctx.expect(isinstance(until, int), "Vercel's paging changed shape")
    raise Blind("Vercel's %s list is longer than this check reads" % key)


def _projects(ctx, team, token):
    key = ("vercel", "projects", team["name"])
    if key not in ctx.cache:
        out = []
        for p in _list(ctx, team, token, "/v9/projects?limit=100", "projects"):
            ctx.expect(isinstance(p, dict) and p.get("id") and p.get("name"), "Vercel's project list changed shape")
            out.append({"id": str(p["id"]), "name": str(p["name"])})
        ctx.cache[key] = out
    return ctx.cache[key]


def _variables(ctx, team, token, project):
    """{name: (targets, types)} for one project. Nothing else is kept."""
    key = ("vercel", "variables", team["name"], project["id"])
    if key not in ctx.cache:
        out = {}
        for e in _list(ctx, team, token, "/v10/projects/%s/env" % quote(project["id"], safe=""), "envs"):
            ctx.expect(isinstance(e, dict) and isinstance(e.get("key"), str) and "type" in e,
                       "Vercel's variable list changed shape")
            target = e.get("target") or []
            if isinstance(target, str):
                target = [target]
            targets, kinds = out.setdefault(e["key"], (set(), set()))
            kind = str(e["type"] or "unknown")
            targets.update(str(t) for t in target)
            # Only an entry that reaches production or preview counts for the Sensitive rule.
            if any(str(t) in SERVER_TARGETS for t in target):
                kinds.add(kind)
        ctx.cache[key] = out
    return ctx.cache[key]


def _each_team(ctx, fn):
    """Call fn(team, token) for each team. A team that cannot be read is one
    blind part and the others carry on. If none could be read, the check is blind."""
    ok, first = 0, ""
    for t in _teams(ctx):
        try:
            fn(t, _token(ctx, t))
            ok += 1
        except _Down:
            raise
        except Blind as e:
            ctx.blind_part(t["name"], str(e))
            first = first or str(e)
    if first and not ok:
        raise Blind(first)


def _day(ms):
    try:
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(int(ms) / 1000))
    except (TypeError, ValueError, OverflowError, OSError):
        return "unknown"


def _names(names, limit=6):
    names = sorted(names)
    more = len(names) - limit
    return ", ".join(names[:limit]) + (" and %d more" % more if more > 0 else "")


def _s(n):
    return "" if n == 1 else "s"


# -------------------------------------------------------------------- team

def _members(ctx, team, token, out):
    rows = _list(ctx, team, token, "/v3/teams/%s/members?limit=100" % quote(team["team_id"], safe=""), "members")
    cur, facts = {}, {}
    for m in rows:
        ctx.expect(isinstance(m, dict) and (m.get("username") or m.get("email") or m.get("uid")) and "role" in m,
                   "Vercel's member list changed shape")
        who = str(m.get("username") or m.get("email") or m["uid"])
        cur[who] = {"role": str(m["role"]), "joined": bool(m.get("confirmed", True))}
        facts[who] = m
    d = ctx.diff("members", cur, part=team["name"])

    def lines(who):
        m = facts[who]
        found = [("Team", team["name"]), ("Account", who), ("Role", cur[who]["role"]),
                 ("State", "member" if cur[who]["joined"] else "invited, not yet accepted")]
        if m.get("email"):
            found.append(("Email", m["email"]))
        if m.get("createdAt"):
            found.append(("Since", _day(m["createdAt"])))
        return found

    for who in d.added + d.returned:
        out.append(Finding("member:%s:%s" % (team["name"], who), "urgent",
                           "New member on Vercel team %s: %s (%s)" % (team["name"], who, cur[who]["role"]),
                           "A team member can deploy and read logs and, depending on the role, read environment variables.",
                           evidence=lines(who)))
    for who, old_text, new_text in d.changed:
        old = json.loads(old_text)
        key = "member-chg:%s:%s:%s" % (team["name"], who, util.sha(new_text))
        if old.get("role") != cur[who]["role"]:
            out.append(Finding(key, "high", "Role changed on Vercel team %s: %s is now %s" % (team["name"], who, cur[who]["role"]),
                               evidence=[("Before", old.get("role", ""))] + lines(who)))
        elif cur[who]["joined"] and not old.get("joined"):
            out.append(Finding(key, "note", "Invite accepted on Vercel team %s: %s" % (team["name"], who), evidence=lines(who)))
    for who in d.removed:
        out.append(Finding("member-gone:%s:%s" % (team["name"], who), "note",
                           "Member removed from Vercel team %s: %s" % (team["name"], who)))
    if d.mass_drop:
        out.append(Finding("member-drop:%s" % team["name"], "high",
                           "%d of %d members vanished from Vercel team %s at once" % (d.mass_drop + (team["name"],))))


def _deployers(ctx, team, token, out):
    """Accounts that deployed since the last look. Only an account never seen
    before counts, so someone who deploys once a month is not news each time."""
    checked = ctx.get("deploys_checked", {})
    last = checked.get(team["name"])
    since = ctx.now - FIRST_WINDOW if last is None else max(ctx.now - LONGEST_WINDOW, int(last) - 3600)
    rows = _list(ctx, team, token, "/v6/deployments?limit=100&since=%d" % (since * 1000), "deployments")
    by_who = {}
    for dep in rows:
        ctx.expect(isinstance(dep, dict) and isinstance(dep.get("creator"), dict), "Vercel's deployment list changed shape")
        c = dep["creator"]
        who = str(c.get("username") or c.get("email") or c.get("uid") or "")
        ctx.expect(who, "Vercel's deployment list changed shape")
        by_who.setdefault(who, []).append(dep)
    expected = set(str(x).lower() for x in ctx.opt("vercel", "expected_deployers", []) or [])
    d = ctx.diff("deployers", sorted(by_who), part=team["name"])
    # With a declared list the first look is judged too. Without one it only learns.
    fresh = (sorted(by_who) if expected else []) if d.first else d.added
    for who in fresh:
        if who.lower() in expected:
            continue
        deps = sorted(by_who[who], key=lambda x: x.get("created") or 0, reverse=True)
        latest = deps[0]
        project = str(latest.get("name") or "a project")
        why = "It is not in vercel.expected_deployers." if expected else "It has not deployed to this team before."
        lines = [("Team", team["name"]), ("Account", who), ("Project", project),
                 ("Target", str(latest.get("target") or "preview")), ("When", _day(latest.get("created"))),
                 ("Deploys since the last look", str(len(deps)))]
        if latest.get("url"):
            lines.append(("Deployment", "https://%s" % latest["url"]))
        out.append(Finding("deployer:%s:%s" % (team["name"], who), "high",
                           "Deploy by an unexpected account: %s on %s" % (who, project), why,
                           evidence=lines, group={"project": "vercel/%s" % project}))
    checked[team["name"]] = ctx.now
    ctx.put("deploys_checked", checked)


@check("vercel.team", every="daily", net=True, tier="providers", title="Vercel team members and deployers")
def team(ctx):
    out = []

    def one(t, token):
        # Each half keeps its own baseline, so one that fails leaves the other alone.
        halves = [("deployments", _deployers)]
        if t["team_id"]:  # a personal account has no member list
            halves.insert(0, ("members", _members))
        failed = []
        for what, fn in halves:
            try:
                fn(ctx, t, token, out)
            except Blind as e:
                failed.append((what, str(e)))
        if len(failed) == len(halves):
            raise Blind(failed[0][1])
        for what, why in failed:
            ctx.blind_part("%s %s" % (t["name"], what), why)

    _each_team(ctx, one)
    return out


# ---------------------------------------------------------------- projects

@check("vercel.projects", every="daily", net=True, tier="providers", title="Vercel projects, domains and variable names")
def projects(ctx):
    out, streak = [], _Streak()

    def domains(t, token, p, label, part, grp, brand_new):
        rows = _list(ctx, t, token, "/v9/projects/%s/domains?limit=100" % quote(p["id"], safe=""), "domains")
        cur = {}
        for row in rows:
            ctx.expect(isinstance(row, dict) and row.get("name"), "Vercel's domain list changed shape")
            cur[str(row["name"])] = str(row.get("redirect") or "")
        d = ctx.diff("domains", cur, part=part)
        fresh = d.added + d.returned
        if d.first and brand_new:
            # A project that did not exist yesterday: its own domains are news too.
            fresh = sorted(n for n in cur if not n.endswith(".vercel.app"))
        for name in fresh:
            lines = [("Project", label), ("Domain", name)]
            if cur[name]:
                lines.append(("Redirects to", cur[name]))
            # The provider's own address for a project is routine. A custom domain is where visitors go.
            custom = not name.endswith(".vercel.app")
            out.append(Finding("domain:%s:%s" % (part, name), "high" if custom else "note",
                               "New domain on Vercel project %s: %s" % (p["name"], name),
                               "Visitors to this domain now reach this project." if custom else "",
                               evidence=lines, group=grp))
        for name, before, now in d.changed:
            out.append(Finding("domain-chg:%s:%s:%s" % (part, name, util.sha(now)), "high",
                               "Domain %s on Vercel project %s now redirects %s" % (name, p["name"], "to %s" % now if now else "nowhere"),
                               evidence=[("Project", label), ("Domain", name), ("Before", before or "no redirect"),
                                         ("Now", now or "no redirect")], group=grp))
        for name in d.removed:
            out.append(Finding("domain-gone:%s:%s" % (part, name), "note",
                               "Domain removed from Vercel project %s: %s" % (p["name"], name), group=grp))

    def names(t, token, p, label, part, grp, brand_new):
        d = ctx.diff("variables", sorted(_variables(ctx, t, token, p)), part=part)
        new = d.added + d.returned
        if new:
            out.append(Finding("vars:%s:%s" % (part, util.sha(*sorted(new))), "note",
                               "%d new variable%s on Vercel project %s: %s" % (len(new), _s(len(new)), p["name"], _names(new)),
                               evidence=[("Project", label)] + [("Variable", n) for n in sorted(new)[:18]], group=grp))
        if d.removed:
            out.append(Finding("vars-gone:%s:%s" % (part, util.sha(*sorted(d.removed))), "note",
                               "%d variable%s removed from Vercel project %s: %s"
                               % (len(d.removed), _s(len(d.removed)), p["name"], _names(d.removed)), group=grp))

    def one(t, token):
        listed = _projects(ctx, t, token)
        cur = dict(("%s (%s)" % (p["name"], p["id"]), "") for p in listed)
        d = ctx.diff("projects", cur, part=t["name"])
        new = set(d.added + d.returned)
        for k in sorted(new):
            name = k.rsplit(" (", 1)[0]
            out.append(Finding("project:%s:%s" % (t["name"], k), "note", "New Vercel project in %s: %s" % (t["name"], name),
                               group={"project": "vercel/%s" % name}))
        for k in d.removed:
            out.append(Finding("project-gone:%s:%s" % (t["name"], k), "note",
                               "Vercel project removed from %s: %s" % (t["name"], k.rsplit(" (", 1)[0])))
        if d.mass_drop:
            out.append(Finding("project-drop:%s" % t["name"], "high",
                               "%d of %d Vercel projects vanished from %s at once" % (d.mass_drop + (t["name"],)),
                               "Removals are confirmed on the next run."))
        for p in listed:
            label, part = "%s/%s" % (t["name"], p["name"]), "%s/%s" % (t["name"], p["id"])
            grp, brand_new = {"project": "vercel/%s" % p["name"]}, "%s (%s)" % (p["name"], p["id"]) in new
            for what, fn in (("domains", domains), ("variables", names)):
                try:
                    fn(t, token, p, label, part, grp, brand_new)
                    streak.ok()
                except Blind as e:
                    ctx.blind_part("%s %s" % (label, what), str(e))
                    streak.fail(str(e))

    _each_team(ctx, one)
    return out


# --------------------------------------------------------------- variables

@check("vercel.variables", every="daily", net=True, tier="providers", title="Vercel variables that look exposed")
def variables(ctx):
    out, streak = [], _Streak()
    accepted = set(str(n) for n in ctx.opt("vercel", "env_public_ok", []) or [])

    def judge(p, label, part, grp, found):
        plain = {}
        for name in sorted(found):
            targets, kinds = found[name]
            hit = exposed(name)
            if hit and name not in accepted:
                sev, word, prefix = hit
                out.append(Finding("exposed:%s:%s" % (part, name), sev,
                                   "Secret-shaped name is sent to browsers: %s on Vercel project %s" % (name, p["name"]),
                                   "A variable whose name starts with %s is built into the pages every visitor downloads. "
                                   "If its value is a real secret, treat that secret as public." % prefix,
                                   kind="condition",
                                   evidence=[("Project", label), ("Variable", name),
                                             ("Looks like", "a %s" % word.lower().replace("_", " ")),
                                             ("Applies to", ", ".join(sorted(targets)) or "no environment")], group=grp))
            open_kinds = sorted(k for k in kinds if k not in ("sensitive", "system"))
            if open_kinds and not browser_prefix(name) and secret_shaped(name):
                plain[name] = open_kinds
        if plain:
            lines = [("Project", label)]
            lines += [("Variable", "%s (%s)" % (n, ", ".join(plain[n]))) for n in sorted(plain)[:17]]
            if len(plain) > 17:
                lines.append(("And", "%d more" % (len(plain) - 17)))
            out.append(Finding("plain:%s" % part, "note",
                               "%d secret-shaped variable%s on Vercel project %s %s not marked Sensitive: %s"
                               % (len(plain), _s(len(plain)), p["name"], "is" if len(plain) == 1 else "are", _names(plain, 4)),
                               "A Sensitive variable cannot be read back from the dashboard or the API once it is saved. These can.",
                               kind="condition", evidence=lines, group=grp))

    def one(t, token):
        for p in _projects(ctx, t, token):
            label, part = "%s/%s" % (t["name"], p["name"]), "%s/%s" % (t["name"], p["id"])
            try:
                found = _variables(ctx, t, token, p)
                streak.ok()
            except Blind as e:
                ctx.blind_part(label, str(e))
                streak.fail(str(e))
                continue
            judge(p, label, part, {"project": "vercel/%s" % p["name"]}, found)

    _each_team(ctx, one)
    return out
