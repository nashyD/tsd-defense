"""Supabase: new projects, and what the security advisor says about each one.

  supabase.projects  a project that appears on the account
  supabase.advisors  the security advisor's findings for every running project

`supabase.keychain_service` names the Keychain item that holds an account
token. Only GET requests are made, and nothing inside a database is read.
"""
from urllib.parse import quote

from lib import util
from lib.registry import Finding, check, section
from lib.util import Blind, Missing

section("supabase", {"keychain_service": ""})

API = "https://api.supabase.com"
RUNNING = "ACTIVE_HEALTHY"


def _token(ctx):
    try:
        return ctx.keychain(str(ctx.opt("supabase", "keychain_service")))
    except Missing:
        raise Blind("the Keychain item named in supabase.keychain_service is missing")


def _get(ctx, token, path, timeout=30):
    code, data = ctx.http_json(API + path, headers={"Authorization": "Bearer " + token}, timeout=timeout, follow=False)
    if code in (401, 403):
        raise Blind("Supabase refused the token (HTTP %d)" % code)
    if code == 429:
        raise Blind("Supabase's rate limit was reached")
    ctx.expect(code == 200, "Supabase answered HTTP %d" % code)
    return data


def _projects(ctx, token):
    key = ("supabase", "projects")
    if key not in ctx.cache:
        data = _get(ctx, token, "/v1/projects")
        ctx.expect(isinstance(data, list), "Supabase's project list changed shape")
        out = []
        for p in data:
            ctx.expect(isinstance(p, dict) and p.get("id") and p.get("name") and "status" in p,
                       "Supabase's project list changed shape")
            out.append({"id": str(p["id"]), "name": str(p["name"]), "status": str(p["status"]),
                        "region": str(p.get("region") or ""), "created": str(p.get("created_at") or "")})
        ctx.cache[key] = out
    return ctx.cache[key]


@check("supabase.projects", every="daily", net=True, tier="providers", title="Supabase projects")
def projects(ctx):
    if not ctx.opt("supabase", "keychain_service"):
        return []
    listed = _projects(ctx, _token(ctx))
    cur = dict(("%s (%s)" % (p["name"], p["id"]), p) for p in listed)
    d = ctx.diff("projects", sorted(cur))
    out = []
    for k in d.added + d.returned:
        p = cur[k]
        out.append(Finding("project:%s" % p["id"], "high", "New Supabase project: %s" % p["name"],
                           "A project is a database with its own keys. One you did not create means someone else is using the account.",
                           evidence=[("Project", p["name"]), ("Reference", p["id"]), ("Region", p["region"] or "unknown"),
                                     ("Created", p["created"] or "unknown"), ("Status", p["status"])],
                           group={"project": "supabase/%s" % p["name"]}))
    for k in d.removed:
        out.append(Finding("gone:%s" % k, "note", "Supabase project removed: %s" % k.rsplit(" (", 1)[0]))
    if d.mass_drop:
        out.append(Finding("drop", "high", "%d of %d Supabase projects vanished at once" % d.mass_drop,
                           "Removals are confirmed on the next run."))
    return out


def _object(lint):
    meta = lint.get("metadata") if isinstance(lint.get("metadata"), dict) else {}
    name = str(meta.get("name") or "")
    if name and meta.get("schema"):
        name = "%s.%s" % (meta["schema"], name)
    return name


@check("supabase.advisors", every="daily", net=True, tier="providers", title="Supabase security advisor")
def advisors(ctx):
    if not ctx.opt("supabase", "keychain_service"):
        return []
    token = _token(ctx)
    out, ok, first = [], 0, ""
    for p in _projects(ctx, token):
        if p["status"] != RUNNING:
            continue  # a paused project has no advisor to ask
        try:
            data = _get(ctx, token, "/v1/projects/%s/advisors/security" % quote(p["id"], safe=""), timeout=45)
            ctx.expect(isinstance(data, dict) and isinstance(data.get("lints"), list), "Supabase's advisor answer changed shape")
            for lint in data["lints"]:
                ctx.expect(isinstance(lint, dict) and lint.get("level") and lint.get("name"),
                           "Supabase's advisor answer changed shape")
        except Blind as e:
            ctx.blind_part(p["name"], str(e))
            first = first or str(e)
            continue
        ok += 1
        grp = {"project": "supabase/%s" % p["name"]}
        warnings = {}
        for lint in data["lints"]:
            level, title = str(lint["level"]).upper(), str(lint.get("title") or lint["name"])
            if level == "ERROR":
                obj = _object(lint)
                ident = lint.get("cache_key") or util.sha(lint["name"], obj)
                lines = [("Project", p["name"]), ("Rule", str(lint["name"]))]
                if obj:
                    lines.append(("Object", obj))
                if lint.get("remediation"):
                    lines.append(("How to fix", str(lint["remediation"])))
                out.append(Finding("error:%s:%s" % (p["id"], ident), "high",
                                   "Supabase %s: %s%s" % (p["name"], title, " (%s)" % obj if obj else ""),
                                   str(lint.get("detail") or lint.get("description") or ""),
                                   kind="condition", evidence=lines, group=grp))
            elif level == "WARN":
                warnings.setdefault(title, []).append(_object(lint))
        if warnings:
            total = sum(len(v) for v in warnings.values())
            lines = [("Project", p["name"])]
            for title in sorted(warnings)[:18]:
                objs = sorted(o for o in warnings[title] if o)
                shown = ": %s%s" % (", ".join(objs[:4]), " and more" if len(objs) > 4 else "") if objs else ""
                lines.append((title, "%d%s" % (len(warnings[title]), shown)))
            out.append(Finding("warn:%s" % p["id"], "note",
                               "Supabase %s: %d security warning%s" % (p["name"], total, "" if total == 1 else "s"),
                               "The security advisor rates these below an error. Read them when you next work on the project.",
                               kind="condition", evidence=lines, group=grp))
    if first and not ok:
        raise Blind(first)
    return out
