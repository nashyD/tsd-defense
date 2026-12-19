"""Browser extensions, and the ways one gets installed without being asked.

Every Chromium-family browser is found by its folder under
~/Library/Application Support, and every profile in it is read. An extension
is remembered with what it is allowed to do: its permissions, the sites it may
read and the pages its scripts run on. A new extension is news. So is one that
grows to reach every site, or starts updating from outside the browser's store.

A second check watches browser policy files and the External Extensions
folders. Both let something other than the owner put an extension in.

A profile that cannot be read is reported as blind. It is never an empty list.

A check running as the user cannot judge the code inside an update, so a
version change is only recorded, to leave a trail.

Extension names are written by strangers. No file path or command here is
built from one.
"""
import json
import os
import re
import stat

from lib import evidence, util
from lib.registry import Finding, check, section
from lib.sanitize import mask_credentials
from lib.util import Blind

section("browser", {"extra_folders": []})

SUPPORT = "Library/Application Support/"
WEB_STORE = "clients2.google.com"
# name, folder under Application Support, bundle id, the browser's own update hosts
BROWSERS = (
    ("Chrome", "Google/Chrome", "com.google.Chrome", ()),
    ("Chromium", "Chromium", "org.chromium.Chromium", ()),
    ("Brave", "BraveSoftware/Brave-Browser", "com.brave.Browser", ("extensionupdater.brave.com", "go-updater.brave.com")),
    ("Edge", "Microsoft Edge", "com.microsoft.Edge", ("edge.microsoft.com",)),
    ("Arc", "Arc/User Data", "company.thebrowser.Browser", ()),
    ("Vivaldi", "Vivaldi", "com.vivaldi.Vivaldi", ("update.vivaldi.com",)),
    ("Opera", "com.operasoftware.Opera", "com.operasoftware.Opera", ("extension-updates.opera.com",)),
    ("Comet", "Comet", "ai.perplexity.comet", ("www.perplexity.ai",)),
)
BROAD = frozenset(("<all_urls>", "*://*/*", "http://*/*", "https://*/*"))
PERMISSION_FIELDS = ("permissions", "optional_permissions", "host_permissions", "optional_host_permissions")
POLICY_KEYS = ("ExtensionSettings", "HomepageLocation", "DefaultSearchProviderSearchURL", "ProxyMode", "ProxySettings")
FORCED_MODES = ("force_installed", "normal_installed")
UNSET = "(not set)"
MAX_FILE = 4 * 1024 * 1024
_ID = re.compile(r"^[a-p]{32}$")
_MSG = re.compile(r"^__MSG_([A-Za-z0-9_@]+)__$")


def _browsers(ctx):
    found, taken = list(BROWSERS), set(b[1] for b in BROWSERS)
    for folder in ctx.opt("browser", "extra_folders", []):
        folder = str(folder).strip("/")
        if folder and ".." not in folder.split("/") and folder not in taken:
            found.append((folder, folder, "", ()))
            taken.add(folder)
    return found


# ------------------------------------------------------------ reading

def _read(path):
    """A file's bytes, None when it is not there, Blind when it cannot be read."""
    try:
        with open(str(path), "rb") as f:
            return f.read(MAX_FILE)
    except (FileNotFoundError, NotADirectoryError, IsADirectoryError):
        return None
    except OSError as e:
        raise Blind("cannot read %s (%s)" % (os.path.basename(str(path)), type(e).__name__))


def _kind(path):
    """"dir" or "file", or "" when nothing is there. Blind when macOS will not say."""
    try:
        st = os.stat(str(path))
    except (FileNotFoundError, NotADirectoryError):
        return ""
    except OSError as e:
        raise Blind("cannot read %s (%s)" % (os.path.basename(str(path)), type(e).__name__))
    return "dir" if stat.S_ISDIR(st.st_mode) else "file"


def _no_comments(text):
    out, i, n, quoted = [], 0, len(text), False
    while i < n:
        ch = text[i]
        if quoted:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                i += 1
                out.append(text[i])
            elif ch == '"':
                quoted = False
        elif ch == '"':
            quoted = True
            out.append(ch)
        elif text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end < 0 else end
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        else:
            out.append(ch)
        i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def _json(raw):
    """A JSON object, or None. Chromium accepts comments and trailing commas
    in a manifest, so a strict parse that fails is tried again without them."""
    text = raw.decode("utf-8-sig", "replace")
    try:
        value = json.loads(text)
    except (ValueError, RecursionError):
        try:
            value = json.loads(_no_comments(text))
        except (ValueError, RecursionError):
            return None
    return value if isinstance(value, dict) else None


def _list(value):
    return value if isinstance(value, list) else []


def _str(value):
    return value.strip() if isinstance(value, str) else ""


def _text(value):
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, default=str)
    return mask_credentials(text)


# --------------------------------------------------------- extensions

def _perms(manifest):
    """Everything an extension may do, as one sorted list: its permissions,
    the optional ones it may ask for later, and every site pattern, whether it
    is a host permission or a page a content script runs on."""
    out = set()
    for field in PERMISSION_FIELDS:
        for p in _list(manifest.get(field)):
            if isinstance(p, str):
                out.add(p.strip())
            elif isinstance(p, dict):
                out.update(str(k) for k in p)
    for script in _list(manifest.get("content_scripts")):
        if isinstance(script, dict):
            out.update(m.strip() for m in _list(script.get("matches")) if isinstance(m, str))
    out.discard("")
    return sorted(out)


def _broad(perms):
    return any(p in BROAD for p in perms)


def _summary(perms):
    sites = [p for p in perms if "://" in p or p == "<all_urls>"]
    apis = [p for p in perms if p not in sites]
    bits = []
    if _broad(perms):
        bits.append("every site")
    elif sites:
        bits.append("%d site pattern%s (%s%s)" % (len(sites), "" if len(sites) == 1 else "s",
                                                 ", ".join(sites[:3]), ", ..." if len(sites) > 3 else ""))
    if apis:
        bits.append(", ".join(apis[:8]) + (" and %d more" % (len(apis) - 8) if len(apis) > 8 else ""))
    return "; ".join(bits) or "none"


def _name(ctx, vdir, manifest):
    """The extension's name. A name of the form __MSG_x__ is looked up in the
    extension's own _locales folder."""
    name = _str(manifest.get("name"))
    m = _MSG.match(name)
    if not m:
        return name or "(no name)"
    folders = ctx.listdir(vdir / "_locales")
    # The folder is picked from what is on disk. The manifest only says which
    # one to prefer, so its text never becomes part of a path.
    wanted = _str(manifest.get("default_locale"))
    order = [f for f in folders if f == wanted] + [f for f in folders if f in ("en", "en_US", "en_GB")] + folders[:1]
    for folder in order:
        raw = _read(vdir / "_locales" / folder / "messages.json")
        messages = _json(raw) if raw is not None else None
        for key, entry in (messages or {}).items():
            if key.lower() == m.group(1).lower() and isinstance(entry, dict) and _str(entry.get("message")):
                return _str(entry.get("message"))
    return _str(manifest.get("short_name")) or "(name not found)"


def _version_key(name):
    return [int(x) for x in re.findall(r"\d+", name)]


def _scan(ctx, folder):
    """One profile's Extensions folder: ({id: what it is}, {id: its folder})."""
    items, where = {}, {}
    for eid in ctx.listdir(folder):
        if not _ID.match(eid):
            continue
        best = None
        for version in sorted(ctx.listdir(folder / eid), key=_version_key):
            raw = _read(folder / eid / version / "manifest.json")
            if raw is not None:
                best = (version, raw)
        if best is None:
            continue  # no manifest yet: an install that has not finished
        vdir, manifest = folder / eid / best[0], _json(best[1])
        where[eid] = vdir
        if manifest is None:
            # Still listed, so a new one is still told.
            items[eid] = {"name": "(its manifest could not be parsed)", "version": best[0], "perms": [], "update": ""}
            continue
        version = manifest.get("version")
        items[eid] = {"name": _name(ctx, vdir, manifest)[:80],
                      "version": str(version) if isinstance(version, (str, int, float)) else best[0],
                      "perms": _perms(manifest), "update": _str(manifest.get("update_url"))}
    return items, where


def _profiles(ctx, base):
    """[(profile name, folder, why it cannot be read or "")] for one browser."""
    names = ctx.listdir(base)
    found = []
    if "Extensions" in names or "Preferences" in names:
        found.append(("main", base, ""))  # a browser that keeps one profile in the folder itself
    for n in names:
        sub = base / n
        try:
            if _kind(sub) == "dir" and (_kind(sub / "Preferences") or _kind(sub / "Extensions")):
                found.append((n, sub, ""))
        except Blind as e:
            # Most folders in here are caches. Only a profile's name makes an unreadable one matter.
            if n == "Default" or n.startswith("Profile "):
                found.append((n, sub, str(e)))
    return found


def _off_store(url, hosts):
    m = re.match(r"^https?://([^/?#]+)", url, re.I)
    return (m.group(1).lower() if m else "") not in (WEB_STORE,) + tuple(hosts)


def _source(url, hosts):
    if not _off_store(url, hosts):
        return "the browser's store"
    return "%s, outside the browser's store" % mask_credentials(url) if url else "nowhere, it did not come from the browser's store"


def _facts(part, eid, item, hosts, vdir):
    return [("Extension", "%s %s (%s)" % (item["name"], item["version"], eid)),
            ("Can read every site", "yes" if _broad(item["perms"]) else "no"),
            ("Permissions", _summary(item["perms"])),
            ("Browser and profile", part),
            ("Updates from", _source(item["update"], hosts))] + evidence.file_facts(vdir / "manifest.json")


@check("browser.extensions", every="hourly", title="Browser extensions")
def extensions(ctx):
    scans = []
    for browser, folder, _, hosts in _browsers(ctx):
        try:
            profiles = _profiles(ctx, ctx.path("~/" + SUPPORT + folder))
        except Blind as e:
            ctx.blind_part(browser, str(e))
            continue
        for profile, pdir, why in profiles:
            part = "%s/%s" % (browser, profile)
            try:
                if why:
                    raise Blind(why)
                items, where = _scan(ctx, pdir / "Extensions")
            except Blind as e:
                ctx.blind_part(part, str(e))
                continue
            scans.append((part, browser, hosts, items, where))
    if ctx.blind_parts and not scans:
        raise Blind("no browser profile could be read (%s)" % ", ".join(sorted(ctx.blind_parts)))
    # Everything is read before any baseline changes, so nothing below can fail halfway.
    known, names = ctx.get("parts"), ctx.get("names", {})
    unread = set(ctx.get("unread") or [])
    group = {"what": "browser extension"}
    out = []
    for part, browser, hosts, items, where in scans:
        d = ctx.diff("extensions", items, part=part)
        added = d.added
        if d.first and known is not None and part not in unread and browser not in unread:
            # A profile made after the first run starts from empty, so what it
            # holds is told. One that was only unreadable until now is not news.
            added = sorted(items)
        for eid in added:
            item = items[eid]
            reach = "It can read and change every site you visit." if _broad(item["perms"]) else \
                "It asks for: %s." % _summary(item["perms"])
            out.append(Finding("new:%s/%s" % (part, eid), "high", "New extension in %s: %s" % (part, item["name"]),
                               reach, evidence=_facts(part, eid, item, hosts, where[eid]), group=group))
        for eid, old_text, new_text in d.changed:
            old, item = json.loads(old_text), items[eid]
            before = old.get("perms") or []
            gained = sorted(set(item["perms"]) - set(before))
            lines = _facts(part, eid, item, hosts, where[eid])
            if gained:
                lines.insert(1, ("Permissions added", ", ".join(gained)))
            if old.get("version") != item["version"]:
                lines.insert(1, ("Version before", str(old.get("version"))))
            key = "chg:%s/%s:%s" % (part, eid, util.sha(new_text))
            if _broad(item["perms"]) and not _broad(before):
                out.append(Finding(key, "high", "An extension can now read every site: %s in %s" % (item["name"], part),
                                   "An update widened what it may read from a list of sites to all of them.",
                                   evidence=lines, group=group))
            elif item["update"] != old.get("update") and _off_store(item["update"], hosts):
                out.append(Finding(key, "high", "An extension now updates from outside the store: %s in %s"
                                   % (item["name"], part),
                                   "Whoever runs that address can change the extension's code with no review.",
                                   evidence=lines, group=group))
            elif gained:
                out.append(Finding(key, "note", "An extension gained permissions: %s in %s" % (item["name"], part),
                                   evidence=lines, group=group))
            elif old.get("version") != item["version"]:
                out.append(Finding(key, "note", "Extension updated: %s in %s, %s to %s"
                                   % (item["name"], part, old.get("version"), item["version"]),
                                   evidence=lines, group=group))
        for eid in d.returned:
            out.append(Finding("back:%s/%s" % (part, eid), "note", "An extension is back in %s: %s" % (part, items[eid]["name"]),
                               evidence=_facts(part, eid, items[eid], hosts, where[eid]), group=group))
        for eid in d.removed:
            out.append(Finding("gone:%s/%s" % (part, eid), "note", "An extension was removed from %s: %s"
                               % (part, names.get("%s/%s" % (part, eid)) or eid), evidence=[("Id", eid)], group=group))
        if d.mass_drop:
            out.append(Finding("drop:%s" % part, "high", "%d of %d extensions vanished from %s at once" % (d.mass_drop + (part,)),
                               "Removals are confirmed on the next run. If this is still listed then, open the browser's extensions page."))
        for eid, item in items.items():
            names["%s/%s" % (part, eid)] = item["name"]
    read_now = set(s[0] for s in scans) | set(s[1] for s in scans)
    ctx.put("parts", sorted(set(known or []) | set(s[0] for s in scans)))
    ctx.put("unread", sorted((unread | set(ctx.blind_parts)) - read_now))
    ctx.put("names", names)
    return out


# ------------------------------------------- forced installs, sideloads

def _policy(plist):
    """The watched policy keys of one preferences file: (baseline items,
    {item: (extension id, where it installs from)} for the forced ones).

    A forced extension is an item of its own, named with its source, so one
    that is pointed at a new address counts as new. The other keys are always
    present, so setting one is a change with a before and an after."""
    plist = plist if isinstance(plist, dict) else {}
    cur, forced = dict((k, UNSET) for k in POLICY_KEYS), {}

    def force(eid, url):
        key = "forced %s %s" % (eid, url)
        cur[key], forced[key] = "", (eid, url)

    for entry in _list(plist.get("ExtensionInstallForcelist")):
        eid, _, url = str(entry).partition(";")
        force(eid.strip(), mask_credentials(url.strip()))
    settings = plist.get("ExtensionSettings")
    if isinstance(settings, str):
        settings = _json(settings.encode("utf-8", "replace")) or settings
    if isinstance(settings, dict):
        rest = {}
        for eid, conf in settings.items():
            if isinstance(conf, dict) and conf.get("installation_mode") in FORCED_MODES:
                force(str(eid), mask_credentials(_str(conf.get("update_url"))))
            else:
                rest[str(eid)] = conf
        settings = rest
    if settings:
        cur["ExtensionSettings"] = _text(settings)
    for key in POLICY_KEYS[1:]:
        if key in plist:
            cur[key] = _text(plist[key])
    return cur, forced


def _sideloads(ctx, folder):
    """One External Extensions folder: {item: (file name, where it installs from)}.
    The version number in an entry is left out, because it moves on every update."""
    items = {}
    for n in ctx.listdir(folder):
        if n.startswith("."):
            continue
        source = ""
        if n.endswith(".json"):
            raw = _read(folder / n)
            conf = _json(raw) if raw is not None else None
            if conf is not None:
                source = mask_credentials(_str(conf.get("external_update_url")) or _str(conf.get("external_crx")))
            elif raw is not None:
                source = "unparsed %s" % util.sha(raw)
        items[("%s %s" % (n, source)).strip()] = (n, source)
    return items


def _policy_files(ctx, bundle):
    name = "%s.plist" % bundle
    return (("set for every user", ctx.path("/Library/Managed Preferences") / name),
            ("set for this user", ctx.path("/Library/Managed Preferences") / ctx.home.name / name),
            ("in your own preferences", ctx.path("~/Library/Preferences") / name))


@check("browser.policy", every="quick", title="Browser policies and sideloaded extensions")
def policy(ctx):
    reads = []  # (part, browser, file or folder, baseline items, details of forced or sideloaded items, is a sideload folder)
    for browser, folder, bundle, _ in _browsers(ctx):
        if bundle:
            for where, path in _policy_files(ctx, bundle):
                part = "%s policy %s" % (browser, where)
                try:
                    cur, forced = _policy(util.read_plist(path))
                    reads.append((part, browser, path, cur, forced, False))
                except Blind as e:
                    ctx.blind_part(part, str(e))
        for where, base in (("yours", ctx.path("~/" + SUPPORT + folder)), ("system", ctx.path("/" + SUPPORT + folder))):
            part = "%s sideloads, %s" % (browser, where)
            try:
                found = _sideloads(ctx, base / "External Extensions")
                reads.append((part, browser, base / "External Extensions", dict((k, "") for k in found), found, True))
            except Blind as e:
                ctx.blind_part(part, str(e))
    if ctx.blind_parts and not reads:
        raise Blind("no policy file or sideload folder could be read")
    out = []
    for part, browser, path, cur, detail, sideload in reads:
        what = "sideload entry" if sideload else "forced-extension policy"
        d = ctx.diff("items", cur, part=part)
        for key in d.added:
            if key not in detail:
                continue  # a policy key this version has only now started to watch: recorded as it stands
            if sideload:
                name, source = detail[key]
                stem = name[:-5] if name.endswith(".json") else name
                lines = [("Extension id" if _ID.match(stem) else "Entry", stem), ("Installs from", source or "not stated"),
                         ("Browser", browser)] + evidence.file_facts(path / name)
                out.append(Finding("new:%s:%s" % (part, util.sha(key)), "urgent",
                                   "An extension was sideloaded into %s: %s" % (browser, stem),
                                   "A file in the External Extensions folder makes the browser install an extension without asking.",
                                   evidence=lines))
            else:
                eid, url = detail[key]
                lines = [("Extension id", eid), ("Installs from", url or "the browser's store"),
                         ("Policy", "%s, %s" % (browser, part.split(" policy ", 1)[-1]))] + evidence.file_facts(path)
                out.append(Finding("new:%s:%s" % (part, util.sha(key)), "urgent",
                                   "A policy forces an extension into %s: %s" % (browser, eid),
                                   "The browser installs it by itself and the owner cannot remove it from the extensions page.",
                                   evidence=lines))
        for key, old, new in d.changed:
            lines = [("Policy", key), ("Now", new), ("Before", old)] + evidence.file_facts(path)
            fkey = "set:%s:%s:%s" % (part, key, util.sha(new))
            if new == UNSET:
                out.append(Finding(fkey, "note", "A browser policy was removed from %s: %s" % (browser, key), evidence=lines))
            else:
                out.append(Finding(fkey, "high", "A browser policy was %s for %s: %s"
                                   % ("set" if old == UNSET else "changed", browser, key),
                                   "A policy overrides what the owner chose in the browser's settings.", evidence=lines))
        for key in d.returned:
            out.append(Finding("back:%s:%s" % (part, util.sha(key)), "note",
                               "A %s is back for %s: %s" % (what, browser, key if sideload else key.split(" ", 1)[-1]),
                               evidence=evidence.file_facts(path)))
        for key in d.removed:
            out.append(Finding("gone:%s:%s" % (part, util.sha(key)), "note",
                               "A %s was removed from %s: %s" % (what, browser, key if sideload else key.split(" ", 1)[-1])))
    return out
