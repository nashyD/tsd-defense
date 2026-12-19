"""Other ways software stays on this Mac or gains privilege.

Login items, the login hook, apps set to reopen at login, cron and at jobs,
plug-in folders, system extensions, privileged helper tools, sudo rules, the
sudo sign-in (PAM) files and configuration profiles. Launch agents and
daemons have their own module, mac_launch.py.
"""
import json
import os
import plistlib
import re
import stat

from lib import evidence, util
from lib.registry import Finding, check, section
from lib.sanitize import mask_credentials
from lib.util import Blind

# Folders macOS loads code or settings from. The first three hand out the most
# power, so they are the default for `plugin_folders_urgent`.
PLUGIN_FOLDERS = [
    "/Library/Security/SecurityAgentPlugins",
    "/Library/Extensions",
    "/Library/StartupItems",
    "/Library/Input Methods",
    "~/Library/Input Methods",
    "/Library/Spotlight",
    "~/Library/Spotlight",
    "/Library/QuickLook",
    "~/Library/QuickLook",
    "/Library/Screen Savers",
    "~/Library/Screen Savers",
    "/Library/Scripts/Folder Action Scripts",
    "~/Library/Scripts/Folder Action Scripts",
    "/Library/Services",
    "~/Library/Services",
    "/etc/resolver",
    "/etc/ssh/sshd_config.d",
]
PLUGIN_KINDS = {
    "SecurityAgentPlugins": "authorization plug-in", "Extensions": "kernel extension", "StartupItems": "startup item",
    "Input Methods": "input method", "Spotlight": "Spotlight plug-in", "QuickLook": "Quick Look plug-in",
    "Screen Savers": "screen saver", "Folder Action Scripts": "Folder Action script", "Services": "Service",
    "resolver": "DNS resolver file", "sshd_config.d": "SSH server settings file"}
SKIP_NAMES = (".DS_Store", ".localized")
HASH_LIMIT = 1024 * 1024

section("mac", {"plugin_folders": PLUGIN_FOLDERS, "plugin_folders_urgent": PLUGIN_FOLDERS[:3], "reopen_allow": []})


def _ask(ctx, cmd, timeout=20, name=None):
    """Run a command. A timeout or a tool that is not there is blind for
    every check, so no caller can read it as an empty answer."""
    c = ctx.run(cmd, timeout=timeout)
    name = name or os.path.basename(cmd[0])
    if c.timed_out:
        raise Blind("%s did not answer in time" % name)
    if c.rc == 127:
        raise Blind("%s could not be run" % name)
    return c


def _read_text(path):
    """Text of a small file, None when it does not exist, Blind when unreadable."""
    try:
        with open(str(path), "rb") as f:
            return f.read(HASH_LIMIT).decode("utf-8", "replace")
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as e:
        raise Blind("cannot read %s (%s)" % (os.path.basename(str(path)), type(e).__name__))


def _real(ctx, path):
    """Where a path named by the system lives on disk. Tests keep the home
    folder and the system root in two separate sandboxes."""
    return path if path.startswith(str(ctx.home) + "/") else ctx.path(path)


def _signer(ctx, path, memo, shown=None):
    return evidence.remembered_signer(ctx, path, memo, shown)


def _tail(d, what, scope="", show=None):
    """The routine end of a diff: items that came back, items that left, and
    the mass-drop breaker."""
    tag = scope + "/" if scope else ""
    show = show or (lambda k: k)
    name = what[0].upper() + what[1:]
    out = [Finding("back:%s%s" % (tag, k), "note", "%s is back: %s" % (name, show(k))) for k in d.returned]
    out += [Finding("gone:%s%s" % (tag, k), "note", "%s removed: %s" % (name, show(k))) for k in d.removed]
    if d.mass_drop:
        out.append(Finding("drop:%s%s" % (tag, what), "high", "%d of %d %ss vanished at once" % (d.mass_drop + (what,)),
                           "Removals are confirmed on the next run. If this is still listed then, look at where they lived."))
    return out


# ---------------------------------------------------------------- login items

# The first line carries a count, so an empty list and a broken answer can
# never look the same.
LOGIN_ITEMS_SCRIPT = """tell application "System Events"
    set out to "login items" & tab & (count of login items)
    repeat with i in login items
        set p to ""
        try
            set p to (path of i) as text
        end try
        set out to out & linefeed & (name of i) & tab & p
    end repeat
    return out
end tell"""


@check("mac.login_items", every="hourly", title="Login items")
def login_items(ctx):
    c = _ask(ctx, ["/usr/bin/osascript", "-e", LOGIN_ITEMS_SCRIPT], timeout=30, name="System Events")
    if not c.ok:
        if "-1743" in c.err or "not authorized" in c.err.lower():
            raise Blind("macOS has not allowed this tool to ask System Events for login items")
        raise Blind("System Events did not answer (exit %d)" % c.rc)
    rows = [line.split("\t") for line in c.out.strip("\n").split("\n")]
    head, rows = rows[0], rows[1:]
    ctx.expect(len(head) == 2 and head[0] == "login items" and head[1].isdigit()
               and len(rows) == int(head[1]) and all(len(r) == 2 and r[0] for r in rows),
               "the login item list had an unexpected shape")
    names = dict((path or "name:" + name, name) for name, path in rows)
    d = ctx.diff("items", list(names))
    out = []
    for key in d.added:
        if key.startswith("/"):
            sev, lines, group = evidence.program(ctx, key, "login item")
        else:
            sev, lines, group = "high", [("Program", "macOS gave no path for it")], {"what": "login item"}
        out.append(Finding("new:" + key, sev, "New login item: %s" % names[key], "It opens every time you log in.",
                           evidence=[("Name", names[key])] + lines, group=group))
    return out + _tail(d, "login item", show=lambda k: k[5:] if k.startswith("name:") else os.path.basename(k))


# ----------------------------------------------------------------- login hook

HOOK_DOMAINS = (("your account", "com.apple.loginwindow"), ("this Mac", "/Library/Preferences/com.apple.loginwindow"))
HOOK_KEYS = (("LoginHook", "login"), ("LogoutHook", "logout"))
# How `defaults` says a key is not set. The wording changed between macOS versions.
HOOK_UNSET = ("does not exist", "could not find", "not found")


@check("mac.login_hook", every="quick", title="Login and logout hooks")
def login_hook(ctx):
    out = []
    for scope, domain in HOOK_DOMAINS:
        for key, when in HOOK_KEYS:
            c = _ask(ctx, ["/usr/bin/defaults", "read", domain, key], timeout=10)
            if not c.ok:
                said = (c.err + c.out).lower()
                ctx.expect(c.rc == 1 and any(u in said for u in HOOK_UNSET),
                           "defaults gave an unexpected answer for %s (exit %d)" % (key, c.rc))
                continue
            value = c.out.strip()
            ctx.expect(value, "defaults returned an empty %s" % key)
            _, lines, group = evidence.program(ctx, value, "%s hook" % when)
            out.append(Finding("%s:%s:%s" % (domain, key, util.sha(value)[:8]), "urgent",
                               "A %s hook is set for %s: %s" % (when, scope, os.path.basename(value) or value),
                               "macOS runs this program at every %s. Almost nothing legitimate has used a %s hook in years."
                               % (when, when), kind="condition",
                               evidence=lines + [("Set in", "%s, key %s" % (domain, key))], group=group))
    return out


# ------------------------------------------------- apps set to reopen at login

@check("mac.reopen_apps", every="hourly", title="Apps set to reopen at login")
def reopen_apps(ctx):
    """The list changes with whatever was open at the last logout, so a plain
    change is never reported. Only an odd entry is."""
    base = ctx.path("~/Library/Preferences/ByHost")
    paths = set()
    for name in ctx.listdir(base):
        if not (name.startswith("com.apple.loginwindow.") and name.endswith(".plist")):
            continue
        plist = util.read_plist(base / name)
        if plist is None:
            continue
        apps = plist.get("TALAppsToRelaunchAtLogin", []) if isinstance(plist, dict) else None
        ctx.expect(isinstance(apps, list) and all(isinstance(a, dict) and a.get("Path") and isinstance(a["Path"], str)
                                                  for a in apps), "the reopen list had an unexpected shape")
        paths.update(a["Path"] for a in apps)
    allowed = ["/Applications", "/System", str(ctx.home / "Applications")]
    allowed += [str(ctx.path(p)) if str(p).startswith("~") else str(p) for p in ctx.opt("mac", "reopen_allow", [])]
    allowed = tuple(a.rstrip("/") + "/" for a in allowed)
    memo = dict((k, v) for k, v in ctx.get("signers", {}).items() if k in paths)
    out = []
    for path in sorted(paths):
        name = os.path.basename(path.rstrip("/"))
        if not path.startswith(allowed):
            why, title = "outside", "An app outside the Applications folders will reopen at login: %s" % name
        elif path.startswith("/System/"):
            continue  # the sealed system volume; nothing to verify
        else:
            who = _signer(ctx, _real(ctx, path), memo, shown=path)
            if who == "unknown":
                ctx.blind_part(name, "its signature could not be checked")
            if who != "unsigned":
                continue
            why, title = "unsigned", "An unsigned app will reopen at login: %s" % name
        _, lines, group = evidence.program(ctx, path, "app reopened at login")
        out.append(Finding("%s:%s" % (why, path), "high", title,
                           "macOS reopens the apps that were open at the last logout. This one is not where apps normally "
                           "live, or no known developer signed it.", kind="condition", evidence=lines, group=group))
    ctx.put("signers", memo)
    return out


# ------------------------------------------------------------------- crontab

_CRON_SETTING = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=")
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def cron_lines(text):
    """(line number, "job" or "setting", schedule, name, fingerprint) for each
    line that does something. For a job the name is the program it starts.
    Arguments and setting values are never returned: they can hold passwords."""
    out = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _CRON_SETTING.match(line)
        if m:
            out.append((n, "setting", "", m.group(1), util.sha("setting", line)))
            continue
        parts = line.split()
        cut = 1 if line.startswith("@") else 5
        command = parts[cut:]
        while command and _ASSIGNMENT.match(command[0]):
            command = command[1:]
        name = mask_credentials(command[0]) if command else ""
        out.append((n, "job", " ".join(parts[:cut]), name, util.sha("job", " ".join(parts))))
    return out


@check("mac.crontab", every="quick", title="Cron jobs")
def crontab(ctx):
    c = _ask(ctx, ["/usr/bin/crontab", "-l"], timeout=10)
    if c.rc == 1 and "no crontab for" in c.err + c.out:
        text = ""
    else:
        ctx.expect(c.ok, "crontab gave an unexpected answer (exit %d)" % c.rc)
        text = c.out
    info = {}
    for n, kind, schedule, name, fp in cron_lines(text):
        info["%s %s #%s" % (kind, name or "(nothing)", fp[:10])] = (n, kind, schedule, name)
    d = ctx.diff("lines", list(info))
    out = []
    for key in d.added + d.returned:
        n, kind, schedule, name = info[key]
        if kind == "setting":
            out.append(Finding("line:" + key, "high", "A cron setting was added or changed: %s" % name,
                               "Settings such as PATH and SHELL decide what every cron job runs. The value is left out "
                               "on purpose.", evidence=[("Line", str(n)), ("Setting", name)]))
            continue
        lines, group = [("Line", str(n)), ("Schedule", schedule)], {"what": "cron job"}
        if os.path.isabs(name):
            _, more, group = evidence.program(ctx, name, "cron job")
            lines += more
        else:
            lines.append(("Program", name or "(nothing)"))
        out.append(Finding("line:" + key, "high", "New or changed cron job: %s" % (name or "line %d" % n),
                           "Arguments are left out on purpose, because cron lines can hold passwords. "
                           "`crontab -l` shows the whole line.", evidence=lines, group=group))
    for key in d.removed:
        out.append(Finding("gone:" + key, "note", "A cron line was removed: %s" % key.split(" #")[0]))
    if d.mass_drop:
        out.append(Finding("drop", "high", "%d of %d cron lines vanished at once" % d.mass_drop,
                           "Removals are confirmed on the next run. `crontab -l` shows what is left."))
    return out


# ------------------------------------------------------------------ at queue

@check("mac.at_jobs", every="quick", title="One-time jobs in the at queue")
def at_jobs(ctx):
    c = _ask(ctx, ["/usr/bin/atq"], timeout=10)
    ctx.expect(c.ok, "atq failed (exit %d)" % c.rc)
    out = []
    for line in c.out.splitlines():
        if not line.strip():
            continue
        m = re.match(r"^(\d+)\s+(\S.*)$", line)
        ctx.expect(m, "the at queue had an unexpected shape")
        job, when = m.group(1), " ".join(m.group(2).split())
        out.append(Finding("job:" + job, "high", "A one-time job is waiting to run: at job %s" % job,
                           "The at queue is almost never used on a Mac. `at -c %s` prints what the job will run." % job,
                           kind="condition", evidence=[("Job", job), ("Runs", when)]))
    return out


# ------------------------------------------------------------ plug-in folders

def _entry(path):
    """What an entry is, so a swap in place shows: a link's target, a file's
    hash, or just "folder" for a bundle, because app updates rewrite bundles
    all the time."""
    try:
        st = os.lstat(str(path))
        if stat.S_ISLNK(st.st_mode):
            return "link to %s" % os.readlink(str(path))
    except OSError as e:
        raise Blind("cannot check %s (%s)" % (os.path.basename(str(path)), type(e).__name__))
    if stat.S_ISDIR(st.st_mode):
        return "folder"
    if not stat.S_ISREG(st.st_mode) or st.st_size > HASH_LIMIT:
        return "file of %d bytes" % st.st_size
    return "file %s" % (util.file_sha(path) or "gone")[:16]


def _plugin_pack(ctx, path, what, loud):
    """Severity, evidence and group for one entry. Bundles and executables get
    the signer lines; Apple's own software is a note, as everywhere else."""
    lines, group = [], {"what": what}
    if os.path.isdir(str(path)) or os.access(str(path), os.X_OK):
        _, lines, group = evidence.program(ctx, path, what)
    return ("note" if group.get("apple") else loud), lines + evidence.file_facts(path), group


@check("mac.plugin_folders", every="quick", title="Plug-in folders")
def plugin_folders(ctx):
    out, done = [], set()
    urgent = set(str(f) for f in ctx.opt("mac", "plugin_folders_urgent", []))
    for folder in ctx.opt("mac", "plugin_folders", []):
        folder = str(folder)
        if folder in done:
            continue
        done.add(folder)
        base = ctx.path(folder)
        what = PLUGIN_KINDS.get(os.path.basename(folder.rstrip("/")), "plug-in")
        try:
            cur = dict((n, _entry(base / n)) for n in ctx.listdir(base) if n not in SKIP_NAMES)
        except Blind as e:
            ctx.blind_part(folder, str(e))
            continue
        d = ctx.diff("entries", cur, part=folder)
        loud = "urgent" if folder in urgent else "high"
        where = "It is in %s, a folder macOS loads code or settings from." % folder
        for name in d.added:
            sev, lines, group = _plugin_pack(ctx, base / name, what, loud)
            out.append(Finding("new:%s/%s" % (folder, name), sev, "New %s: %s" % (what, name), where,
                               evidence=lines, group=group))
        for name, old, new in d.changed:
            sev, lines, group = _plugin_pack(ctx, base / name, what, loud)
            if "link to" in old + new:
                lines = [("Now", new), ("Before", old)] + lines
            out.append(Finding("chg:%s/%s:%s" % (folder, name, util.sha(new)[:8]), sev,
                               "Changed %s: %s" % (what, name), where, evidence=lines, group=group))
        out += _tail(d, what, scope=folder)
    return out


# ---------------------------------------------------------- system extensions

SYSEXT_HEADER = ["enabled", "active", "teamID", "bundleID (version)", "name", "[state]"]


def system_extension_rows(ctx, text):
    """Parse `systemextensionsctl list`. The first line announces how many
    rows follow and every block repeats the header, so both are asserted."""
    lines = [line for line in text.splitlines() if line.strip()]
    ctx.expect(lines and re.match(r"^\d+ extension\(s\)\s*$", lines[0]), "systemextensionsctl gave an unexpected first line")
    rows, kind, headed = [], "", False
    for line in lines[1:]:
        if line.startswith("--- "):
            kind, headed = line[4:].split(" ")[0].split(".")[-1].replace("_", " "), False
            continue
        cells = line.split("\t")
        if cells == SYSEXT_HEADER:
            headed = True
            continue
        m = re.match(r"^(\S+) \((.*)\)$", cells[3]) if len(cells) == 6 else None
        ctx.expect(headed and m and cells[2], "systemextensionsctl gave a row this check cannot read")
        rows.append({"team": cells[2], "bundle": m.group(1), "version": m.group(2), "name": cells[4],
                     "state": cells[5].strip("[] "), "kind": kind, "on": cells[0] == "*" and cells[1] == "*"})
    ctx.expect(len(rows) == int(lines[0].split()[0]), "systemextensionsctl announced a different number of rows")
    return rows


@check("mac.system_extensions", every="hourly", title="System extensions")
def system_extensions(ctx):
    c = _ask(ctx, ["/usr/bin/systemextensionsctl", "list"], timeout=20)
    ctx.expect(c.ok, "systemextensionsctl failed (exit %d)" % c.rc)
    info = {}
    for row in system_extension_rows(ctx, c.out):
        key = "%s %s" % (row["team"], row["bundle"])
        # An upgrade lists the old and the new copy for a while. Keep the live one.
        if key not in info or row["on"]:
            info[key] = row
    # Versions stay out of the baseline: an update is not news.
    d = ctx.diff("extensions", list(info))
    out = []
    for key in d.added:
        row = info[key]
        out.append(Finding("new:" + key, "high", "New system extension: %s" % row["name"],
                           "A system extension runs outside its app with wide access, for example to all network traffic.",
                           evidence=[("Name", row["name"]), ("Bundle id", row["bundle"]), ("Team", row["team"]),
                                     ("Version", row["version"]), ("Kind", row["kind"]), ("State", row["state"])],
                           group={"what": "system extension", "signer": row["team"], "label": row["name"]}))
    return out + _tail(d, "system extension")


# --------------------------------------------------- privileged helper tools

@check("mac.privileged_helpers", every="quick", title="Privileged helper tools")
def privileged_helpers(ctx):
    base = ctx.path("/Library/PrivilegedHelperTools")
    names = [n for n in ctx.listdir(base) if n not in SKIP_NAMES]
    memo = dict((k, v) for k, v in ctx.get("signers", {}).items() if os.path.basename(k) in names)
    cur = dict((n, _signer(ctx, base / n, memo)) for n in names)
    ctx.put("signers", memo)
    d = ctx.diff("helpers", cur)
    out = []
    for name in d.added:
        sev, lines, group = evidence.program(ctx, base / name, "privileged helper")
        out.append(Finding("new:" + name, sev, "New privileged helper tool: %s" % name,
                           "A helper tool runs as root whenever its app asks.",
                           evidence=lines + evidence.file_facts(base / name), group=group))
    for name, old, new in d.changed:
        if "unknown" in (old, new) or "missing" in (old, new):
            continue
        _, lines, group = evidence.program(ctx, base / name, "privileged helper")
        out.append(Finding("chg:%s:%s" % (name, util.sha(new)[:8]), "urgent",
                           "A privileged helper tool has a new signer: %s" % name,
                           "The file name is the same, but a different developer signed what is there now.",
                           evidence=lines[:1] + [("Signer before", old)] + lines[1:] + evidence.file_facts(base / name),
                           group=group))
    return out + _tail(d, "privileged helper tool")


# ---------------------------------------------------------------- sudo rules

def _size(path):
    try:
        return "%d bytes" % os.lstat(str(path)).st_size
    except FileNotFoundError:
        return "absent"
    except OSError as e:
        raise Blind("cannot check %s (%s)" % (os.path.basename(str(path)), type(e).__name__))


@check("mac.sudoers", every="quick", title="sudo rules")
def sudoers(ctx):
    """Only root can read these files, so they are tracked by name and size."""
    base = ctx.path("/etc/sudoers.d")
    cur = dict(("/etc/sudoers.d/" + n, _size(base / n)) for n in ctx.listdir(base) if n not in SKIP_NAMES)
    cur["/etc/sudoers"] = _size(ctx.path("/etc/sudoers"))
    d = ctx.diff("files", cur)
    why = "These files decide who may run commands as root and whether a password is asked. `sudo cat` shows the content."
    out = []
    for word, keys in (("New sudo rules file", d.added), ("A sudo rules file is back", d.returned)):
        for shown in keys:
            out.append(Finding("new:" + shown, "urgent", "%s: %s" % (word, shown), why,
                               evidence=[("Size", cur[shown])] + evidence.file_facts(ctx.path(shown))))
    for shown, old, new in d.changed:
        out.append(Finding("chg:%s:%s" % (shown, util.sha(new)[:8]), "urgent", "A sudo rules file changed: %s" % shown, why,
                           evidence=[("Size now", new), ("Size before", old)] + evidence.file_facts(ctx.path(shown))))
    for shown in d.removed:
        out.append(Finding("gone:" + shown, "urgent", "A sudo rules file was removed: %s" % shown, why))
    if d.mass_drop:
        out.append(Finding("drop", "urgent", "%d of %d sudo rules files vanished at once" % d.mass_drop, why))
    return out


# ------------------------------------------------------- sudo sign-in (PAM)

PAM_FILES = ("/etc/pam.d/sudo", "/etc/pam.d/sudo_local")


def pam_rules(text):
    """The lines that do something, with spacing evened out, so an edit to a
    comment is not a change."""
    return [" ".join(line.split()) for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]


@check("mac.sudo_pam", every="quick", title="sudo sign-in rules")
def sudo_pam(ctx):
    cur = {}
    for shown in PAM_FILES:
        text = _read_text(ctx.path(shown))
        cur[shown] = "absent" if text is None else pam_rules(text)
    d = ctx.diff("rules", cur)
    out = []
    for shown, old_text, new_text in d.changed:
        old = [] if old_text == "absent" else json.loads(old_text)
        new = [] if new_text == "absent" else json.loads(new_text)
        added, removed = [r for r in new if r not in old], [r for r in old if r not in new]
        if not added and not removed:
            continue
        lines = [(label, "; ".join(rules)) for label, rules in (("Added", added), ("Removed", removed)) if rules]
        if any("pam_tid.so" in r for r in added):
            lines.append(("Note", "pam_tid.so is the Touch ID module; turning on Touch ID for sudo adds exactly this line"))
        out.append(Finding("chg:%s:%s" % (shown, util.sha(new_text)[:8]), "urgent",
                           "The sign-in rules for sudo changed: %s" % shown,
                           "These lines decide what sudo accepts as proof that it is you. Turning on Touch ID for sudo is the "
                           "usual innocent cause. Any other new line deserves a look today.",
                           evidence=lines + evidence.file_facts(ctx.path(shown))))
    return out


# ---------------------------------------------------- configuration profiles

_UUID = re.compile(r"[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}")


@check("mac.profiles", every="hourly", title="Configuration profiles")
def profiles(ctx):
    c = _ask(ctx, ["/usr/bin/profiles", "list", "-output", "stdout-xml"], timeout=30)
    ctx.expect(c.ok, "profiles failed (exit %d)" % c.rc)
    if "no configuration profiles installed" in c.out.lower():
        data = {}
    else:
        try:
            data = plistlib.loads(c.out.encode("utf-8"))
        except Exception:
            raise Blind("profiles gave an answer that is not a property list")
    ctx.expect(isinstance(data, dict) and all(isinstance(v, list) for v in data.values()),
               "the profile list had an unexpected shape")
    cur, info = {}, {}
    for owner, items in data.items():
        scope = "this Mac" if owner == "_computerlevel" else "your account"
        for p in items:
            ctx.expect(isinstance(p, dict) and isinstance(p.get("ProfileIdentifier"), str), "a profile had no identifier")
            # Some identifiers end in an id that is new on every install.
            key = "%s: %s" % (scope, _UUID.sub("*", p["ProfileIdentifier"]))
            carries = set(str(i.get("PayloadType", "")) for i in p.get("ProfileItems") or [] if isinstance(i, dict))
            cur[key] = sorted((carries | set(cur.get(key, []))) - set([""]))
            info[key] = (p, scope)

    def pack(key):
        p, scope = info[key]
        lines = [("Name", str(p.get("ProfileDisplayName") or "(none)")), ("Identifier", p["ProfileIdentifier"]),
                 ("Applies to", scope), ("Carries", ", ".join(cur[key]) or "nothing listed")]
        if p.get("ProfileOrganization"):
            lines.append(("From", str(p["ProfileOrganization"])))
        if p.get("ProfileInstallDate"):
            lines.append(("Installed", str(p["ProfileInstallDate"])))
        return str(p.get("ProfileDisplayName") or p["ProfileIdentifier"]), lines

    d = ctx.diff("profiles", cur)
    why = "A profile can add trusted certificates, route traffic through a proxy or VPN, and lock settings."
    out = []
    for key in d.added:
        name, lines = pack(key)
        out.append(Finding("new:" + key, "high", "New configuration profile: %s" % name, why, evidence=lines))
    for key, old_text, new_text in d.changed:
        name, lines = pack(key)
        lines.append(("Carried before", ", ".join(json.loads(old_text)) or "nothing listed"))
        out.append(Finding("chg:%s:%s" % (key, util.sha(new_text)[:8]), "high",
                           "A configuration profile now carries different settings: %s" % name, why, evidence=lines))
    return out + _tail(d, "configuration profile")
