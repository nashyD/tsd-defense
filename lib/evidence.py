"""Evidence is collected by code at the moment a finding is created, so the
alert already says who signed a program, whether Apple notarized it, when it
arrived and where it was downloaded from. All of it runs as the user.

Signatures are judged with requirement tests, never by reading certificate
names, because a self-signed certificate can carry any name it likes.
"""
import os
import time

from .sanitize import clean

# A launch item that runs one of these is running a script, whoever signed
# the interpreter.
INTERPRETERS = frozenset((
    "sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish", "env", "python", "python2", "python3",
    "perl", "ruby", "php", "node", "bun", "deno", "osascript", "swift", "java", "curl", "nc", "ncat",
    "open", "launchctl", "xargs", "nohup", "caffeinate"))
APP_FOLDERS = ("/Applications/", "/System/Applications/")


def _codesign_ok(ctx, path, requirement, loose=False):
    cmd = ["/usr/bin/codesign", "-v", "-R=" + requirement]
    if loose:
        # Check the signer and skip the app's other files. Apps that update
        # or unpack inside their own bundle break the seal on those files
        # while the program itself is still the developer's.
        cmd.append("--ignore-resources")
    c = ctx.run(cmd + [str(path)], timeout=30)
    if c.timed_out or c.rc == 127:
        return None
    return c.rc == 0


def signing(ctx, path):
    """Who signed a program. Keys: known, signed, apple, notarized, modified,
    team, name, identifier. `known` is False when codesign could not answer.
    `modified` means the signer checks out but files inside the app bundle
    changed after it was signed."""
    path = str(path)
    key = ("signing", path)
    if key in ctx.cache:
        return ctx.cache[key]
    sig = {"known": True, "signed": False, "apple": False, "notarized": False, "modified": False,
           "team": "", "name": "", "identifier": ""}
    for loose in (False, True):
        apple = _codesign_ok(ctx, path, "anchor apple", loose)
        if apple is None:
            sig["known"] = False
            break
        if apple:
            sig.update(signed=True, apple=True, name="Apple", modified=loose)
            break
        issued = _codesign_ok(ctx, path, "anchor apple generic", loose)
        if issued is None:
            sig["known"] = False
            break
        if issued:
            sig.update(signed=True, modified=loose)
            sig["notarized"] = bool(_codesign_ok(ctx, path, "notarized", loose))
            break
    if sig["signed"]:
        c = ctx.run(["/usr/bin/codesign", "-dv", "--verbose=2", path], timeout=15)
        for line in (c.err + c.out).splitlines():
            if line.startswith("TeamIdentifier=") and "not set" not in line:
                sig["team"] = clean(line.split("=", 1)[1], 20)
            elif line.startswith("Identifier="):
                sig["identifier"] = clean(line.split("=", 1)[1], 80)
            elif line.startswith("Authority=") and not sig["name"]:
                who = line.split("=", 1)[1]
                if ":" in who:
                    who = who.split(":", 1)[1]
                sig["name"] = clean(who.split("(")[0].strip(), 60)
    ctx.cache[key] = sig
    return sig


# Raised when the way signatures are judged changes, so that answers
# remembered under the old rules are asked again.
RULES = 2


def remembered_signer(ctx, path, memo, shown=None):
    """A short name for who signed a program: "apple", a team id, "signed",
    "unsigned", "missing" or "unknown". `memo` is a dict the check keeps
    between runs, so codesign runs again only when the file on disk changes."""
    shown = str(shown or path)
    try:
        st = os.stat(str(path))
    except OSError:
        return "missing"
    stamp = "%d:%d:%d:%d" % (RULES, st.st_ino, st.st_mtime_ns, st.st_size)
    hit = memo.get(shown)
    if hit and hit[0] == stamp:
        return hit[1]
    sig = signing(ctx, shown)
    if not sig["known"]:
        return hit[1] if hit else "unknown"
    who = "apple" if sig["apple"] else ((sig["team"] or "signed") if sig["signed"] else "unsigned")
    memo[shown] = [stamp, who]
    return who


def app_bundle(path):
    """The enclosing .app, or an empty string."""
    parts = str(path).split("/")
    for i, part in enumerate(parts):
        if part.endswith(".app"):
            return "/".join(parts[:i + 1])
    return ""


def is_interpreter(path):
    base = os.path.basename(str(path)).lower()
    return base in INTERPRETERS or base.rstrip("0123456789.") in INTERPRETERS


def _recent_app_from(ctx, team):
    """A notarized app from this team that arrived in the Applications folder
    within the hour: the sign that the owner just installed something."""
    if not team:
        return ""
    key = ("recent-apps", team)
    if key in ctx.cache:
        return ctx.cache[key]
    found = ""
    folder = ctx.path("/Applications")
    try:
        names = sorted(os.listdir(str(folder)))
    except OSError:
        names = []
    for name in names:
        if not name.endswith(".app"):
            continue
        full = os.path.join(str(folder), name)
        try:
            st = os.stat(full)
        except OSError:
            continue
        born = max(getattr(st, "st_birthtime", 0), st.st_ctime)
        if ctx.now - born > 3600:
            continue
        sig = signing(ctx, full)
        if sig["team"] == team and sig["notarized"]:
            found = full
            break
    ctx.cache[key] = found
    return found


def program_severity(ctx, path, sig=None):
    """How loud a new program should be.
      note    Apple's own software
      high    a notarized app in the Applications folder, or a helper whose
              signer just installed one
      urgent  unsigned, run through an interpreter, or outside any app bundle
    """
    sig = sig or signing(ctx, path)
    if is_interpreter(path):
        return "urgent"
    if not sig["known"] or not sig["signed"]:
        return "urgent"
    if sig["apple"]:
        return "note"
    bundle = app_bundle(path)
    if sig["notarized"] and bundle and str(path).startswith(APP_FOLDERS):
        return "high"
    if _recent_app_from(ctx, sig["team"]):
        return "high"
    return "urgent"


def signer_line(sig):
    if not sig["known"]:
        return "could not be checked"
    if not sig["signed"]:
        return "unsigned"
    if sig["apple"]:
        return "Apple" + (", files changed after signing" if sig.get("modified") else "")
    who = sig["name"] or "a registered developer"
    return "%s (team %s)%s%s" % (who, sig["team"] or "unknown", "" if sig["notarized"] else ", not notarized",
                               ", files inside the app changed after signing" if sig.get("modified") else "")


def origin(ctx, path):
    """When a file arrived and where it was downloaded from, if macOS knows."""
    out = []
    c = ctx.run(["/usr/bin/mdls", "-raw", "-name", "kMDItemDateAdded", str(path)], timeout=10)
    if c.ok and c.out.strip() and "(null)" not in c.out:
        out.append(("Added", clean(c.out.strip()[:19], 30)))
    c = ctx.run(["/usr/bin/mdls", "-raw", "-name", "kMDItemWhereFroms", str(path)], timeout=10)
    if c.ok and "(null)" not in c.out:
        urls = [u.strip().strip('",') for u in c.out.splitlines() if "://" in u]
        if urls:
            out.append(("Downloaded from", clean(urls[0], 200)))
    return out


def file_facts(path):
    try:
        st = os.stat(str(path))
    except OSError:
        return []
    owner = "root" if st.st_uid == 0 else ("you" if st.st_uid == os.getuid() else "uid %d" % st.st_uid)
    return [("File", "%s, owned by %s, changed %s" % (path, owner, time.strftime("%Y-%m-%d %H:%M", time.localtime(st.st_mtime))))]


def program(ctx, path, what):
    """Everything a finding about a program needs: (severity, evidence, group)."""
    path = str(path)
    sig = signing(ctx, path)
    sev = program_severity(ctx, path, sig)
    lines = [("Program", path), ("Signed by", signer_line(sig))]
    bundle = app_bundle(path)
    if bundle:
        lines.append(("App", bundle))
    if is_interpreter(path):
        lines.append(("Note", "this is an interpreter, so the real code is in the arguments"))
    lines += origin(ctx, bundle or path)
    group = {"what": what}
    if sig["apple"]:
        group["apple"] = True
    elif sig["signed"] and sig["team"] and not is_interpreter(path):
        group.update(signer=sig["team"], signer_name=sig["name"])
        if bundle:
            group.update(app=bundle, label=os.path.basename(bundle)[:-4])
        else:
            group["label"] = sig["name"] or sig["team"]
    return sev, lines, group
