"""Command line tools that other programs trust.

On a Mac with Apple silicon the Homebrew folder belongs to your own account,
so any script you run can replace git, python3 or pyenv without a password.
One check lives here:

  mac.dev_tools  what answers for a command name in the tool folders, and the
                 programs inside installed Homebrew packages

Names. Every entry in the tool folders is recorded by what it is: a link into
a Homebrew package, a link to somewhere else, or a file. A link counts as
Homebrew's only when the file it finally leads to sits inside that package.
Version numbers in a link are left out, so an upgrade changes nothing. Each
folder is its own record, and a folder is taken as normal the first time it
is seen. These are reported:

  urgent  a link that stopped pointing into Homebrew
  high    a link that moved to a Homebrew package of another name
          a watched name whose file or link was replaced
          a new program with a watched name that already existed elsewhere
  note    a watched file replaced by one from the same signer
          a new program with a watched name and no other copy
          a new program whose name another tool folder already has
          a Homebrew package that now provides a command which already existed
          a command whose Homebrew version changed

A watched name is a system command, or a tool that handles code and
credentials. A new link into a Homebrew folder with a name nobody had is
Homebrew doing its job and is not reported.

Packages. Homebrew writes a package once, when it installs it, into a folder
named for the version. The programs in each package folder are recorded the
first time the folder is seen. A folder whose install receipt is under ten
minutes old is left for one more run, once, so a half-written install is not
recorded. After that these are reported:

  urgent  a program in a package folder that changed, or a link there that
          now leads somewhere else
  high    a new program in a package folder
          a change to a file that a link there leads to, when that file
          lives outside the package folder

An upgrade makes a new folder, which is recorded without a word, and the
version change is listed in a note. That note is the only sign of a new
version folder that something else made.

A file up to 8 MiB is hashed whole. A larger one is recorded as its size and
a hash of its first and last 4 MiB. On Apple silicon a program has to carry
a signature at its end to run, so a change anywhere in it changes the tail.
On an Intel Mac a change in the middle of a larger file can go unseen. No
file is read again until its size, times or inode change.
"""
import copy
import hashlib
import json
import os
import re
import stat
import time

from lib import evidence, util
from lib.registry import Finding, check, section
from lib.util import Blind

section("mac", {"tool_folders": [], "tool_names": []})

FOLDERS = ("/opt/homebrew/bin", "/opt/homebrew/sbin", "/usr/local/bin", "/usr/local/sbin", "~/.local/bin", "~/bin",
           "~/.cargo/bin", "~/.bun/bin", "~/.deno/bin", "~/.npm-global/bin", "~/.volta/bin", "~/go/bin",
           "~/.pyenv/shims", "~/.rbenv/shims", "~/.nodenv/shims", "~/.asdf/shims", "~/.local/share/mise/shims")
PREFIXES = ("/opt/homebrew", "/usr/local")
SYSTEM = ("/usr/bin", "/bin", "/usr/sbin", "/sbin")
# Tools that handle code and credentials. A new entry with one of these names
# is reported even when the system has no command of that name.
NAMES = frozenset((
    "git", "ssh", "scp", "sftp", "ssh-add", "ssh-agent", "ssh-keygen", "sudo", "su", "security", "curl", "wget",
    "sh", "bash", "zsh", "python", "python3", "pip", "pip3", "pipx", "uv", "pyenv", "node", "npm", "npx", "pnpm",
    "yarn", "bun", "deno", "ruby", "gem", "go", "cargo", "rustc", "brew", "gh", "docker", "kubectl", "aws", "gcloud",
    "az", "terraform", "vercel", "supabase", "op", "gpg", "openssl", "claude", "codex", "code", "cursor"))
SUBS = ("bin", "sbin", "libexec", "libexec/bin")
SETTLE = 600        # seconds a freshly installed package folder is left alone, once
PIECE = 4 * 1024 * 1024
MANY = 5            # more packages than this changing in one run are told as one finding
SHOWN = 6           # files named in one finding
FACTS = 8           # entries a run looks up a signer and a download source for
_VERSION = re.compile(r"^v?\d+(\.\d+)*([._+-][\w.+-]*)?$")
_KEG = re.compile(r"^(?:/opt/homebrew|/usr/local)/(Cellar|Caskroom)/([^/]+)/([^/]+)/")
WHY = "Scripts and other programs call this tool by name, and they now run whatever sits here."
NO_SIGNER = ("unsigned", "unknown", "signed")


def _real(path):
    """The path with every link followed, or an empty string."""
    try:
        return os.path.realpath(str(path))
    except (OSError, ValueError):
        return ""


def _shown(ctx, real):
    """A path on disk as the owner would write it: ~ for the home folder.
    Tests keep the home folder and the system root in a sandbox."""
    real = str(real)
    for home in (str(ctx.home), _real(ctx.home)):
        if home and (real == home or real.startswith(home + "/")):
            return "~" + real[len(home):]
    for root in (str(ctx.env.root), _real(ctx.env.root)):
        root = root.rstrip("/")
        if root and (real == root or real.startswith(root + "/")):
            return real[len(root):] or "/"
    return real


def _general(path):
    """A path with its version numbers left out, so a link that moves from
    one version folder to the next reads the same."""
    return "/".join("*" if _VERSION.match(part) else part for part in path.split("/"))


def file_print(path):
    """Size and a hash of a file: all of it up to 8 MiB, the first and last
    4 MiB of a larger one."""
    try:
        with open(str(path), "rb") as f:
            size = os.fstat(f.fileno()).st_size
            h = hashlib.sha256(f.read(PIECE))
            if size > 2 * PIECE:
                f.seek(size - PIECE)
            if size > PIECE:
                h.update(f.read(PIECE))
    except OSError as e:
        raise Blind("cannot read %s (%s)" % (os.path.basename(str(path)), type(e).__name__))
    return "%s:%d" % (h.hexdigest()[:20], size)


def _stamp(st):
    return "%d:%d:%d:%d" % (st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _remembered(memo, seen, key, full, st):
    """The print of a file, read again only when the file on disk changed."""
    stamp = _stamp(st)
    seen.add(key)
    hit = memo.get(key)
    if hit and hit[0] == stamp:
        return hit[1]
    value = file_print(full)
    memo[key] = [stamp, value]
    return value


def _homebrew(what):
    return what.startswith(("brew:", "cask:"))


def _kind(what):
    return "homebrew" if _homebrew(what) else what.split(":", 1)[0]


def _words(what):
    if what.startswith("brew:"):
        return "a link into Homebrew's %s package" % what[5:]
    if what.startswith("cask:"):
        return "a link into the Homebrew cask %s" % what[5:]
    if what.startswith("link:"):
        return "a link to %s" % what[5:]
    return "a file" if _kind(what) == "file" else "neither a file nor a link"


def _when(t):
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(t))


def _size(value):
    """'3,344 B' from the end of a file print."""
    try:
        return "{:,} B".format(int(value.rsplit(":", 1)[1]))
    except (IndexError, ValueError):
        return "unknown size"


# ---------------------------------------------------------------- names

def _system_names(ctx):
    """{command name: the system folder that has it}."""
    names = {}
    for folder in SYSTEM:
        for name in ctx.listdir(ctx.path(folder)):
            names.setdefault(name, folder)
    return names


def _tool_folders(ctx):
    out = []
    for shown in list(FOLDERS) + [str(p) for p in ctx.opt("mac", "tool_folders", []) or []]:
        shown = shown.rstrip("/")
        if shown and shown not in out:
            out.append(shown)
    return out


def _link(ctx, folder, name):
    """(what a link is, "package version" when it is Homebrew's).

    The first hop says which package claims the name. The end of the chain
    has to sit inside that same package, or the link is somebody else's: a
    version folder that is itself a link out of Homebrew does not count."""
    full = os.path.join(str(folder), name)
    try:
        first = _shown(ctx, os.path.normpath(os.path.join(str(folder), os.readlink(full))))
    except OSError as e:
        raise Blind("cannot read the link %s (%s)" % (name, type(e).__name__))
    end = _shown(ctx, _real(full)) or first
    claimed, lands = _KEG.match(first), _KEG.match(end)
    if claimed and lands and lands.group(1, 2) == claimed.group(1, 2):
        kind = "brew:" if claimed.group(1) == "Cellar" else "cask:"
        return kind + claimed.group(2), "%s %s" % (claimed.group(2), lands.group(3))
    return "link:" + _general(end), ""


def _signer(ctx, signers, key, full, st):
    """Who signed a watched file, asked again only when the file changes."""
    stamp = _stamp(st)
    hit = signers.get(key)
    if hit and hit[0] == stamp:
        return
    who = "unknown"
    try:
        sig = evidence.signing(ctx, full)
        if sig["known"]:
            who = "apple" if sig["apple"] else ((sig["team"] or "signed") if sig["signed"] else "unsigned")
    except Blind:
        pass
    signers[key] = [stamp, who]


def _folder(ctx, shown, memo, seen, watched):
    """({folder/name: what it is}, {folder/name: "package version"}) for one
    tool folder.

    brew:<package> and cask:<name> are links into Homebrew. link:<where to>
    is any other link, with version numbers left out. A file is "file", and a
    file with a watched name also carries its print."""
    folder = ctx.path(shown)
    entries, versions = {}, {}
    for name in ctx.listdir(folder):
        if name.startswith("."):
            continue
        full = os.path.join(str(folder), name)
        try:
            st = os.lstat(full)
        except OSError:
            continue
        key = "%s/%s" % (shown, name)
        if stat.S_ISLNK(st.st_mode):
            entries[key], version = _link(ctx, folder, name)
            if version:
                versions[key] = version
        elif not stat.S_ISREG(st.st_mode):
            entries[key] = "other"
        elif name not in watched:
            entries[key] = "file"
        else:
            try:
                entries[key] = "file:" + _remembered(memo["files"], seen["files"], key, full, st)
            except Blind:
                # A file you may run and may not read. Its size and time
                # still show a replacement.
                seen["files"].add(key)
                entries[key] = "file:unread-%d-%d:%d" % (st.st_mtime_ns, st.st_ino, st.st_size)
            seen["signers"].add(key)
            _signer(ctx, memo["signers"], key, full, st)
    return entries, versions


def _facts(ctx, key, what):
    """Evidence about the entry as it is now. The baseline has already moved
    by the time this runs, so nothing in here may give up."""
    shown, name = key.rsplit("/", 1)
    full = os.path.join(str(ctx.path(shown)), name)
    if what.startswith("link:"):
        end = _real(full)
        return [("Points to", _shown(ctx, end))] if end else []
    if _kind(what) != "file":
        return []
    lines = []
    try:
        st = os.stat(full)
        owner = "root" if st.st_uid == 0 else ("you" if st.st_uid == os.getuid() else "uid %d" % st.st_uid)
        lines.append(("File", "%s, owned by %s, written %s" % (key, owner, _when(st.st_mtime))))
    except OSError:
        pass
    # Signer and download source cost a few commands each, so a run that
    # finds many changes looks them up for the first few only.
    looked_up = ctx.cache.get(("dev_tools", "looked up"), 0)
    if looked_up >= FACTS:
        return lines
    ctx.cache[("dev_tools", "looked up")] = looked_up + 1
    try:
        lines.append(("Signed by", evidence.signer_line(evidence.signing(ctx, full))))
        lines += evidence.origin(ctx, full)
    except Blind:
        pass
    return lines


def _group(what):
    return {"project": "homebrew/%s" % what.split(":", 1)[1]}


def _folder_group(shown):
    return {"project": "tools/%s" % shown}


def _family(what):
    """python@3.12 and python@3.13 are one family, and so are a formula and a
    cask of the same name."""
    return what.split(":", 1)[1].split("@", 1)[0]


def _changed(ctx, key, old, new, watched, signed):
    """A finding for an entry that is something else than it was, or None.
    `signed` is (who signed the file before, who signs it now)."""
    shown, name = key.rsplit("/", 1)
    was, now = _kind(old), _kind(new)
    lines = [("Before", _words(old)), ("Now", _words(new))]
    fkey = "chg:%s:%s" % (key, util.sha(new))
    if was == now == "homebrew":
        if _family(old) == _family(new):
            return None     # an upgrade, such as python@3.12 to python@3.13
        return Finding(fkey, "high", "%s in %s now points into a different Homebrew package" % (name, shown),
                       "%s If you did not install %s, treat the tool as replaced." % (WHY, new.split(":", 1)[1]),
                       evidence=lines, group=_group(new))
    if now == "homebrew":
        if name not in watched:
            return None
        return Finding(fkey, "note", "Homebrew took over %s in %s" % (name, shown),
                       "Homebrew replaces an existing file only when it is told to overwrite it.",
                       evidence=lines, group=_group(new))
    sev = "urgent" if was == "homebrew" else ("high" if name in watched else "note")
    why = WHY
    if was == now == "file":
        if ":" not in old or ":" not in new:
            return None     # the name only just became a watched one
        title = "%s in %s was replaced" % (name, shown)
        if signed[0] == signed[1] and signed[1] and signed[1] not in NO_SIGNER:
            # A tool that updates itself in place. An unsigned one cannot
            # be told from a swap, so it stays at high.
            sev, title = "note", "%s in %s was replaced by a file from the same signer" % (name, shown)
            why = "A tool that updates itself in place looks like this."
    elif was == "homebrew":
        title = "%s in %s no longer points into Homebrew" % (name, shown)
    elif was == now == "link":
        title = "%s in %s now points somewhere else" % (name, shown)
    else:
        title = "%s in %s changed from %s to %s" % (name, shown, _words(old).split(" to ")[0], _words(new).split(" to ")[0])
    return Finding(fkey, sev, title, why, evidence=lines + _facts(ctx, key, new),
                   group=_group(old) if was == "homebrew" else _folder_group(shown))


def _appeared(ctx, key, what, sev, also):
    """A finding for a new entry that Homebrew did not link."""
    shown, name = key.rsplit("/", 1)
    if also:
        why = "Another %s already exists. Which one runs depends on the order of your PATH." % name
    else:
        why = "Nothing else in the tool folders answered to this name. It belongs to a tool that handles code or credentials."
    lines = [("It is", _words(what))] + ([("Also at", ", ".join(also))] if also else [])
    return Finding("new:%s:%s" % (key, util.sha(what)), sev, "A new program named %s appeared in %s" % (name, shown), why,
                   evidence=lines + _facts(ctx, key, what), group=_folder_group(shown))


def _poured(what, items):
    """One note for a Homebrew package that now provides commands which
    already existed somewhere else."""
    package = what.split(":", 1)[1]
    names = sorted(set(name for name, _, _ in items))
    if len(names) == 1:
        title = "Homebrew's %s now provides %s, which already existed" % (package, names[0])
    else:
        title = "Homebrew's %s now provides %d commands that already existed" % (package, len(names))
    lines = [("Package", package)]
    lines += [(name, "new in %s, already at %s" % (shown, ", ".join(also))) for name, shown, also in sorted(items)[:12]]
    if len(items) > 12:
        lines.append(("And", util.count(len(items) - 12, "more")))
    return Finding("poured:%s:%s" % (package, util.sha(*names)), "note", title,
                   "Which copy runs depends on the order of your PATH. If you did not install this package, treat these "
                   "tools as replaced.", evidence=lines, group=_group(what))


def _moved(moves):
    """One note for the commands whose Homebrew version changed. An upgrade
    you ran is the usual cause. A version folder made by something else looks
    the same from here, so the note is the place to catch it."""
    by_step = {}
    for key, old, new in moves:
        by_step.setdefault((old, new), []).append(key.rsplit("/", 1)[1])
    steps = sorted(by_step.items())
    if len(steps) == 1:
        (old, new), names = steps[0]
        package, version = new.split(" ", 1)
        if old.split(" ", 1)[0] == package:
            title = "Homebrew's %s changed from %s to %s" % (package, old.split(" ", 1)[1], version)
        else:
            title = "%s moved from Homebrew's %s to %s" % (sorted(names)[0], old, new)
    else:
        title = "Homebrew changed the version behind %s" % util.count(sum(len(n) for _, n in steps), "command")
    lines = []
    for (old, new), names in steps[:12]:
        names = sorted(names)
        more = " and %d more" % (len(names) - 3) if len(names) > 3 else ""
        (was, v1), (now, v2) = old.split(" ", 1), new.split(" ", 1)
        step = "%s to %s" % ((v1, v2) if was == now else (old, new))
        lines.append((now, "%s, for %s%s" % (step, ", ".join(names[:3]), more)))
    if len(steps) > 12:
        lines.append(("And", util.count(len(steps) - 12, "more package")))
    return Finding("moved:%s" % util.sha(json.dumps([[o, n] for (o, n), _ in steps])), "note", title,
                   "An upgrade you ran is the usual cause. If you ran none, something else made the new version "
                   "folder, so treat these tools as replaced.", evidence=lines,
                   group={"project": "homebrew/%s" % steps[0][0][1].split(" ", 1)[0]} if len(steps) == 1 else {})


def _names(ctx, memo, seen):
    system = _system_names(ctx)
    watched = NAMES | set(system) | set(str(n) for n in ctx.opt("mac", "tool_names", []) or [])
    before = dict((key, hit[1]) for key, hit in memo["signers"].items())
    read = {}
    for shown in _tool_folders(ctx):
        try:
            read[shown] = _folder(ctx, shown, memo, seen, watched)
        except Blind as e:
            # This folder's record is left alone. The others are still read.
            ctx.blind_part(shown, str(e))
            for part in ("files", "signers"):
                seen[part].update(k for k in memo[part] if k.startswith(shown + "/"))
    holders = {}
    for shown, (entries, _) in read.items():
        for key in entries:
            holders.setdefault(key.rsplit("/", 1)[1], []).append(shown)
    out, poured, moves = [], {}, []
    for shown, (entries, versions) in read.items():
        d = ctx.diff("names", entries, part=shown)
        told = set()
        for key, old, new in d.changed:
            signed = (before.get(key), (memo["signers"].get(key) or [None, None])[1])
            finding = _changed(ctx, key, old, new, watched, signed)
            if finding:
                told.add(key)
                out.append(finding)
        for key in d.added + d.returned:
            name, what = key.rsplit("/", 1)[1], entries[key]
            also = ["%s/%s" % (system[name], name)] if name in system else []
            also += ["%s/%s" % (other, name) for other in sorted(holders[name]) if other != shown]
            if _homebrew(what):
                # A link into Homebrew is Homebrew's work, or made to look
                # like it. It is worth a line only when the name was taken.
                if also:
                    poured.setdefault(what, []).append((name, shown, also))
            elif name in watched:
                out.append(_appeared(ctx, key, what, "high" if also else "note", also))
            elif also:
                out.append(_appeared(ctx, key, what, "note", also))
        moves += [m for m in ctx.diff("versions", versions, part=shown).changed if m[0] not in told]
    out += [_poured(what, items) for what, items in sorted(poured.items())]
    if moves:
        out.append(_moved(moves))
    return out


# ---------------------------------------------------------------- packages

def _installed(keg):
    """When Homebrew finished writing a package folder, or None."""
    for path in (os.path.join(keg, "INSTALL_RECEIPT.json"), keg):
        try:
            return os.stat(path).st_mtime
        except OSError:
            continue
    return None


def _programs(ctx, keg):
    """{relative path: ("file", stat) or ("link", where to, stat or None)}
    for the programs at the top of a package folder's bin, sbin and libexec.

    A link is followed. The stat is that of the file it leads to, unless
    that file sits in another package, which keeps its own record."""
    mine = _KEG.match(_shown(ctx, keg) + "/")
    out = {}
    for sub in SUBS:
        folder = os.path.join(keg, sub)
        try:
            names = sorted(os.listdir(folder))
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as e:
            raise Blind("cannot list %s (%s)" % (sub, type(e).__name__))
        for name in names:
            full = os.path.join(folder, name)
            try:
                st = os.lstat(full)
                if stat.S_ISREG(st.st_mode):
                    out["%s/%s" % (sub, name)] = ("file", st)
                elif stat.S_ISLNK(st.st_mode):
                    behind = None
                    end = _real(full)
                    lands = _KEG.match(_shown(ctx, end)) if end else None
                    if end and not (lands and mine and lands.group(1, 2, 3) != mine.group(1, 2, 3)):
                        try:
                            est = os.stat(end)
                            behind = est if stat.S_ISREG(est.st_mode) else None
                        except OSError:
                            behind = None
                    out["%s/%s" % (sub, name)] = ("link", os.readlink(full), behind)
            except OSError:
                continue
    return out


def _package_folders(ctx):
    """(shown path, real path, package, version) for every installed package."""
    out = []
    for prefix in PREFIXES:
        cellar = str(ctx.path(prefix + "/Cellar"))
        for package in ctx.listdir(cellar):
            folder = os.path.join(cellar, package)
            if os.path.islink(folder) or not os.path.isdir(folder):
                continue
            for version in ctx.listdir(folder):
                keg = os.path.join(folder, version)
                if os.path.islink(keg) or not os.path.isdir(keg):
                    continue
                out.append(("%s/Cellar/%s/%s" % (prefix, package, version), keg, package, version))
    return out


def _keep(memo, seen, part):
    """A package that was skipped this run keeps what is remembered of it."""
    seen.update(k for k in memo if k.startswith(part + "/"))


def _written(keg, rel):
    try:
        return ", written %s" % _when(os.lstat(os.path.join(keg, rel)).st_mtime)
    except OSError:
        return ""


def _change_words(keg, rel, old, new):
    if old.startswith("link:") and new.startswith("link:"):
        if old.split(":")[1] == new.split(":")[1]:
            where = "" if _inside(keg, rel) else ", which is outside the package folder,"
            return "%s, the file behind this link%s changed, %s before, %s now" % (rel, where, _size(old), _size(new))
        return "%s, a link that now leads somewhere else" % rel
    if old.startswith("link:") or new.startswith("link:"):
        return "%s, %s before, %s now" % (rel, "a link" if old.startswith("link:") else "a file",
                                          "a link" if new.startswith("link:") else "a file")
    return "%s, %s before, %s now%s" % (rel, _size(old), _size(new), _written(keg, rel))


def _inside(keg, rel):
    """Whether a program in a package folder is, in the end, a file inside
    that folder."""
    end, base = _real(os.path.join(keg, rel)), _real(keg)
    return bool(end and base) and end.startswith(base + os.sep)


def _grade(keg, changed):
    """urgent when something Homebrew wrote once was changed. A file that a
    link leads to outside the package folder, such as a module npm installed,
    is allowed to change, so that alone is high. So is a program that only
    appeared, which is also what a plugin installed into the tool's own
    environment looks like."""
    for rel, old, new in changed:
        behind_only = old.startswith("link:") and new.startswith("link:") and old.split(":")[1] == new.split(":")[1]
        if not behind_only or _inside(keg, rel):
            return "urgent"
    return "high"


def _package_finding(part, package, version, installed, keg, changed, added):
    label = "%s %s" % (package, version)
    names = [rel for rel, _, _ in changed] + list(added)
    if len(names) == 1:
        title = ("A program inside Homebrew's %s changed after it was installed: %s" if changed
                 else "A new program appeared inside Homebrew's %s: %s") % (label, names[0])
    else:
        title = "%s inside Homebrew's %s changed after it was installed" % (util.count(len(names), "program"), label)
    lines = [("Package", "%s, in %s" % (label, part.split("/Cellar/")[0] + "/Cellar")), ("Installed", _when(installed))]
    for rel, old, new in changed[:SHOWN]:
        lines.append(("Changed", _change_words(keg, rel, old, new)))
    for rel, value in list(added.items())[:max(0, SHOWN - len(changed))]:
        lines.append(("New", "%s, %s%s" % (rel, "a link" if value.startswith("link:") else _size(value), _written(keg, rel))))
    if len(names) > SHOWN:
        lines.append(("And", util.count(len(names) - SHOWN, "more")))
    grade = _grade(keg, changed)
    if grade == "urgent":
        why = ("Homebrew writes a package once, when it installs it. A file that changes afterwards was written by "
               "something else, and every program that runs this tool now runs the new file.")
    else:
        why = ("Something other than Homebrew's install wrote this. A plugin or a module added to the tool's own "
               "environment looks like this, and so does a planted program.")
    return Finding("pkg:%s:%s" % (part, util.sha(json.dumps(sorted(names)), json.dumps(sorted(v for _, _, v in changed)))),
                   grade, title, why, evidence=lines, group={"project": "homebrew/%s" % package})


def _packages(ctx, memo, seen):
    kegs, files, wait = memo["kegs"], memo["files"], memo["wait"]
    hits = []
    for part, keg, package, version in _package_folders(ctx):
        seen["kegs"].add(part)
        try:
            programs = _programs(ctx, keg)
            digest = util.sha(json.dumps(sorted(
                (rel, what[0], what[1] if what[0] == "link" else "", _stamp(what[-1]) if what[-1] is not None else "")
                for rel, what in programs.items())))
            if kegs.get(part) == digest:
                _keep(files, seen["files"], part)
                continue
            installed = _installed(keg)
            if installed is None or 0 <= ctx.now - installed < SETTLE:
                # An install may still be writing. Wait one run, counted from
                # when this check first saw the difference: a receipt can be
                # given a new date, and that must not buy more time.
                seen["wait"].add(part)
                if ctx.now - wait.setdefault(part, ctx.now) < SETTLE:
                    _keep(files, seen["files"], part)
                    continue
            values = {}
            for rel, what in programs.items():
                if what[0] == "file":
                    values[rel] = _remembered(files, seen["files"], "%s/%s" % (part, rel), os.path.join(keg, rel), what[1])
                elif what[2] is None:
                    values[rel] = "link:" + what[1]
                else:
                    values[rel] = "link:%s:%s" % (what[1], _remembered(
                        files, seen["files"], "%s/%s" % (part, rel), _real(os.path.join(keg, rel)), what[2]))
        except Blind as e:
            ctx.blind_part(part, str(e))
            _keep(files, seen["files"], part)
            continue
        d = ctx.diff("programs", values, part=part)
        kegs[part] = digest
        added = dict((rel, values[rel]) for rel in d.added + d.returned)
        if d.changed or added:
            hits.append((part, package, version, installed or ctx.now, keg, d.changed, added))
    if len(hits) <= MANY:
        return [_package_finding(*h) for h in hits]
    # Many at once is what a reinstall with new builds or a restored backup
    # looks like. It is still told at full strength, with every file named.
    lines = []
    for part, package, version, _, _, changed, added in sorted(hits)[:14]:
        names = [rel for rel, _, _ in changed] + sorted(added)
        more = " and %d more" % (len(names) - 3) if len(names) > 3 else ""
        lines.append(("%s %s" % (package, version), ", ".join(names[:3]) + more))
    if len(hits) > 14:
        lines.append(("And", util.count(len(hits) - 14, "more package")))
    what = sorted((h[0], sorted(h[6].items()), sorted(v for _, _, v in h[5])) for h in hits)
    return [Finding("pkgs:%s" % util.sha(json.dumps(what)), "urgent" if any(_grade(h[4], h[5]) == "urgent" for h in hits) else "high",
                    "Programs changed inside %d installed Homebrew packages" % len(hits),
                    "That many at once usually means a reinstall or a restore from a backup. If you ran neither, "
                    "treat every one of these tools as replaced.", evidence=lines)]


PARTS = ("files", "kegs", "wait", "signers")
MEMO = 2            # raised when what is remembered changes shape, so it is read afresh


@check("mac.dev_tools", every="quick", title="Developer tools")
def dev_tools(ctx):
    memo = ctx.get("memo") or {}
    if memo.get("v") != MEMO:
        memo = {"v": MEMO}
    for part in PARTS:
        if not isinstance(memo.get(part), dict):
            memo[part] = {}
    before = copy.deepcopy(memo)
    seen = dict((part, set()) for part in PARTS)
    out = []
    try:
        out += _names(ctx, memo, seen)
    except Blind as e:
        # The system folders could not be listed, so no name can be judged.
        ctx.blind_part("tool folders", str(e))
        for part in ("files", "signers"):
            seen[part].update(k for k in memo[part] if "/Cellar/" not in k)
    try:
        out += _packages(ctx, memo, seen)
    except Blind as e:
        ctx.blind_part("Homebrew packages", str(e))
        seen["kegs"].update(memo["kegs"])
        seen["wait"].update(memo["wait"])
        seen["files"].update(k for k in memo["files"] if "/Cellar/" in k)
    for part in PARTS:
        for key in [k for k in memo[part] if k not in seen[part]]:
            del memo[part][key]
    if memo != before:
        ctx.put("memo", memo)
    return out
