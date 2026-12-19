"""Files that decide what runs or who gets in.

Shell profiles and other watched files, SSH authorized keys, global git
settings, the session environment, sensitive file names left in Downloads and
on the Desktop, the permissions on token files, and package registry
settings. Many of these files hold tokens, so no check here ever reports a
line of content.
"""
import base64
import binascii
import hashlib
import json
import os
import re
import stat
import struct

from lib import evidence, util
from lib.registry import Finding, check, section
from lib.sanitize import mask_credentials
from lib.util import Blind

section("mac", {"watch_files": [], "token_files": [], "sensitive_folders": ["~/Downloads", "~/Desktop"],
                "sensitive_days": 3})
# Decoy files planted by the bait feature. They are meant to look sensitive
# and exposed, so the checks below leave them alone.
section("bait", {"paths": []})

READ_LIMIT = 8 * 1024 * 1024
LINE_CAP = 2000


def _read(path):
    """Bytes of a file, None when it does not exist, Blind when unreadable."""
    try:
        with open(str(path), "rb") as f:
            return f.read(READ_LIMIT)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as e:
        raise Blind("cannot read %s (%s)" % (os.path.basename(str(path)), type(e).__name__))


def _text(path):
    data = _read(path)
    return None if data is None else data.decode("utf-8", "replace")


def _count(n, word):
    return "%d %s%s" % (n, word, "" if n == 1 else "s")


def _bait(ctx):
    out = set()
    for p in ctx.opt("bait", "paths", []) or []:
        out.update((os.path.normpath(str(p)), os.path.normpath(str(ctx.path(p)))))
    return tuple(out)


def _is_bait(path, bait):
    p = os.path.normpath(str(path))
    return any(p == b or p.startswith(b + "/") for b in bait)


# -------------------------------------------------------------- watched files

WATCHED = (("~/.zshrc", "shell profile"), ("~/.zprofile", "shell profile"), ("~/.zshenv", "shell profile"),
           ("~/.bash_profile", "shell profile"), ("~/.bashrc", "shell profile"), ("~/.profile", "shell profile"),
           ("~/.ssh/config", "SSH settings file"), ("/etc/hosts", "hosts file"))


def line_print(data):
    """A file as hashes: one for the whole and one per line. That is enough to
    count added and removed lines later without keeping any of the text."""
    if data is None:
        return {"sha": "absent", "n": 0}
    lines = data.splitlines()
    out = {"sha": hashlib.sha256(data).hexdigest()[:20], "n": len(lines)}
    if len(lines) <= LINE_CAP:
        out["lines"] = [hashlib.sha256(line).hexdigest()[:10] for line in lines]
    return out


def line_changes(old, new):
    """(line numbers that are new, how many lines went away), from two lists
    of line hashes."""
    left = {}
    for h in old:
        left[h] = left.get(h, 0) + 1
    where = []
    for n, h in enumerate(new, 1):
        if left.get(h):
            left[h] -= 1
        else:
            where.append(n)
    return where, sum(left.values())


@check("mac.watched_files", every="quick", title="Watched files")
def watched_files(ctx):
    out, done = [], set()
    why = "The content is left out on purpose, because these files can hold tokens. Open the file to see the change."
    for shown, what in list(WATCHED) + [(str(p), "watched file") for p in ctx.opt("mac", "watch_files", [])]:
        if shown in done:
            continue
        done.add(shown)
        path = ctx.path(shown)
        try:
            data = _read(path)
        except Blind as e:
            ctx.blind_part(shown, str(e))
            continue
        d = ctx.diff("files", {shown: line_print(data)}, part=shown)
        what = what[0].upper() + what[1:]
        for _, old_text, new_text in d.changed:
            old, new = json.loads(old_text), json.loads(new_text)
            key = "chg:%s:%s" % (shown, new["sha"])
            if new["sha"] == "absent":
                out.append(Finding(key, "note", "%s deleted: %s" % (what, shown)))
                continue
            lines, sev = evidence.file_facts(path), "high"
            if old["sha"] == "absent":
                title = "%s created: %s (%s)" % (what, shown, _count(new["n"], "line"))
            elif "lines" in old and "lines" in new:
                where, gone = line_changes(old["lines"], new["lines"])
                if where or gone:
                    title = "%s changed: %s (%s added, %d removed)" % (what, shown, _count(len(where), "line"), gone)
                else:
                    # Same lines in another order, or only the spacing at the end.
                    sev, title = "note", "%s rearranged: %s (no line added or removed)" % (what, shown)
                if where:
                    more = " and %d more" % (len(where) - 8) if len(where) > 8 else ""
                    lines.append(("New lines at", ", ".join(str(n) for n in where[:8]) + more))
            else:
                title = "%s changed: %s (%d lines before, %d now)" % (what, shown, old["n"], new["n"])
            out.append(Finding(key, sev, title, why, evidence=lines))
    return out


# ------------------------------------------------------- SSH authorized keys

_TOKEN = re.compile(r'(?:"(?:\\.|[^"\\])*"|[^\s"])+')
_OPTION = re.compile(r'([A-Za-z][A-Za-z0-9-]*)(?:="(?:\\.|[^"\\])*"|=[^,]*)?')


def _key_blob(kind, encoded):
    """The decoded key when `encoded` is a public key of type `kind`. A key
    blob starts with its own type name, which makes this test exact and needs
    no list of known key types."""
    try:
        blob = base64.b64decode(encoded.encode("ascii"), validate=True)
    except (ValueError, binascii.Error):
        return None
    name = kind.encode("utf-8")
    if len(blob) < 4 + len(name) or struct.unpack(">I", blob[:4])[0] != len(name) or blob[4:4 + len(name)] != name:
        return None
    return blob


def authorized_keys(text):
    """One dict per line that is not blank or a comment: line, type, comment,
    options (names only, their values can hold commands) and fp, the SHA-256
    fingerprint the way ssh-keygen prints it. A line that holds no readable
    key has an empty fp."""
    out = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        tokens = _TOKEN.findall(line)
        entry = {"line": n, "type": "", "comment": "", "options": [], "fp": "", "sha": util.sha(line)}
        for i in range(len(tokens) - 1):
            blob = _key_blob(tokens[i], tokens[i + 1])
            if blob is not None:
                entry.update(type=tokens[i], comment=" ".join(tokens[i + 2:]),
                             options=sorted(set(_OPTION.findall(" ".join(tokens[:i])))),
                             fp=base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("="))
                break
        out.append(entry)
    return out


@check("mac.ssh_authorized_keys", every="quick", title="SSH keys that can log in")
def ssh_authorized_keys(ctx):
    shown = "~/.ssh/authorized_keys"
    path = ctx.path(shown)
    cur, info = {}, {}
    for e in authorized_keys(_text(path) or ""):
        key = "SHA256:" + e["fp"] if e["fp"] else "unreadable line " + e["sha"][:12]
        cur[key] = {"type": e["type"], "comment": e["comment"], "options": e["options"]}
        info[key] = e
    d = ctx.diff("keys", cur)

    def pack(key):
        e = info[key]
        return [("Key type", e["type"]), ("Comment", e["comment"] or "(none)"), ("Fingerprint starts", key[:23]),
                ("Line", str(e["line"])), ("Limits", ", ".join(e["options"]) or "none, a full login")] + evidence.file_facts(path)

    out = []
    why = "Whoever holds the matching private key can log in to this Mac over SSH when Remote Login is on."
    for word, keys in (("A new SSH key can log in to this Mac", d.added), ("An SSH key can log in to this Mac again", d.returned)):
        for key in keys:
            e = info[key]
            if e["fp"]:
                out.append(Finding("new:" + key, "urgent", "%s: %s %s" % (word, e["type"], e["comment"] or "(no comment)"),
                                   why, evidence=pack(key)))
            else:
                out.append(Finding("new:" + key, "high", "A line that is not a readable key was added to %s" % shown,
                                   "SSH ignores a line it cannot read, but someone or something edited the file.",
                                   evidence=[("Line", str(e["line"]))] + evidence.file_facts(path)))
    for key, old_text, _ in d.changed:
        old, e = json.loads(old_text), info[key]
        if old.get("options") != e["options"]:
            out.append(Finding("chg:%s:%s" % (key, util.sha(e["options"])[:8]), "high",
                               "The limits on an SSH key changed: %s" % (e["comment"] or key[:23]),
                               "Options such as command= and from= restrict what a key may do.",
                               evidence=[("Limits before", ", ".join(old.get("options") or []) or "none")] + pack(key)))
        else:
            out.append(Finding("chg:%s:%s" % (key, util.sha(e["comment"])[:8]), "note",
                               "The comment on an SSH key changed: %s" % (e["comment"] or key[:23])))
    for key in d.removed:
        out.append(Finding("gone:" + key, "note", "An SSH key was removed from %s: %s" % (shown, key[:23])))
    if d.mass_drop:
        out.append(Finding("drop", "high", "%d of %d SSH keys vanished from %s at once" % (d.mass_drop + (shown,)),
                           "Removals are confirmed on the next run. If you did not replace the file, find out what did."))
    return out


# ------------------------------------------------------------ global git config

GIT_FILES = ("~/.gitconfig", "~/.config/git/config")
GIT_WATCH = (
    (re.compile(r"^core\.sshcommand$"), "urgent", "git runs this command in place of ssh"),
    (re.compile(r"^core\.fsmonitor$"), "urgent", "git runs this program in every repository you touch"),
    (re.compile(r"^core\.hookspath$"), "urgent", "git runs the scripts in this folder on commit, checkout and push"),
    (re.compile(r"^url\..*\.(insteadof|pushinsteadof)$"), "urgent", "git quietly swaps one repository address for another"),
    (re.compile(r"^credential\.(.*\.)?helper$"), "high", "git hands your passwords and tokens to this program"),
    (re.compile(r"^(include\.path|includeif\..*\.path)$"), "high", "git also obeys the settings in this file"),
)
GIT_CASE = {"sshcommand": "sshCommand", "hookspath": "hooksPath", "insteadof": "insteadOf",
            "pushinsteadof": "pushInsteadOf", "includeif": "includeIf"}
_GIT_SECTION = re.compile(r'^\[\s*([A-Za-z0-9.-]+)(?:\s+"((?:\\.|[^"\\])*)")?\s*\]')


def _git_value(raw):
    """A value the way git reads it: quotes dropped, escapes resolved, and a
    comment outside quotes cut off."""
    out, keep, quoted, i = [], 0, False, 0
    raw = raw.strip()
    while i < len(raw):
        ch = raw[i]
        if ch == "\\" and i + 1 < len(raw):
            out.append({"n": "\n", "t": "\t", "b": "\b"}.get(raw[i + 1], raw[i + 1]))
            i, keep = i + 2, len(out)
            continue
        if ch == '"':
            quoted, keep = not quoted, len(out)
        elif not quoted and ch in "#;":
            break
        else:
            out.append(ch)
            if quoted or not ch.isspace():
                keep = len(out)
        i += 1
    return "".join(out[:keep])


def git_config(text):
    """(name, value, line number) for every variable in a git config file.
    Section and key are lower-cased, the quoted middle part is kept as written."""
    out, section, lines, i = [], "", text.splitlines(), 0
    while i < len(lines):
        n, line = i + 1, lines[i].strip()
        i += 1
        if not line or line[0] in "#;":
            continue
        m = _GIT_SECTION.match(line)
        if m:
            name, sub = m.group(1).lower(), m.group(2)
            if sub is not None:
                sub = re.sub(r"\\(.)", r"\1", sub)
            elif "." in name:
                name, sub = name.split(".", 1)
            section = name if sub is None else "%s.%s" % (name, sub)
            line = line[m.end():].strip()
            if not line or line[0] in "#;":
                continue
        elif line.startswith("["):
            # A header this reader cannot take apart. What follows must not be
            # filed under the section before it.
            section = "?"
            continue
        key, eq, raw = line.partition("=")
        key = key.strip().lower()
        if not re.match(r"^[a-z][a-z0-9-]*$", key):
            continue
        while raw.endswith("\\") and i < len(lines):
            raw, i = raw[:-1] + lines[i].strip(), i + 1
        out.append(("%s.%s" % (section, key), _git_value(raw) if eq else "true", n))
    return out


def _git_rule(name):
    for pattern, sev, means in GIT_WATCH:
        if pattern.match(name):
            return sev, means
    return None


def _git_shown(name):
    head, _, key = name.rpartition(".")
    first, dot, rest = head.partition(".")
    return mask_credentials("%s%s%s.%s" % (GIT_CASE.get(first, first), dot, rest, GIT_CASE.get(key, key)))


def _git_settings(ctx):
    """{shown name: (severity, meaning, [values], [where])} from the global
    config files and every file they include."""
    found, done = {}, set()
    todo = [(shown, ctx.path(shown)) for shown in GIT_FILES]
    while todo and len(done) < 20:
        shown, path = todo.pop(0)
        if str(path) in done:
            continue
        done.add(str(path))
        text = _text(path)
        for name, value, n in git_config(text or ""):
            rule = _git_rule(name)
            if rule is None:
                continue
            row = found.setdefault(_git_shown(name), rule + ([], []))
            row[2].append(mask_credentials(value))
            row[3].append("%s line %d" % (shown, n))
            if name.startswith("include"):
                if value.startswith(("~/", "/")):
                    todo.append((value, ctx.path(value)))
                elif value:
                    todo.append((value, path.parent / value))
    return found


@check("mac.git_config", every="quick", title="Git settings that run programs")
def git_settings(ctx):
    found = _git_settings(ctx)
    d = ctx.diff("settings", dict((name, row[2]) for name, row in found.items()))

    def pack(name):
        sev, means, values, where = found[name]
        return sev, "With this setting, %s." % means, [("Setting", name), ("Now", " | ".join(values) or "(empty)"),
                                                       ("Set in", ", ".join(where))]

    out = []
    for name in d.added + d.returned:
        sev, why, lines = pack(name)
        out.append(Finding("set:%s:%s" % (name, util.sha(found[name][2])[:8]), sev, "Git setting added: %s" % name, why,
                           evidence=lines))
    for name, old_text, new_text in d.changed:
        sev, why, lines = pack(name)
        lines.insert(2, ("Before", " | ".join(json.loads(old_text)) or "(empty)"))
        out.append(Finding("set:%s:%s" % (name, util.sha(new_text)[:8]), sev, "Git setting changed: %s" % name, why,
                           evidence=lines))
    for name in d.removed:
        out.append(Finding("gone:" + name, "note", "Git setting removed: %s" % name))
    if d.mass_drop:
        out.append(Finding("drop", "high", "%d of %d watched git settings vanished at once" % d.mass_drop,
                           "Removals are confirmed on the next run. If you did not replace your git config, find out what did."))
    return out


# -------------------------------------------------------- session environment

_PROXY = "sends the web traffic of command line tools through another machine"
SESSION_VARS = (
    ("DYLD_INSERT_LIBRARIES", "urgent", "loads extra code into programs started from your session"),
    ("DYLD_LIBRARY_PATH", "urgent", "makes programs look for their libraries in another folder first"),
    ("DYLD_FRAMEWORK_PATH", "urgent", "makes programs look for their frameworks in another folder first"),
    ("HTTP_PROXY", "high", _PROXY), ("HTTPS_PROXY", "high", _PROXY), ("ALL_PROXY", "high", _PROXY),
    ("http_proxy", "high", _PROXY), ("https_proxy", "high", _PROXY), ("all_proxy", "high", _PROXY),
    ("NODE_OPTIONS", "high", "can make every Node program load an extra script first"),
    ("PYTHONSTARTUP", "high", "names a file Python runs at the start of an interactive session"),
    ("GIT_SSH_COMMAND", "high", "replaces the ssh program git uses"),
    ("BASH_ENV", "high", "names a file every bash script runs before it starts"),
)


@check("mac.session_env", every="quick", title="Session environment")
def session_env(ctx):
    out = []
    for name, sev, means in SESSION_VARS:
        c = ctx.run(["/bin/launchctl", "getenv", name], timeout=5)
        # An unset variable is an empty line with exit 0. Anything else is not an answer.
        ctx.expect(c.ok and not c.timed_out, "launchctl did not answer for %s (exit %d)" % (name, c.rc))
        value = mask_credentials(c.out.strip())
        if not value:
            continue
        out.append(Finding("%s:%s" % (name, util.sha(value)[:8]), sev, "%s is set for your whole session" % name,
                           "This variable %s. It was set with launchctl, so every app you open inherits it." % means,
                           kind="condition", evidence=[("Variable", name), ("Value", value),
                                                       ("Clear it", "launchctl unsetenv %s" % name)]))
    return out


# ------------------------------------------------------ sensitive file names

_NOT_SECRET = re.compile(r"\.(pub|example|sample|template|dist|csr|crt)$", re.I)
SENSITIVE_NAMES = (
    ("recovery or backup codes", re.compile(
        r"(recovery|backup)[-_ .]?(codes?|keys?|kit)(?![a-z])|emergency[-_ ]?kit|(2fa|two[-_ ]?factor)[-_ ]?(backup|codes?|recovery)",
        re.I)),
    ("wallet seed words", re.compile(
        r"(seed|mnemonic|recovery|secret)[-_ ]?(phrase|words?)(?![a-z])|^mnemonic\.|wallet[-_ ]?(seed|backup|keys?|recovery)", re.I)),
    ("a private key", re.compile(
        r"^id_(rsa|dsa|ecdsa|ed25519)|^(?!.*(cert|chain|public)).*\.pem$|\.(p12|pfx|ppk|p8|jks|keystore)$|private[-_ ]?key", re.I)),
    ("an environment file with secrets", re.compile(r"^\.env($|\.)|\.env$", re.I)),
    ("exported passwords", re.compile(
        r"passwords?[^/]*\.(csv|txt|json|1pux|xlsx?)$|(1password|bitwarden|lastpass|dashlane|keepass)[-_ ]?export", re.I)),
    ("sign-in credentials", re.compile(
        r"^credentials$|credentials[^/]*\.(json|csv|txt|ya?ml|toml|ini|xml)$|client_secret[^/]*\.json$"
        r"|service[-_ ]?account[^/]*\.json$|access[-_ ]?keys?[^/]*\.(csv|txt|json)$|api[-_ ]?keys?[^/]*\.(csv|txt|json|md)$"
        r"|^\.(netrc|npmrc|pypirc)$|kubeconfig|\.ovpn$|secrets?\.(json|ya?ml|txt|toml)$", re.I)),
)


def sensitive_kind(name):
    """What a file name suggests it holds, or None. The name is all that is read."""
    if _NOT_SECRET.search(name):
        return None
    for label, pattern in SENSITIVE_NAMES:
        if pattern.search(name):
            return label
    return None


@check("mac.sensitive_names", every="hourly", title="Sensitive files left in Downloads and Desktop")
def sensitive_names(ctx):
    out, bait = [], _bait(ctx)
    days = ctx.opt("mac", "sensitive_days", 3)
    for folder in ctx.opt("mac", "sensitive_folders", []):
        folder = str(folder)
        base = ctx.path(folder)
        try:
            names = ctx.listdir(base)
        except Blind as e:
            ctx.blind_part(folder, str(e))
            continue
        for name in names:
            label = sensitive_kind(name)
            if label is None or _is_bait(base / name, bait):
                continue
            try:
                st = os.lstat(str(base / name))
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            # A rename or a move into the folder resets the clock, like a download does.
            age = (ctx.now - max(st.st_mtime, st.st_ctime, getattr(st, "st_birthtime", 0))) / 86400.0
            if age < days:
                continue
            out.append(Finding("name:%s/%s" % (folder, name), "note",
                               "Sensitive file left in %s: %s" % (os.path.basename(folder.rstrip("/")) or folder, name),
                               "Its name suggests %s. Files here are easy to share or sync by accident. Move it somewhere "
                               "safer or delete it. Only the name was read." % label, kind="condition",
                               evidence=[("Folder", folder), ("Looks like", label), ("There for", _count(int(age), "day"))]))
    return out


# -------------------------------------------------------- token file modes

TOKEN_FILES = (
    ("npm", "~/.npmrc"), ("PyPI", "~/.pypirc"), ("netrc", "~/.netrc"), ("AWS", "~/.aws/credentials"),
    ("GitHub CLI", "~/.config/gh/hosts.yml"), ("Claude Code", "~/.claude/.credentials.json"),
    ("Codex", "~/.codex/auth.json"), ("Gemini CLI", "~/.gemini/oauth_creds.json"),
    ("GitHub Copilot", "~/.config/github-copilot/apps.json"), ("GitHub Copilot", "~/.config/github-copilot/hosts.json"),
    ("Docker", "~/.docker/config.json"), ("cargo", "~/.cargo/credentials.toml"), ("cargo", "~/.cargo/credentials"),
)


@check("mac.token_files", every="quick", title="Token file permissions")
def token_files(ctx):
    """Looks at the file mode and nothing else. These files are never opened."""
    out, bait, done = [], _bait(ctx), set()
    for label, shown in list(TOKEN_FILES) + [("", str(p)) for p in ctx.opt("mac", "token_files", [])]:
        path = ctx.path(shown)
        if shown in done or _is_bait(path, bait):
            continue
        done.add(shown)
        try:
            st = os.stat(str(path))
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as e:
            ctx.blind_part(shown, "cannot check it (%s)" % type(e).__name__)
            continue
        who = [w for bit, w in ((stat.S_IRGRP, "your group"), (stat.S_IROTH, "every account on this Mac")) if st.st_mode & bit]
        if not stat.S_ISREG(st.st_mode) or not who:
            continue
        lines = [("File", shown), ("Mode", "%03o" % stat.S_IMODE(st.st_mode)), ("Readable by", " and ".join(who)),
                 ("Fix", "chmod 600 %s" % shown)]
        if label:
            lines.insert(1, ("Used by", label))
        out.append(Finding("mode:" + shown, "high", "A token file can be read by other accounts: %s" % shown,
                           "This file holds sign-in tokens and its permissions let others read it. The content was not opened.",
                           kind="condition", evidence=lines))
    return out


# -------------------------------------------------- package registry settings

def _settings(text, want, delims="=", multiline=False):
    """(section, key, value, line number) for the `key = value` lines of an
    INI or simple TOML file. A value is kept only when want(section, key)
    says so, because the other lines in these files are tokens and passwords."""
    out, section, last, depth = [], "", None, -1
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        indent = len(raw) - len(raw.lstrip())
        if multiline and depth >= 0 and indent > depth:
            # A deeper line continues the value above it, wanted or not.
            if last is not None:
                last[2] = (last[2] + " " + line).strip()
            continue
        last, depth = None, -1
        m = re.match(r"^\[+\s*(.*?)\s*\]+", line)
        if m:
            section = m.group(1)
            continue
        cut = min([i for i in (line.find(c) for c in delims) if i >= 0] or [-1])
        if cut < 0:
            continue
        key, depth = line[:cut].strip(), indent
        if want(section, key):
            last = [section, key, line[cut + 1:].strip(), n]
            out.append(last)
    return [tuple(row) for row in out]


def _unquote(value):
    """A TOML or npmrc value without its quotes or a trailing comment."""
    m = re.match(r'^"((?:\\.|[^"\\])*)"|^\'([^\']*)\'', value)
    if m:
        return m.group(1) if m.group(1) is not None else m.group(2)
    return value.split(" #")[0].strip()


def _npm_want(section, key):
    return re.match(r"^(@[^:\s]+:)?registry$", key) is not None


def npm_registries(text):
    """`registry` and `@scope:registry` only. Every other line can be a token."""
    return [(key, _unquote(value), n) for _, key, value, n in _settings(text, _npm_want)]


def _pip_key(key):
    return key.lower().replace("_", "-")


def _pip_want(section, key):
    return _pip_key(key) in ("index-url", "extra-index-url")


def pip_indexes(text):
    return [("%s.%s" % (section or "global", _pip_key(key)), url, n)
            for section, key, value, n in _settings(text, _pip_want, delims="=:", multiline=True) for url in value.split()]


def _pypirc_want(section, key):
    return key.lower() == "repository"


def pypirc_repositories(text):
    """The upload address of each server. User names and passwords are skipped."""
    return [("%s.repository" % section, value, n)
            for section, key, value, n in _settings(text, _pypirc_want, delims="=:", multiline=True)]


_CARGO_KEYS = re.compile(
    r"^(registries\.[^.]+\.index|registry\.(default|index)|source\.[^.]+\.(registry|replace-with|local-registry|directory|git))$")
# The same settings written as an inline table, which this reader does not take apart.
_CARGO_TABLES = re.compile(r"^(registries|registry|source)(\.[^.]+)?$")


def _cargo_name(section, key):
    return ".".join(p for p in (section, key) if p).replace('"', "").replace("'", "")


def _cargo_want(section, key):
    name = _cargo_name(section, key)
    return bool(_CARGO_KEYS.match(name) or _CARGO_TABLES.match(name))


def cargo_registries(text):
    out = []
    for section, key, value, n in _settings(text, _cargo_want):
        name = _cargo_name(section, key)
        if _CARGO_KEYS.match(name):
            out.append((name, _unquote(value), n))
        elif value.startswith("{"):
            raise Blind("the cargo config uses an inline table this check cannot read")
    return out


REGISTRY_FILES = (
    ("~/.npmrc", "npm", npm_registries),
    ("~/.config/pip/pip.conf", "pip", pip_indexes),
    ("~/.pip/pip.conf", "pip", pip_indexes),
    ("~/Library/Application Support/pip/pip.conf", "pip", pip_indexes),
    ("/Library/Application Support/pip/pip.conf", "pip", pip_indexes),
    ("/etc/pip.conf", "pip", pip_indexes),
    ("~/.pypirc", "PyPI uploads", pypirc_repositories),
    ("~/.cargo/config.toml", "cargo", cargo_registries),
    ("~/.cargo/config", "cargo", cargo_registries),
)


@check("mac.package_registries", every="quick", title="Package registry settings")
def package_registries(ctx):
    out = []
    why = "This decides which server packages come from or go to. A registry you did not choose can serve altered packages."
    for shown, tool, reader in REGISTRY_FILES:
        cur, where = {}, {}
        try:
            for name, value, n in reader(_text(ctx.path(shown)) or ""):
                cur.setdefault(name, []).append(mask_credentials(value))
                where.setdefault(name, "%s line %d" % (shown, n))
        except Blind as e:
            ctx.blind_part(shown, str(e))
            continue
        d = ctx.diff("registries", cur, part=shown)
        for name in d.added + d.returned:
            out.append(Finding("set:%s:%s:%s" % (shown, name, util.sha(cur[name])[:8]), "high",
                               "A package registry setting was added for %s: %s" % (tool, name), why,
                               evidence=[("Setting", name), ("Now", " | ".join(cur[name])), ("Set in", where[name])]))
        for name, old_text, new_text in d.changed:
            out.append(Finding("set:%s:%s:%s" % (shown, name, util.sha(new_text)[:8]), "high",
                               "A package registry setting changed for %s: %s" % (tool, name), why,
                               evidence=[("Setting", name), ("Now", " | ".join(cur[name])),
                                         ("Before", " | ".join(json.loads(old_text))), ("Set in", where[name])]))
        for name in d.removed:
            out.append(Finding("gone:%s:%s" % (shown, name), "note",
                               "A package registry setting was removed for %s: %s" % (tool, name),
                               "The tool is back on its default registry for this setting."))
    return out
