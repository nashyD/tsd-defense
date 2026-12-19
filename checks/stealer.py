"""Traces left by "paste this into Terminal" lures and file stealers.

Three small things, all cheap enough to look at on every run:

  - New shell history lines that match a narrow set of patterns. Only lines
    added since the last run are read, and a finding names the pattern and the
    line number, never the line.
  - Files that known stealers use to stage a stolen password.
  - An unsigned program at the top of a temp folder that is still there on
    the next run. A build tool's short-lived file is gone by then.

The history patterns are narrow on purpose. A plain "download piped to a
shell" rule matched ordinary installer lines in testing, so a download only
counts here when it comes from a raw IP address or over plain http.
"""
import hashlib
import os
import re
import stat
import time

from lib import evidence
from lib.registry import Finding, check, section
from lib.util import Blind

section("shell", {"history_files": ["~/.zsh_history", "~/.bash_history"]})
section("stealer", {"staging_files": ["~/.pass", "/tmp/.pass"], "temp_folders": ["/tmp"]})

MAX_HISTORY = 64 * 1024 * 1024
TAIL = 3            # lines remembered to find our place after the shell rewrites its history
LONG_LINE = 8000

# ---------------------------------------------------------------- patterns

_SHELL = r"(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+)?(?:/(?:usr/)?(?:local/)?bin/|/opt/homebrew/bin/)?(?:ba|z|da|k|fi)?sh\b"
_GET = r"\b(?:curl|wget)\b"
_END = r"(?=[:/\s'\"|;)]|$)"
_LOOPBACK = r"(?:localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|0\.0\.0\.0|\[::1\])" + _END
_IP4 = r"\d{1,3}(?:\.\d{1,3}){3}"
_REST = r"[^\s'\"|;)<>]*"
# A raw IP address, or any plain http address. An address with no scheme
# counts only when it has a path, so an option value such as a DNS server or
# a proxy is not mistaken for the download. This Mac talking to itself is
# left out.
URL_RISKY = (r"(?:https?://(?!%(lo)s)(?:[^\s/@'\"]*@)?(?:%(ip)s|\[[0-9A-Fa-f:.]+\])%(end)s%(rest)s"
             r"|http://(?!%(lo)s)%(rest)s"
             r"|(?<=\s)(?!127\.|0\.0\.0\.0)%(ip)s(?::\d+)?/%(rest)s)"
             % {"lo": _LOOPBACK, "ip": _IP4, "end": _END, "rest": _REST})
URL_ANY = r"(?:https?|ftp)://" + _REST
_DECODE = r"\bbase64\s+(?:-[dD]\b|--decode\b)"


def piped(url):
    """A download handed to a shell, for downloads whose address matches
    `url`: piped in, run through -c "$(...)", read with <(...), or eval'd."""
    get = _GET + r"[^|;&\n]*?" + url
    inner = r"\s*" + _GET + r"[^)`\n]*?" + url
    return re.compile("|".join((
        get + r"[^\n]*?\|\s*" + _SHELL,
        r"(?<![\w.-])" + _SHELL + r"\s+(?:-\w+\s+)*-c\s+[\"']?(?:\$\(|`)" + inner,
        r"(?<![\w.-])(?:" + _SHELL + r"|source|\.)\s+<\(" + inner,
        r"\beval\s+[\"']?(?:\$\(|`)" + inner,
    )), re.I)


PIPED_ANY = piped(URL_ANY)
PATTERNS = (
    ("a download piped to a shell from a raw IP address or over plain http", piped(URL_RISKY)),
    ("base64 text decoded into a shell", re.compile("|".join((
        _DECODE + r"[^|\n]*\|\s*" + _SHELL,
        r"(?:(?<![\w.-])" + _SHELL + r"\s+(?:-\w+\s+)*-c|\beval)\s+[\"']?(?:\$\(|`)[^)`\n]*" + _DECODE,
        r"(?<![\w.-])" + _SHELL + r"\s+<\([^)\n]*" + _DECODE,
    )), re.I)),
    ("a password check through dscl", re.compile(r"\bdscl\s+(?:\.|/Local/Default|/Search|localhost)\s+-?authonly\b", re.I)),
    ("a script runner fetching a download", re.compile("|".join((
        r"\bosascript\b[^\n]*\bdo\s+shell\s+script\b[^\n]*" + _GET,
        _GET + r"[^|;&\n]*\|\s*(?:sudo\s+)?osascript\b",
    )), re.I)),
)
_ZSH_STAMP = re.compile(r"^: (\d{9,11}):\d+;")


def match_line(text):
    """Names of the patterns a command line matches."""
    if len(text) > LONG_LINE:
        # A lure can hide its pipe behind a very long payload, so both ends are read.
        text = text[:LONG_LINE // 2] + " " + text[-LONG_LINE // 2:]
    return [name for name, rx in PATTERNS if rx.search(text)]


# ---------------------------------------------------------------- shell history

def read_file(path, limit=MAX_HISTORY):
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


def _mark(line):
    return hashlib.sha256(line).hexdigest()[:16]


def _resume(lines, seen):
    """Where to start reading. `seen` is what the last run stored: how many
    lines it had read and the marks of the last few. zsh rewrites its history
    file when it trims it, so the line count alone cannot be trusted."""
    if seen is None:
        return len(lines)  # first run: start from here, silently
    n, tail = int(seen.get("n", 0)), list(seen.get("tail", []))
    if not tail:
        return 0 if n == 0 else len(lines)
    k = len(tail)
    if n <= len(lines) and [_mark(x) for x in lines[max(0, n - k):n]] == tail:
        return n
    marks = [_mark(x) for x in lines]
    for end in range(len(marks), k - 1, -1):
        if marks[end - k:end] == tail:
            return end
    return len(lines)  # our place is gone; start again from the end


def commands(lines, start):
    """(line number, command text, time or 0) for each command from `start`
    on. A command continued over several lines is joined and numbered by its
    first line."""
    i = start
    while i < len(lines):
        first, parts = i, []
        while i < len(lines):
            text = lines[i].decode("utf-8", "replace")
            i += 1
            if text.endswith("\\") and i < len(lines):
                parts.append(text[:-1])
                continue
            parts.append(text)
            break
        text = " ".join(parts)
        m = _ZSH_STAMP.match(text)
        yield first + 1, (text[m.end():] if m else text), (int(m.group(1)) if m else 0)


def _history(ctx):
    out = []
    state = ctx.get("history", {})
    for spec in ctx.opt("shell", "history_files", []):
        spec = str(spec)
        try:
            data = read_file(ctx.path(spec))
        except Blind as e:
            ctx.blind_part(spec, str(e))
            continue
        if data is None:
            continue
        lines = data.split(b"\n")[:-1]  # a last line with no newline is still being written
        start = _resume(lines, state.get(spec))
        for number, text, when in commands(lines, start):
            for name in match_line(text):
                lines_ev = [("Pattern", name), ("File", spec), ("Line", str(number))]
                if when:
                    lines_ev.append(("Typed", time.strftime("%Y-%m-%d %H:%M", time.localtime(when))))
                key = "hist:%s:%s:%s" % (spec, name, _mark(text.encode("utf-8", "replace")))
                out.append(Finding(key, "high", "Shell history shows %s (%s line %d)" % (name, spec, number),
                                   "A command of this shape was run in a terminal on this Mac. The line itself is not copied here.",
                                   evidence=lines_ev))
        state[spec] = {"n": len(lines), "tail": [_mark(x) for x in lines[-TAIL:]]}
    ctx.put("history", state)
    return out


# ---------------------------------------------------------------- staging files

def _staging(ctx):
    out = []
    for spec in ctx.opt("stealer", "staging_files", []):
        spec = str(spec)
        path = ctx.path(spec)
        try:
            st = os.lstat(str(path))
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as e:
            ctx.blind_part(spec, "cannot look at %s (%s)" % (spec, type(e).__name__))
            continue
        out.append(Finding("staging:%s" % spec, "urgent", "A file that password stealers leave behind exists: %s" % spec,
                           "Known stealers save the login password they phished to this file before sending it out.",
                           kind="condition",
                           evidence=[("Path", spec), ("Size", "%d bytes" % st.st_size)] + evidence.file_facts(path)))
    return out


# ---------------------------------------------------------------- programs in temp folders

_MACHO = (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")
_FAT = (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")


def is_macho(head):
    """True when a file's first eight bytes are those of a Mac program."""
    if head[:4] in _MACHO:
        return True
    # A universal binary and a Java class file start with the same four
    # bytes. The next field counts slices in one and holds a version of 45
    # or more in the other.
    return head[:4] in _FAT and len(head) >= 8 and int.from_bytes(head[4:8], "big") < 45


def _temp_programs(ctx):
    out, unknown = [], 0
    before = ctx.get("temp", {})
    now = {}
    for spec in ctx.opt("stealer", "temp_folders", []):
        spec = str(spec)
        base = ctx.path(spec)
        try:
            names = ctx.listdir(base)
        except Blind as e:
            ctx.blind_part(spec, str(e))
            # Keep what was seen there, so a file is not "new" again after one bad run.
            now.update((k, v) for k, v in before.items() if k.startswith(spec + "/"))
            continue
        for name in names:
            full = os.path.join(str(base), name)
            try:
                st = os.lstat(full)
                if not stat.S_ISREG(st.st_mode) or st.st_size < 8:
                    continue
                with open(full, "rb") as f:
                    head = f.read(8)
            except OSError:
                continue  # gone already, or another account's private file
            if not is_macho(head):
                continue
            key, ident = "%s/%s" % (spec, name), "%d:%d" % (st.st_ino, st.st_size)
            was = before.get(key)
            if not was or was[0] != ident:
                now[key] = [ident, "seen"]
                continue
            verdict = was[1]
            if verdict != "signed":
                sig = evidence.signing(ctx, full)
                if not sig["known"]:
                    unknown += 1
                    now[key] = was
                    continue
                verdict = "signed" if sig["signed"] else "unsigned"
            now[key] = [ident, verdict]
            if verdict == "unsigned":
                _, lines, group = evidence.program(ctx, full, "program in a temp folder")
                out.append(Finding("temp:%s" % key, "high", "An unsigned program is sitting in %s: %s" % (spec, name),
                                   "It was there on two runs in a row, so it is not a build tool's short-lived file.",
                                   kind="condition", evidence=lines + evidence.file_facts(full), group=group))
    ctx.put("temp", now)
    if unknown:
        ctx.blind_part("signatures", "codesign did not answer for %d file%s" % (unknown, "" if unknown == 1 else "s"))
    return out


@check("mac.stealer", every="quick", tier="mac", title="Stealer traces")
def stealer(ctx):
    return _history(ctx) + _staging(ctx) + _temp_programs(ctx)
