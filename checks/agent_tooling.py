"""What AI coding agents on this Mac are set up to run.

Three checks live here:

  agent.mcp       MCP servers named in agent config files
  agent.settings  every setting that runs a command, the permission mode, and
                  the editor switch that lets tasks start when a folder opens
  agent.files     hidden characters in instruction and skill files, and new
                  skills, plugins, commands and agents

Arguments, URLs, env values and header values can all carry tokens. They are
hashed for the fingerprint and never stored or shown. A finding names the
program, the package, the host and the variable names.

Instruction files are edited by agents every day, so their content is never
baselined. Only characters a person cannot see are reported.
"""
import json
import os
import re
import shlex
import unicodedata

from lib import evidence, util
from lib.registry import Finding, check, section
from lib.util import Blind

section("agent", {
    "config_files": ["~/Library/Application Support/Claude/claude_desktop_config.json", "~/.cursor/mcp.json"],
    "editor_settings": ["~/Library/Application Support/Code/User/settings.json",
                        "~/Library/Application Support/Code - Insiders/User/settings.json",
                        "~/Library/Application Support/Cursor/User/settings.json",
                        "~/Library/Application Support/VSCodium/User/settings.json",
                        "~/Library/Application Support/Windsurf/User/settings.json"],
    "instruction_paths": ["~/.claude/CLAUDE.md", "~/.claude/skills", "~/.claude/commands", "~/.claude/agents",
                          "~/.codex/AGENTS.md", "~/.cursor/rules"],
    "plugin_folders": ["~/.claude/plugins"],
})

OWN_FILES = ("~/.claude.json", "~/.claude/settings.json")
MAX_JSON = 32 * 1024 * 1024
MAX_TEXT = 1024 * 1024
MAX_FILES = 5000
MAX_DEPTH = 6
SKIP_DIRS = frozenset(("node_modules", ".git", ".venv", "venv", "__pycache__", "dist", "build"))
TEXT_EXT = frozenset((".md", ".mdc", ".markdown", ".txt", ""))


# ---------------------------------------------------------------- files

def read_bytes(path, limit, cut=False):
    """File bytes, or None when there is no such file. A file that cannot be
    read is blind, and so is one over the limit unless `cut` asks for its
    first part only."""
    name = os.path.basename(str(path))
    try:
        with open(str(path), "rb") as f:
            data = f.read(limit + 1)
    except (FileNotFoundError, NotADirectoryError, IsADirectoryError):
        return None
    except OSError as e:
        raise Blind("cannot read %s (%s)" % (name, type(e).__name__))
    if len(data) > limit:
        if not cut:
            raise Blind("%s is larger than %d MB" % (name, limit // (1024 * 1024)))
        data = data[:limit]
    return data


def strip_jsonc(text):
    """Remove // and /* */ comments and trailing commas. Strings are copied
    through untouched, so a URL inside one keeps its slashes."""
    out, i, n = [], 0, len(text)

    def skip(j):
        while j < n:
            if text[j] in " \t\r\n":
                j += 1
            elif text.startswith("//", j):
                k = text.find("\n", j)
                j = n if k < 0 else k
            elif text.startswith("/*", j):
                k = text.find("*/", j + 2)
                j = n if k < 0 else k + 2
            else:
                break
        return j

    while i < n:
        ch = text[i]
        if ch == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
        elif text.startswith("//", i) or text.startswith("/*", i):
            out.append(" ")
            i = skip(i)
        elif ch == ",":
            j = skip(i + 1)
            if j >= n or text[j] not in "}]":
                out.append(ch)
            i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def load_json(path):
    """A JSON object from a settings file. Editors allow comments and trailing
    commas, so those are tolerated. None when the file is absent, an empty
    object when it is blank, blind when it cannot be parsed."""
    data = read_bytes(path, MAX_JSON)
    if data is None:
        return None
    name = os.path.basename(str(path))
    text = data.decode("utf-8", "replace").lstrip("\ufeff")
    if not text.strip():
        return {}
    try:
        doc = json.loads(text)
    except ValueError:
        try:
            doc = json.loads(strip_jsonc(text))
        except ValueError:
            raise Blind("cannot parse %s" % name)
    util.expect(isinstance(doc, dict), "%s is not a JSON object" % name)
    return doc


def _doc(ctx, spec):
    """One config file, parsed once per run. A missing file is an empty answer."""
    key = ("agent-json", spec)
    if key not in ctx.cache:
        try:
            ctx.cache[key] = load_json(ctx.path(spec)) or {}
        except Blind as e:
            ctx.cache[key] = e
    if isinstance(ctx.cache[key], Blind):
        raise ctx.cache[key]
    return ctx.cache[key]


def _config_files(ctx):
    extra = [str(p) for p in ctx.opt("agent", "config_files", [])]
    return list(OWN_FILES) + [p for p in extra if p not in OWN_FILES]


def _plural(n, word):
    return "%d %s%s" % (n, word, "" if n == 1 else "s")


def line_list(nums, limit=12):
    nums = sorted(set(nums))
    text = ", ".join(str(n) for n in nums[:limit])
    if len(nums) > limit:
        text += " and %d more" % (len(nums) - limit)
    return "%s %s" % ("line" if len(nums) == 1 else "lines", text)


# ---------------------------------------------------------------- MCP servers

_HOST = re.compile(r"^[a-z][a-z0-9+.-]*://(?:[^/@\s]*@)?(\[[0-9a-f:.]+\]|[^/:?#\s]+)", re.I)
_SPEC_OPTS = {"npm": ("-p", "--package"), "pypi": ("--from", "--spec")}
# Options that take a value, so the word after them is not the package.
_VALUE_OPTS = {"npm": ("--registry", "--cache", "--userconfig", "-c", "--call"),
               "pypi": ("-p", "--python", "--with", "--with-editable", "--with-requirements", "-i", "--index",
                        "--index-url", "--default-index", "--extra-index-url", "--pip-args")}


def host_of(url):
    """The host of a URL, without any credentials, path or query."""
    m = _HOST.match(str(url).strip())
    return m.group(1).lower() if m else ""


def _package_spec(rest, eco):
    first, i = "", 0
    while i < len(rest):
        a = rest[i]
        name, eq, val = a.partition("=")
        if name in _SPEC_OPTS[eco]:
            return val if eq else (rest[i + 1] if i + 1 < len(rest) else "")
        if a == "--":
            return first or (rest[i + 1] if i + 1 < len(rest) else "")
        if a.startswith("-"):
            if not eq and name in _VALUE_OPTS[eco]:
                i += 1
        elif not first:
            first = a
        i += 1
    return first


def _split_spec(spec, eco):
    """(name to show, pinned) for a package spec. pinned is None for a local
    path, which is not fetched at launch."""
    if not spec or spec[0] in "./~":
        return "", None
    if "://" in spec or spec.startswith(("git+", "github:")):
        host = host_of(spec.split("+", 1)[-1])
        return "a package from %s" % (host or "a URL"), bool(re.search(r"[@#][0-9a-f]{7,40}$", spec))
    if eco == "npm":
        at = spec.rfind("@")
        name, version = (spec[:at], spec[at + 1:]) if at > 0 else (spec, "")
        pinned = bool(re.match(r"^\d+\.\d+\.\d+", version))
    else:
        m = re.match(r"^([A-Za-z0-9._-]+)(\[[^\]]*\])?(.*)$", spec)
        name, tail = (m.group(1), m.group(3)) if m else ("", "")
        pinned = bool(re.match(r"^(==|@)\s*\d", tail))
    if not re.match(r"^[@A-Za-z0-9._/-]{1,120}$", name):
        name = "(unreadable name)"
    return name, pinned


def package_of(command, args):
    """(runner, package, pinned) when a server starts from a package that is
    fetched at launch, else ("", "", None). pinned is False when no exact
    version is named, so the code can change with no change to the config."""
    base = os.path.basename(command).lower()
    rest, eco = None, ""
    if base in ("npx", "bunx", "pnpx"):
        rest, eco = args, "npm"
    elif base in ("npm", "pnpm", "yarn", "bun") and args[:1] and args[0] in ("exec", "x", "dlx"):
        rest, eco = args[1:], "npm"
    elif base == "uvx":
        rest, eco = args, "pypi"
    elif base == "uv" and args[:2] == ["tool", "run"]:
        rest, eco = args[2:], "pypi"
    elif base == "pipx" and args[:1] == ["run"]:
        rest, eco = args[1:], "pypi"
    if rest is None:
        return "", "", None
    name, pinned = _split_spec(_package_spec(rest, eco), eco)
    if not name:
        return "", "", None
    return " ".join([base] + args[:len(args) - len(rest)]), name, pinned


def describe_server(raw):
    """The parts of an MCP server entry that matter, as a plain dict.
    Arguments, the URL and helper commands are kept as hashes only."""
    item = {"command": "", "args": "", "runner": "", "package": "", "pinned": None, "host": "", "url": "",
            "env": [], "headers": [], "helpers": {}, "type": "unparsed"}
    if not isinstance(raw, dict):
        return item
    command, args = raw.get("command") or "", raw.get("args") or []
    if not isinstance(args, list):
        args = [args]
    if isinstance(command, list):
        command, args = (command[0] if command else ""), list(command[1:]) + args
    command, args = str(command).strip(), [str(a) for a in args]
    url = ""
    for k in ("url", "serverUrl", "httpUrl"):
        if isinstance(raw.get(k), str) and raw[k].strip():
            url = raw[k].strip()
            break
    runner, package, pinned = package_of(command, args)
    item.update(command=command, args=util.sha(json.dumps(args)) if args else "", runner=runner, package=package,
                pinned=pinned, host=host_of(url), url=util.sha(url) if url else "", type=str(raw.get("type") or ""))
    for field in ("env", "headers"):
        if isinstance(raw.get(field), dict):
            item[field] = sorted(str(k) for k in raw[field])
    item["helpers"] = dict((str(k), util.sha(json.dumps(v, sort_keys=True, default=str)))
                           for k, v in raw.items() if k != "command" and v and runs_command(k))
    return item


def servers_in(doc, file_name=""):
    """{key: (name, project, raw entry)} for the servers a config file names,
    at the top level and under each project."""
    out = {}

    def take(table, project):
        if table is None:
            return
        util.expect(isinstance(table, dict), "the MCP server list is not an object")
        for name, raw in table.items():
            name = str(name)
            out["%s @ %s" % (name, project) if project else name] = (name, project, raw)

    table = doc.get("mcpServers")
    if table is None and os.path.basename(file_name) == "mcp.json":
        table = doc.get("servers")
    take(table, "")
    projects = doc.get("projects")
    if isinstance(projects, dict):
        for path, proj in projects.items():
            if isinstance(proj, dict):
                take(proj.get("mcpServers"), str(path))
    return out


def _starts(item):
    """What a server runs, in a few words that are safe to show."""
    if item["package"]:
        return "%s %s" % (item["runner"], item["package"])
    if item["command"]:
        return os.path.basename(item["command"]) or item["command"]
    return item["host"] or "nothing readable"


def _server_lines(ctx, spec, name, project, item):
    lines, group = [("Server", name), ("Config file", spec)], {}
    if project:
        lines.append(("Project", project))
    command = item["command"]
    if command:
        if os.path.isabs(command) and os.path.exists(str(ctx.path(command))):
            _, program, group = evidence.program(ctx, command, "MCP server")
            lines += program
        else:
            lines.append(("Command", command))
        if item["package"]:
            pin = "" if item["pinned"] else ", no version pinned, so the code can change by itself"
            lines.append(("Package", item["package"] + pin))
        elif item["args"]:
            lines.append(("Arguments", "present, not shown"))
    if item["host"] or item["url"]:
        lines.append(("Address", item["host"] or "present, not shown"))
    if item["env"]:
        lines.append(("Env names", ", ".join(item["env"])))
    if item["headers"]:
        lines.append(("Header names", ", ".join(item["headers"])))
    if item["helpers"]:
        lines.append(("Helper commands", ", ".join(sorted(item["helpers"]))))
    return lines, group


def _where(name, project):
    return "%s (project %s)" % (name, os.path.basename(project.rstrip("/")) or project) if project else name


@check("agent.mcp", every="quick", tier="mac", title="MCP servers for AI agents")
def mcp(ctx):
    out, loose = [], {}
    for spec in _config_files(ctx):
        try:
            found = servers_in(_doc(ctx, spec), spec)
        except Blind as e:
            ctx.blind_part(spec, str(e))
            continue
        cur = dict((key, describe_server(raw)) for key, (_, _, raw) in found.items())
        for key, item in cur.items():
            if item["package"] and item["pinned"] is False:
                loose[_where(*found[key][:2])] = _starts(item)
        d = ctx.diff("servers", cur, part=spec)

        def pack(key):
            return _server_lines(ctx, spec, found[key][0], found[key][1], cur[key])

        for key in d.added:
            lines, group = pack(key)
            out.append(Finding("new:%s:%s" % (spec, key), "high", "New MCP server: %s" % _where(*found[key][:2]),
                               "Agents on this Mac can now start %s." % _starts(cur[key]), evidence=lines, group=group))
        for key, old_text, new_text in d.changed:
            old, item = json.loads(old_text), cur[key]
            fkey = "chg:%s:%s:%s" % (spec, key, util.sha(new_text)[:10])
            label = _where(*found[key][:2])
            moved = [word for word, field in (("command", "command"), ("arguments", "args"), ("address", "url"),
                                              ("helper command", "helpers")) if old.get(field) != item[field]]
            lines, group = pack(key)
            if moved:
                before = old.get("package") or old.get("command") or old.get("host") or "(nothing)"
                lines.insert(2, ("Before", before))
                out.append(Finding(fkey, "high", "An MCP server now runs something else: %s" % label,
                                   "Changed: %s. It now starts %s." % (", ".join(moved), _starts(item)),
                                   evidence=lines, group=group))
            else:
                out.append(Finding(fkey, "note", "Settings changed on an MCP server: %s" % label, evidence=lines))
        for key in d.returned:
            out.append(Finding("back:%s:%s" % (spec, key), "note", "An MCP server is back: %s" % _where(*found[key][:2]),
                               evidence=pack(key)[0]))
        for key in d.removed:
            out.append(Finding("gone:%s:%s" % (spec, key), "note", "An MCP server was removed: %s" % key,
                               evidence=[("Config file", spec)]))
        if d.mass_drop:
            out.append(Finding("drop:%s" % spec, "high", "%d of %d MCP servers vanished at once" % d.mass_drop,
                               "Removals are confirmed on the next run. If this is still listed then, open the file.",
                               evidence=[("Config file", spec)]))
    if loose:
        names = sorted(loose)
        count = "1 MCP server starts" if len(names) == 1 else "%d MCP servers start" % len(names)
        out.append(Finding("unpinned", "note", "%s from a package with no pinned version" % count,
                           "The newest release is fetched at each start, so the code can change with no change on this Mac.",
                           kind="condition", evidence=[(n, loose[n]) for n in names[:18]]))
    return out


# ---------------------------------------------------------------- settings that run commands

_WORDS = ("helper", "command", "script", "exec")
# Words that hold one of the above by accident of spelling.
_NOT_COMMANDS = frozenset(("description", "subscription", "transcript", "typescript", "javascript", "manuscript",
                           "execution", "executed"))
_KNOWN_COMMANDS = frozenset(("awsauthrefresh", "awscredentialexport"))
_NAME_PARTS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
_SCRIPT_FILE = re.compile(r"^[~$./\w{}-]*[\w-]+\.(py|sh|bash|zsh|js|mjs|cjs|ts|rb|pl|php|scpt|applescript|swift|jar)$")
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_MODE_KEYS = frozenset(("defaultmode", "permissionmode", "approvalmode", "approvalpolicy"))
REMOVAL_QUIET = 6 * 3600


def runs_command(key):
    """True when a setting's name says it runs something: apiKeyHelper,
    command, postCreateScript, execPath. Names are split into words first, so
    `dialogDescription` is not mistaken for a script."""
    key = str(key)
    if key.lower() in _KNOWN_COMMANDS:
        return True
    for part in _NAME_PARTS.findall(key):
        part = part.lower()
        if part in _NOT_COMMANDS or part.rstrip("s") in _NOT_COMMANDS:
            continue
        if any(word in part for word in _WORDS):
            return True
    return False


def _is_command(value):
    if isinstance(value, str):
        return bool(value.strip())
    return isinstance(value, list) and bool(value) and all(isinstance(v, str) for v in value)


def command_settings(doc):
    """[(key path, the same path with list positions blanked, value)] for
    every setting that runs a command. MCP server entries are skipped because
    agent.mcp fingerprints them, and so are caches of remote data."""
    out = []

    def walk(node, path, shape, depth):
        if depth > 14:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                k = str(k)
                if k == "mcpServers" or (not path and k.startswith("cached")):
                    continue
                if runs_command(k) and _is_command(v):
                    out.append(("/".join(path + [k]), "/".join(shape + [k]), v))
                walk(v, path + [k], shape + [k], depth + 1)
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, path + [str(i)], shape + ["*"], depth + 1)

    walk(doc, [], [], 0)
    return out


def program_of(value):
    """The program a command setting starts, by name only. Arguments are
    never shown, except the file name of a script handed to an interpreter."""
    if isinstance(value, list):
        words = [str(v) for v in value]
    else:
        try:
            words = shlex.split(value)
        except ValueError:
            words = value.split()
    while words and (_ASSIGNMENT.match(words[0]) or os.path.basename(words[0]) == "env"):
        words = words[1:]
    if not words:
        return "(nothing readable)"
    name = os.path.basename(words[0].rstrip("/")) or words[0]
    if evidence.is_interpreter(words[0]):
        for w in words[1:]:
            if _SCRIPT_FILE.match(w):
                return "%s %s" % (name, os.path.basename(w))
    return name[:80]


def _flat(text):
    return re.sub(r"[^a-z]", "", str(text).lower())


def permission_mode(doc):
    """The mode an agent starts in, as its settings file words it."""
    for table in [doc] + [v for v in doc.values() if isinstance(v, dict)]:
        for k, v in table.items():
            if _flat(k) in _MODE_KEYS and isinstance(v, str):
                return v.strip()
    return ""


def prompt_risk(mode):
    """(severity, what it means) for a mode that skips permission prompts,
    or None for a mode that still asks or refuses."""
    flat = _flat(mode)
    if "bypass" in flat or "skip" in flat or flat in ("yolo", "never", "fullauto"):
        return "high", "commands and edits run with no permission prompt"
    if flat == "auto":
        return "high", "a model decides what may run, in place of a prompt"
    if flat in ("acceptedits", "autoedit"):
        return "note", "file edits no longer ask first"
    return None


def _command_key(shape, value):
    return "%s [%s] #%s" % (shape, program_of(value), util.sha(json.dumps(value, sort_keys=True))[:10])


def _editor_name(spec):
    parts = str(spec).split("/")
    return parts[-3] if len(parts) >= 3 and parts[-2] == "User" else os.path.basename(str(spec))


@check("agent.settings", every="quick", tier="mac", title="Agent and editor settings that run commands")
def settings(ctx):
    out = []
    recent = ctx.get("recent", {})
    for spec in _config_files(ctx):
        try:
            doc = _doc(ctx, spec)
        except Blind as e:
            ctx.blind_part(spec, str(e))
            continue
        cur, where = {}, {}
        for path, shape, value in command_settings(doc):
            key = _command_key(shape, value)
            cur[key] = ""
            where.setdefault(key, (path, shape, program_of(value)))
        # Entries are keyed by where they sit and what they hold, without list
        # positions, so reordering a list of hooks is not a change.
        d = ctx.diff("commands", cur, part=spec)
        for key in d.added:
            path, shape, program = where[key]
            recent["%s|%s" % (spec, shape)] = ctx.now
            out.append(Finding("cmd:%s:%s" % (spec, util.sha(key)), "high",
                               "A setting that runs a command is new or changed: %s" % shape,
                               "An agent on this Mac will now run %s by itself." % program,
                               evidence=[("Settings file", spec), ("Key path", path), ("Program", program)]))
        for key in d.returned:
            # The key holds the value's hash, so this is the same command as before.
            path, shape, program = where[key]
            out.append(Finding("cmdback:%s:%s" % (spec, util.sha(key)), "note",
                               "A setting that runs a command is back: %s" % shape,
                               evidence=[("Settings file", spec), ("Key path", path), ("Program", program)]))
        for key in d.removed:
            shape = key.split(" [", 1)[0]
            if ctx.now - recent.get("%s|%s" % (spec, shape), 0) < REMOVAL_QUIET:
                continue  # the other half of a change that was already reported
            out.append(Finding("cmdgone:%s:%s" % (spec, util.sha(key)), "note",
                               "A setting that ran a command was removed: %s" % shape,
                               "If it was a guard you rely on, put it back.",
                               evidence=[("Settings file", spec), ("Was", key.split(" #", 1)[0])]))
        if d.mass_drop:
            out.append(Finding("cmddrop:%s" % spec, "high",
                               "%d of %d settings that run commands vanished at once" % d.mass_drop,
                               "Guard hooks may have been switched off. Removals are confirmed on the next run.",
                               evidence=[("Settings file", spec)]))
        mode = permission_mode(doc)
        dm = ctx.diff("mode", {"mode": _flat(mode)}, part=spec)
        for _, old, new in dm.changed:
            risk = prompt_risk(new)
            if risk:
                out.append(Finding("mode:%s:%s" % (spec, util.sha(new)[:8]), risk[0],
                                   "An agent now starts in a mode that skips permission prompts: %s" % mode,
                                   "In this mode %s." % risk[1],
                                   evidence=[("Settings file", spec), ("Mode", mode), ("Before", old or "(not set)")],
                                   advice="If you did not choose this mode, change it back and check your hooks and MCP servers."))
    ctx.put("recent", dict((k, t) for k, t in recent.items() if ctx.now - t < 86400))
    for spec in ctx.opt("agent", "editor_settings", []):
        try:
            doc = _doc(ctx, spec)
        except Blind as e:
            ctx.blind_part(spec, str(e))
            continue
        value = doc.get("task.allowAutomaticTasks")
        if value is None and isinstance(doc.get("task"), dict):
            value = doc["task"].get("allowAutomaticTasks")
        if isinstance(value, str) and value.strip().lower() == "on":
            out.append(Finding("autotasks:%s" % spec, "high",
                               "%s lets tasks start by themselves when a folder opens" % _editor_name(spec),
                               "A cloned repo can carry a task that runs the moment you open and trust its folder.",
                               kind="condition",
                               evidence=[("Settings file", spec), ("Setting", "task.allowAutomaticTasks is on")],
                               advice="Set task.allowAutomaticTasks to off unless you rely on tasks that start on folder open."))
    return out


# ---------------------------------------------------------------- hidden characters and new add-ons

HIDDEN = re.compile("[\u200b-\u200d\u2060-\u2064\ufeff\u180e\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")
# A flag for England, Scotland or Wales is a black flag followed by tag
# characters. That one use of the tag block is ordinary.
_FLAG = re.compile("\U0001f3f4[\U000e0020-\U000e007e]{1,7}\U000e007f")


def hidden_class(ch):
    cp = ord(ch)
    if 0xE0000 <= cp <= 0xE007F:
        return "Unicode tag block"
    if 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069:
        return "bidirectional control"
    return "zero-width"


def _joins(text, i):
    """A joiner between two emoji or two letters of a script that uses them
    is ordinary writing. One next to plain ASCII is not."""
    if i == 0 or i + 1 >= len(text):
        return False
    for ch in (text[i - 1], text[i + 1]):
        if ord(ch) < 0x80 or unicodedata.category(ch)[0] not in "LMS":
            return False
    return True


def hidden_in(text):
    """{class of hidden character: [line numbers]}. The text itself is never
    returned."""
    if not HIDDEN.search(text):
        return {}
    flags = [m.span() for m in _FLAG.finditer(text)]
    out, line, pos = {}, 1, 0
    for m in HIDDEN.finditer(text):
        i, ch = m.start(), m.group()
        if ch == "\ufeff" and i == 0:
            continue
        if ch in "\u200c\u200d" and _joins(text, i):
            continue
        if any(a <= i < b for a, b in flags):
            continue
        line += text.count("\n", pos, i)
        pos = i
        nums = out.setdefault(hidden_class(ch), [])
        if not nums or nums[-1] != line:
            nums.append(line)
    return out


def _text_files(base):
    """(text-like files under a folder, folders that could not be listed,
    whether the file cap was hit)."""
    files, bad, seen = [], [], set()

    def walk(folder, depth):
        real = os.path.realpath(folder)
        if real in seen or depth > MAX_DEPTH or len(files) >= MAX_FILES:
            return
        seen.add(real)
        try:
            names = sorted(os.listdir(folder))
        except OSError:
            bad.append(folder)
            return
        for name in names:
            full = os.path.join(folder, name)
            if os.path.isdir(full):
                if name not in SKIP_DIRS:
                    walk(full, depth + 1)
            elif os.path.splitext(name)[1].lower() in TEXT_EXT and len(files) < MAX_FILES:
                files.append(full)

    walk(str(base), 0)
    return files, len(bad), len(files) >= MAX_FILES


def _scan_hidden(ctx, spec):
    """Findings for one configured file or folder."""
    base = ctx.path(spec)
    if os.path.isdir(str(base)):
        files, bad, capped = _text_files(base)
    else:
        files, bad, capped = [str(base)], 0, False
    out, unread = [], 0
    for full in files:
        try:
            data = read_bytes(full, MAX_TEXT, cut=True)
        except Blind:
            unread += 1
            continue
        if data is None or b"\0" in data[:4096]:
            continue
        found = hidden_in(data.decode("utf-8", "replace"))
        if not found:
            continue
        shown = str(spec).rstrip("/") + full[len(str(base)):]
        tail = "/".join(shown.split("/")[-2:])
        out.append(Finding("hidden:%s" % shown, "high", "Hidden characters in an agent instruction file: %s" % tail,
                           "An agent reads characters a person cannot see. They can carry instructions you never approved.",
                           kind="condition",
                           evidence=[("File", shown)] + [(cls.capitalize(), line_list(nums)) for cls, nums in sorted(found.items())]))
    problems = []
    if bad:
        problems.append("%s could not be listed" % _plural(bad, "folder"))
    if unread:
        problems.append("%s could not be read" % _plural(unread, "file"))
    if capped:
        problems.append("more than %d files, the rest were not read" % MAX_FILES)
    if problems:
        ctx.blind_part(spec, "; ".join(problems))
    return out


def _installed_plugins(ctx, folder):
    """Plugin ids from the list Claude Code keeps. No list is an empty answer."""
    doc = load_json(ctx.path(folder) / "installed_plugins.json")
    if doc is None:
        return []
    plugins = doc.get("plugins")
    util.expect(isinstance(plugins, dict), "the installed plugin list has changed shape")
    return sorted(str(k) for k in plugins)


@check("agent.files", every="hourly", tier="mac", title="Agent instruction and skill files")
def files(ctx):
    out, fresh = [], {}
    paths = [str(p) for p in ctx.opt("agent", "instruction_paths", [])]
    plugin_folders = [str(p) for p in ctx.opt("agent", "plugin_folders", [])]
    for spec in paths:
        out += _scan_hidden(ctx, spec)
    listings = []
    for spec in paths + [p for p in plugin_folders if p not in paths]:
        base = ctx.path(spec)
        if os.path.isfile(str(base)):
            continue
        listings.append((spec, spec, lambda base=base: [n for n in ctx.listdir(base) if not n.startswith(".")]))
        if spec in plugin_folders:
            listings.append((spec, spec + " (installed)", lambda spec=spec: _installed_plugins(ctx, spec)))
    for spec, part, read in listings:
        try:
            names = read()
        except Blind as e:
            ctx.blind_part(part, str(e))
            continue
        d = ctx.diff("entries", names, part=part)
        kind = os.path.basename(spec.rstrip("/")) or spec
        for name in d.added + d.returned:
            fresh.setdefault(kind, []).append(name)
    if fresh:
        total = sum(len(v) for v in fresh.values())
        parts = ["%s: %s" % (kind, ", ".join(sorted(names)[:12])) for kind, names in sorted(fresh.items())]
        out.append(Finding("new:%s" % util.sha(*sorted("%s/%s" % (k, n) for k, names in fresh.items() for n in names))[:12],
                           "note", "%s for your agents" % _plural(total, "new add-on"), "; ".join(parts) + ".",
                           evidence=[(kind, ", ".join(sorted(names))) for kind, names in sorted(fresh.items())]))
    return out
