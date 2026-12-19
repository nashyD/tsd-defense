"""Repos that carry config which runs by itself.

A cloned repo can start code with no further step from you: a task that runs
when its folder opens in an editor, an agent hook, a project MCP server, or an
instruction file that tells an agent to pipe a download into a shell.

Each repo under the scan roots gets a baseline of those items only, never of
its other files, so an ordinary pull raises nothing. A repo that first appears
with any of them is reported once. After that only a change to them counts.
"""
import json
import os

from checks import agent_tooling as agent
from checks import secrets as scan
from checks import stealer
from lib import util
from lib.registry import Finding, check
from lib.util import Blind

MAX_TEXT = 1024 * 1024
MCP_FILES = (".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json")
INSTRUCTION_FILES = ("CLAUDE.md", "AGENTS.md", ".cursorrules")
KINDS = {"task": "Folder-open task", "setting": "Agent setting", "mcp": "MCP server",
         "shell": "Download-to-shell line", "hidden": "Hidden characters"}


def _digest(value):
    return util.sha(json.dumps(value, sort_keys=True, default=str))[:10]


def folder_open_tasks(doc):
    """[(label, program, digest)] for tasks an editor starts when the folder
    opens. A task that depends on others is fingerprinted with the whole
    list, because those run too."""
    tasks = doc.get("tasks")
    if tasks is None:
        return []
    util.expect(isinstance(tasks, list), "tasks.json has changed shape")
    out = []
    for n, task in enumerate(tasks):
        if not isinstance(task, dict):
            continue
        options = task.get("runOptions")
        if not (isinstance(options, dict) and str(options.get("runOn", "")).lower() == "folderopen"):
            continue
        command = task.get("command")
        for system in ("osx", "linux", "windows"):
            if not command and isinstance(task.get(system), dict):
                command = task[system].get("command")
        if isinstance(command, dict):
            command = command.get("value")
        program = agent.program_of(command) if isinstance(command, (str, list)) and command else "(other tasks)"
        label = str(task.get("label") or task.get("script") or "task %d" % (n + 1))
        out.append((label, program, _digest(tasks if task.get("dependsOn") else task)))
    return out


def autorun_items(ctx, repo):
    """{item: where it sits} for everything in a repo that can run by itself.
    Each item's name holds a digest of what it runs, so a changed command is
    a new item and the old one goes away."""
    items = {}

    def doc_at(rel):
        return agent.load_json(os.path.join(repo, rel))

    doc = doc_at(".vscode/tasks.json")
    for label, program, digest in folder_open_tasks(doc or {}):
        items["task .vscode/tasks.json: %s [%s] #%s" % (label, program, digest)] = ""

    for name in ctx.listdir(os.path.join(repo, ".claude")):
        if not (name.startswith("settings") and name.endswith(".json")):
            continue
        doc = doc_at(".claude/" + name) or {}
        for path, shape, value in agent.command_settings(doc):
            items["setting .claude/%s: %s [%s] #%s" % (name, shape, agent.program_of(value), _digest(value))] = path

    for rel in MCP_FILES:
        doc = doc_at(rel)
        if doc is None:
            continue
        for key, (name, _, raw) in sorted(agent.servers_in(doc, rel).items()):
            s = agent.describe_server(raw)
            what = ("%s %s" % (s["runner"], s["package"]) if s["package"] else os.path.basename(s["command"])) or s["host"] or "?"
            items["mcp %s: %s [%s] #%s" % (rel, name, what, _digest([s["command"], s["args"], s["url"], s["helpers"]]))] = ""

    texts = list(INSTRUCTION_FILES)
    texts += [".cursor/rules/" + n for n in ctx.listdir(os.path.join(repo, ".cursor", "rules")) if not n.startswith(".")]
    for rel in texts:
        data = agent.read_bytes(os.path.join(repo, rel), MAX_TEXT, cut=True)
        if data is None or b"\0" in data[:4096]:
            continue
        text = data.decode("utf-8", "replace")
        for cls, nums in agent.hidden_in(text).items():
            items["hidden %s: %s" % (rel, cls)] = agent.line_list(nums)
        for number, line in enumerate(text.splitlines(), 1):
            if stealer.PIPED_ANY.search(line[:stealer.LONG_LINE]):
                items["shell %s #%s" % (rel, util.sha(" ".join(line.split()))[:10])] = "line %d" % number
    return items


def _lines(shown, keys, items=None):
    """Evidence lines for a set of items. The digest is left off."""
    out = [("Repo", shown)]
    for key in sorted(keys)[:16]:
        kind, _, rest = key.partition(" ")
        text = rest.split(" #", 1)[0]
        where = (items or {}).get(key)
        out.append((KINDS.get(kind, kind), "%s (%s)" % (text, where) if where else text))
    if len(keys) > 16:
        out.append(("And", "%d more" % (len(keys) - 16)))
    return out


def _count(n):
    return "1 thing" if n == 1 else "%d things" % n


@check("repos.autorun", every="daily", tier="git", title="Repos that carry auto-run config")
def autorun(ctx):
    if not ctx.opt("secrets", "roots", []):
        return []
    repos, walked = scan.find_repos(ctx)
    # Everything under a root seen for the first time is recorded silently:
    # those repos were here before the watcher was.
    settled = set(ctx.get("roots", []))
    out = []
    for root, repo, shown in repos:
        try:
            items = autorun_items(ctx, repo)
        except Blind as e:
            ctx.blind_part(shown, str(e))
            continue
        name = os.path.basename(shown.rstrip("/")) or shown
        d = ctx.diff("items", items, part=shown)
        if d.first:
            if root in settled and items:
                out.append(Finding("repo:%s" % shown, "high", "A repo arrived with auto-run config: %s" % name,
                                   "It holds %s that can run by itself when the folder is opened in an editor or an agent."
                                   % _count(len(items)), evidence=_lines(shown, items, items)))
            continue
        if d.added:
            out.append(Finding("add:%s:%s" % (shown, util.sha(*d.added)[:10]), "high",
                               "New auto-run command in a repo: %s" % name,
                               "A pull, a branch switch or an edit added %s that can run by itself." % _count(len(d.added)),
                               evidence=_lines(shown, d.added, items)))
        gone = [(d.returned, "back", "Auto-run config is back in a repo: %s"),
                (d.removed, "gone", "Auto-run config was removed from a repo: %s")]
        for keys, word, title in gone:
            if keys:
                out.append(Finding("%s:%s:%s" % (word, shown, util.sha(*keys)[:10]), "note", title % name,
                                   evidence=_lines(shown, keys, items)))
    ctx.put("roots", sorted(settled | set(walked)))
    return out
