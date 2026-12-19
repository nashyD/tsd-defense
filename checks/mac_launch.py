"""Launch agents and daemons: what starts by itself on this Mac.

Each item is fingerprinted by what it runs and who signed that program. The
schedule keys stay out of the fingerprint, because updaters rewrite their own
schedule and that is not news.
"""
import json
import os

from lib import evidence, util
from lib import LABEL
from lib.registry import Finding, check, section
from lib.util import Blind

section("mac", {"launch_ignore_labels": []})

FOLDERS = (("your agents", "~/Library/LaunchAgents", "launch agent"),
           ("system agents", "/Library/LaunchAgents", "launch agent"),
           ("system daemons", "/Library/LaunchDaemons", "launch daemon"))
SCHEDULE_KEYS = ("StartCalendarInterval", "StartInterval")
OWN_KEYS = ("Label", "Program", "ProgramArguments") + SCHEDULE_KEYS


def describe(plist):
    """The parts of a launch item that matter, as a plain dict."""
    if not isinstance(plist, dict):
        return {"label": "", "program": "", "args": "", "settings": "unparsed"}
    args = [str(a) for a in (plist.get("ProgramArguments") or [])]
    program = str(plist.get("Program") or (args[0] if args else ""))
    rest = dict((k, v) for k, v in plist.items() if k not in OWN_KEYS)
    return {"label": str(plist.get("Label", "")), "program": program, "args": " ".join(args)[:400],
            "settings": util.sha(json.dumps(rest, sort_keys=True, default=str))}


def _signer(ctx, program, memo):
    """Short signer name for the fingerprint."""
    if not program or not os.path.isabs(program):
        return "none"
    return evidence.remembered_signer(ctx, program, memo)


def _starts(plist):
    bits = []
    if plist.get("RunAtLoad"):
        bits.append("at login or boot")
    if plist.get("KeepAlive"):
        bits.append("kept running")
    if plist.get("StartInterval"):
        bits.append("every %s seconds" % plist.get("StartInterval"))
    if plist.get("StartCalendarInterval"):
        bits.append("on a calendar schedule")
    if plist.get("WatchPaths"):
        bits.append("when watched files change")
    return ", ".join(bits) or "on demand"


def _pack(ctx, path, plist, item, what, peers):
    sev, lines, group = evidence.program(ctx, item["program"], what) if item["program"] else ("urgent", [], {"what": what})
    lines = [("Label", item["label"] or "(none)")] + lines
    if item["args"] and item["args"] != item["program"]:
        lines.append(("Arguments", item["args"]))
    lines.append(("Starts", _starts(plist if isinstance(plist, dict) else {})))
    lines += evidence.file_facts(path)
    if peers:
        lines.append(("Same signer", "%d other launch items already known" % peers))
    return sev, lines, group


@check("mac.launch_items", every="quick", title="Launch agents and daemons")
def launch_items(ctx):
    out = []
    memo = ctx.get("signers", {})
    skip = tuple(ctx.opt("mac", "launch_ignore_labels", []))
    seen = []  # (part, base folder, kind of item, {file name: item}, {file name: plist})
    for part, folder, what in FOLDERS:
        base = ctx.path(folder)
        try:
            # The watcher's own job is covered by the self-check, which
            # compares it with the copy recorded at install.
            names = [n for n in ctx.listdir(base) if n.endswith(".plist")
                     and not (part == "your agents" and n == LABEL + ".plist")]
        except Blind as e:
            ctx.blind_part(part, str(e))
            continue
        cur, plists = {}, {}
        for name in names:
            try:
                plist = util.read_plist(base / name)
            except Blind:
                plist = None
            item = describe(plist)
            if skip and item["label"].startswith(skip):
                continue
            item["signer"] = _signer(ctx, item["program"], memo)
            cur[name], plists[name] = item, plist
        seen.append((part, base, what, cur, plists))
    ctx.put("signers", memo)

    def peers(part, name, who):
        if who in ("none", "missing", "unknown", "unsigned"):
            return 0
        return sum(1 for p, _, _, items, _ in seen for n, i in items.items()
                   if i["signer"] == who and (p, n) != (part, name))

    for part, base, what, cur, plists in seen:
        d = ctx.diff("items", cur, part=part)

        def pack(name):
            return _pack(ctx, base / name, plists[name], cur[name], what, peers(part, name, cur[name]["signer"]))

        for name in d.added:
            item = cur[name]
            sev, lines, group = pack(name)
            out.append(Finding("new:%s/%s" % (part, name), sev, "New %s: %s" % (what, item["label"] or name),
                               "It runs %s." % (item["program"] or "nothing readable"), evidence=lines, group=group))
        for name, old_text, new_text in d.changed:
            old, item = json.loads(old_text), cur[name]
            key = "chg:%s/%s:%s" % (part, name, util.sha(new_text))
            label = item["label"] or name
            if (old.get("program"), old.get("args")) != (item["program"], item["args"]):
                sev, lines, group = pack(name)
                lines.insert(1, ("Before", old.get("args") or old.get("program") or "(nothing)"))
                out.append(Finding(key, sev, "A %s now runs something else: %s" % (what, label),
                                   "It runs %s." % (item["program"] or "nothing readable"), evidence=lines, group=group))
            elif old.get("signer") != item["signer"]:
                if item["signer"] == "missing":
                    out.append(Finding(key, "note", "The program behind a %s is gone: %s" % (what, label)))
                elif "unknown" in (old.get("signer"), item["signer"]) or old.get("signer") == "missing":
                    continue
                else:
                    sev, lines, group = pack(name)
                    lines.insert(1, ("Signer before", old.get("signer", "")))
                    out.append(Finding(key, "urgent", "The program behind a %s has a new signer: %s" % (what, label),
                                       "The launch item did not change, but the program it runs is signed differently.",
                                       evidence=lines, group=group))
            else:
                out.append(Finding(key, "note", "Settings changed on a %s: %s" % (what, label)))
        for name in d.returned:
            out.append(Finding("back:%s/%s" % (part, name), "note", "A %s is back: %s" % (what, cur[name]["label"] or name)))
        for name in d.removed:
            out.append(Finding("gone:%s/%s" % (part, name), "note", "A %s was removed: %s" % (what, name)))
        if d.mass_drop:
            out.append(Finding("drop:%s" % part, "high", "%d of %d %ss vanished at once" % (d.mass_drop + (what,)),
                               "Removals are confirmed on the next run. If this is still listed then, look at the folder."))
    return out
