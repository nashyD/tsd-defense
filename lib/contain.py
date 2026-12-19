"""Owner-run containment.

`quarantine <id>` unloads a launch item and moves its plist into a quarantine
folder. `restore <id>` puts it back. Nothing is deleted, every action is
logged, and nothing in this file runs unless the owner types the command.
The scheduled run never calls it.
"""
import json
import os
import shutil
import sys

from . import APP, util
from .registry import command

# check id -> how to find the plist behind one of its findings
LAUNCH_CHECK = "mac.launch_items"


def _where(env, folder):
    folder = str(folder)
    if folder.startswith("~/"):
        return env.home / folder[2:]
    return env.root / folder.lstrip("/")


def _target(env, row):
    """The plist a finding is about, or (None, reason)."""
    if row["check_id"] != LAUNCH_CHECK:
        return None, "Quarantine only handles launch agents and daemons. For anything else, `%s show %d` has the steps." % (APP, row["id"])
    try:
        from checks.mac_launch import FOLDERS
    except ImportError:
        return None, "The launch item check is not installed."
    kind, _, rest = row["key"].partition(":")
    if kind not in ("new", "chg", "back"):
        return None, "Finding #%d is about a launch item that is already gone." % row["id"]
    part, _, name = rest.partition("/")
    if kind == "chg":
        name = name.rsplit(":", 1)[0]
    for p, folder, what in FOLDERS:
        if p == part:
            return {"path": _where(env, folder) / name, "name": name, "what": what, "user": folder.startswith("~/"),
                    "shown": "%s/%s" % (folder, name)}, ""
    return None, "Finding #%d does not name a launch item folder." % row["id"]


def _label(path):
    try:
        plist = util.read_plist(path)
    except util.Blind:
        return ""
    return str(plist.get("Label", "")) if isinstance(plist, dict) else ""


def _confirm(args, ask):
    if "yes" in args[1:]:
        return True
    if ask is None:
        if not sys.stdin.isatty():
            return False
        ask = input
    try:
        return ask("Type yes to do this: ").strip().lower() == "yes"
    except EOFError:
        return False


def _log(env, action, target, detail):
    env.db.execute("INSERT INTO actions (at, action, target, detail) VALUES (?,?,?,?)",
                   (env.now(), action, target, json.dumps(detail, sort_keys=True)))
    env.log("%s %s" % (action, target))


def _finding(env, args, verb):
    if not args or not args[0].isdigit():
        print("Usage: %s %s <finding id>" % (APP, verb))
        return None
    row = env.db.execute("SELECT * FROM findings WHERE id=?", (int(args[0]),)).fetchone()
    if row is None:
        print("No finding #%s." % args[0])
    return row


@command("quarantine", help="unload a launch item and move its plist aside; nothing is deleted")
def quarantine(env, args, ask=None):
    row = _finding(env, args, "quarantine")
    if row is None:
        return 1
    t, why = _target(env, row)
    if t is None:
        print(why)
        return 1
    path = t["path"]
    if not os.path.exists(str(path)):
        print("%s is not there any more. Nothing to do." % t["shown"])
        return 1
    label = _label(path)
    hold = env.paths.quarantine / ("%d-%s" % (row["id"], t["name"]))
    if not t["user"]:
        # System folders need an administrator. Say exactly what to run.
        print("#%d is a system-wide %s, which only an administrator can unload." % (row["id"], t["what"]))
        print("Run these yourself. They unload it and move the file; nothing is deleted.\n")
        if label:
            print("  sudo launchctl bootout system/%s" % label)
        print("  sudo mkdir -p '%s'" % hold)
        print("  sudo mv '%s' '%s/'" % (path, hold))
        print("\nTo undo: move the file back and run  sudo launchctl bootstrap system '%s'" % path)
        return 0
    print("Finding #%d: %s" % (row["id"], row["title"]))
    print("This will:")
    print("  1. unload %s from your login session" % (label or t["name"]))
    print("  2. move %s to %s" % (t["shown"], hold))
    print("The program it runs stays where it is. `%s restore %d` undoes both steps." % (APP, row["id"]))
    if not _confirm(args, ask):
        print("Nothing was changed.")
        return 1
    uid = os.getuid()
    unload = env.run(["/bin/launchctl", "bootout", "gui/%d/%s" % (uid, label)], timeout=20) if label else None
    try:
        os.makedirs(str(hold), mode=0o700, exist_ok=True)
        os.chmod(str(env.paths.quarantine), 0o700)
        digest = util.file_sha(path)
        shutil.move(str(path), str(hold / t["name"]))
    except (OSError, util.Blind) as e:
        print("Could not move the file (%s). Nothing else was changed." % type(e).__name__)
        return 1
    manifest = {"finding": row["id"], "original": str(path), "label": label, "sha": digest, "at": env.now(),
                "unloaded": bool(unload and unload.ok)}
    with open(str(hold / "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
    _log(env, "quarantine", t["shown"], manifest)
    print("Done. %s" % ("It was running and has been unloaded." if manifest["unloaded"]
                         else "It was not loaded, so only the file was moved."))
    print("The file is in %s" % hold)
    return 0


@command("restore", help="put a quarantined launch item back and load it again")
def restore(env, args, ask=None):
    row = _finding(env, args, "restore")
    if row is None:
        return 1
    holds = sorted(env.paths.quarantine.glob("%d-*" % row["id"])) if env.paths.quarantine.exists() else []
    if not holds:
        print("Nothing from finding #%d is in quarantine." % row["id"])
        return 1
    hold = holds[0]
    try:
        with open(str(hold / "manifest.json")) as f:
            manifest = json.load(f)
        original = manifest["original"]
        held = hold / os.path.basename(original)
    except (OSError, ValueError, KeyError):
        print("The quarantine record in %s is unreadable. Move the file back by hand." % hold)
        return 1
    if os.path.exists(original):
        print("%s exists again, so nothing was overwritten. Compare it with %s." % (original, held))
        return 1
    if util.file_sha(held) != manifest.get("sha"):
        print("The quarantined file changed while it was held. It was left where it is: %s" % held)
        return 1
    print("This will move %s back and load it again." % original)
    if not _confirm(args, ask):
        print("Nothing was changed.")
        return 1
    shutil.move(str(held), original)
    loaded = env.run(["/bin/launchctl", "bootstrap", "gui/%d" % os.getuid(), original], timeout=20)
    try:
        os.remove(str(hold / "manifest.json"))
        os.rmdir(str(hold))
    except OSError:
        pass
    _log(env, "restore", original, {"finding": row["id"], "loaded": loaded.ok})
    print("Restored.%s" % ("" if loaded.ok else " It did not load on its own; it will at your next login."))
    return 0
