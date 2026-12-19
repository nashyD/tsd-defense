"""The watcher's own code and its launchd job.

The installer records a hash of every installed file. From then on a file
that changes, appears or disappears without a new install is reported.
This is evidence of tampering, and no more than that: someone who can rewrite
these files can also rewrite the record.
"""
import os

from lib import LABEL, util
from lib.paths import ROOT
from lib.registry import Finding, check

SKIP_DIRS = ("__pycache__", "tests", ".git")


def manifest(root=None, home=None):
    """{relative path: hash} for the installed code and the launchd job."""
    root = str(root or ROOT)
    out = {}
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            if name.endswith((".pyc", ".pyo")) or name == ".DS_Store":
                continue
            full = os.path.join(base, name)
            out[os.path.relpath(full, root)] = util.file_sha(full)
    job = os.path.join(str(home or os.path.expanduser("~")), "Library", "LaunchAgents", LABEL + ".plist")
    if os.path.exists(job):
        out["(launchd job)"] = util.file_sha(job)
    return out


@check("self.code", every="quick", title="The watcher's own code")
def code(ctx):
    sealed = ctx.get("seal")
    if not sealed:
        return []  # running from a source checkout; nothing was installed
    now = manifest(ctx.env.code_root if hasattr(ctx.env, "code_root") else None, ctx.home)
    changed = sorted(k for k in now if k in sealed and now[k] != sealed[k])
    added = sorted(k for k in now if k not in sealed)
    gone = sorted(k for k in sealed if k not in now)
    if not (changed or added or gone):
        return []
    lines = [("Changed", ", ".join(changed[:8]))] if changed else []
    lines += [("Added", ", ".join(added[:8]))] if added else []
    lines += [("Removed", ", ".join(gone[:8]))] if gone else []
    return [Finding("code", "urgent", "The watcher's own files changed since it was installed",
                    "If you just edited or upgraded it, run the installer again to record the new files.",
                    kind="condition", evidence=lines)]
