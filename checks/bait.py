"""Decoy credential files (see lib/bait.py for how they are planted).

Each decoy must still be in place and unchanged. Use of a decoy is reported
by the canary service itself, by email, because a file cannot tell when it
is read.
"""
import os

from lib import util
from lib.registry import Finding, check, section

section("bait", {"paths": [], "canary_senders": []})


@check("bait.decoys", every="quick", title="Decoy credential files")
def decoys(ctx):
    paths = ctx.opt("bait", "paths", [])
    if not paths:
        return []
    out, cur = [], {}
    for p in paths:
        full = ctx.path(p)
        try:
            st = os.stat(str(full))
        except OSError:
            out.append(Finding("missing:" + p, "high", "A decoy file is missing: %s" % p,
                               "Something removed or moved it. If that was not you, treat it as someone going through your files.",
                               kind="condition"))
            continue
        cur[p] = "%s:%o" % (util.file_sha(full), st.st_mode & 0o777)
    d = ctx.diff("decoys", cur)
    for p, old, new in d.changed:
        out.append(Finding("changed:%s:%s" % (p, util.sha(new)), "high", "A decoy file was changed: %s" % p,
                           "Its contents or permissions are different from when it was planted.",
                           evidence=[("File", p)]))
    return out
