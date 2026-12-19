"""Checks register themselves here.

A check is a small named function. It returns a list of Finding objects, or
raises Blind when it could not get an answer it can trust. It never writes to
disk and never sends anything: the runner owns state and delivery.

    from lib.registry import check, section, Finding

    section("mac", {"disk_low_gb": 40})

    @check("mac.disk", every="quick", title="Disk space")
    def disk(ctx):
        ...
        return [Finding("low", "high", "Disk low: 12 GB free", kind="condition")]
"""
from . import SEVERITIES

CHECKS = {}
SECTIONS = {}
COMMANDS = {}
EVERY = ("quick", "hourly", "daily", "weekly")
TIERS = ("mac", "sites", "git", "providers", "reader")


class Check(object):
    __slots__ = ("id", "fn", "every", "net", "title", "playbook", "tier", "budget")

    def __init__(self, id, fn, every, net, title, playbook, tier, budget):
        self.id, self.fn, self.every, self.net = id, fn, every, net
        self.title, self.playbook, self.tier, self.budget = title, playbook, tier, budget


class Finding(object):
    """One thing the owner should know.

    key       stable within the check; the fingerprint is built from it
    kind      "event" stays open until the owner has been told;
              "condition" stays open while a healthy check keeps reporting it
    evidence  list of (label, value) pairs collected by code
    group     hints for telling related findings as one story:
              signer, signer_name, app, what, apple, project, label
    """
    __slots__ = ("key", "severity", "title", "detail", "kind", "evidence", "group", "advice")

    def __init__(self, key, severity, title, detail="", kind="event", evidence=None, group=None, advice=""):
        if severity not in SEVERITIES:
            raise ValueError("severity must be one of %s" % (SEVERITIES,))
        if kind not in ("event", "condition"):
            raise ValueError("kind must be event or condition")
        self.key, self.severity, self.title, self.detail = str(key), severity, title, detail
        self.kind, self.evidence, self.group, self.advice = kind, list(evidence or []), dict(group or {}), advice


def check(id, every="quick", net=False, title=None, playbook=None, tier="mac", budget=None):
    if every not in EVERY:
        raise ValueError("every must be one of %s" % (EVERY,))
    if tier not in TIERS:
        raise ValueError("tier must be one of %s" % (TIERS,))

    def deco(fn):
        if id in CHECKS:
            raise ValueError("duplicate check id %s" % id)
        CHECKS[id] = Check(id, fn, every, net, title or id, playbook or id.replace(".", "-").replace("_", "-"), tier, budget)
        return fn
    return deco


def section(name, defaults):
    """Declare a config section and its defaults. Unknown keys in the user's
    config are errors, so every option a check reads must be declared."""
    if name in SECTIONS:
        SECTIONS[name].update(defaults)
    else:
        SECTIONS[name] = dict(defaults)


NO_STATE = set()


def command(name, help="", state=True):
    """Register a command line verb: fn(env, args) -> exit code. With
    state=False the command gets env=None and the state folder is not opened
    or created, for commands that only print or write somewhere else."""
    def deco(fn):
        COMMANDS[name] = (fn, help)
        if not state:
            NO_STATE.add(name)
        return fn
    return deco
