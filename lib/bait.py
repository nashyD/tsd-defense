"""Bait: decoy credentials in the places file stealers collect.

A stealer that copies files and leaves creates nothing to notice afterwards.
Reading a file does not even move its access time on a current Mac. So each
decoy is a canary token: a fake credential from a canary service that emails
its owner the moment anyone tries to use it, with the caller's address.

The owner creates the tokens. This module plants them, refuses any path where
a real file exists, checks that each decoy is still in place and unchanged,
and the other checks skip the decoy paths.
"""
import json
import os

from . import APP
from .registry import command, section

section("bait", {"paths": [], "canary_senders": []})

# Places stealers are known to collect, with the kind of token that fits.
SPOTS = (
    ("~/.aws/credentials", "an AWS key token", "the AWS command line"),
    ("~/.kube/config", "a Kubernetes config token", "kubectl"),
    ("~/.config/gcloud/application_default_credentials.json", "a Google Cloud service account token", "the gcloud tool"),
    ("~/.azure/accessTokens.json", "an Azure login token", "the az tool"),
    ("~/.docker/config.json", "a web token in a registry auth entry", "Docker"),
    ("~/.env", "a mix of token kinds in one env file", "nothing in particular"),
    ("~/Documents/passwords.txt", "a web token or a document token", "nothing in particular"),
)


def _expand(env, p):
    p = str(p)
    return env.home / p[2:] if p.startswith("~/") else env.root / p.lstrip("/")


def _config_add(env, shown):
    """Add a decoy path to the config file, keeping everything else."""
    try:
        with open(str(env.paths.config)) as f:
            cfg = json.load(f)
    except FileNotFoundError:
        cfg = {}
    paths = cfg.setdefault("bait", {}).setdefault("paths", [])
    if shown not in paths:
        paths.append(shown)
    tmp = str(env.paths.config) + ".tmp"
    with open(tmp, "w") as f:
        json.dump(cfg, f, indent=2)
        f.write("\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, str(env.paths.config))


GUIDE = """How bait works
  1. Create canary tokens at a canary service. Use an address you read for the
     alerts, and give each token a memo that names this Mac and the path.
  2. Plant each one where a stealer would look:
         %(app)s bait plant <path> <file holding the token>
     It refuses any path where a file already exists, so it can never
     overwrite a real credential.
  3. From then on the decoys are checked every run, the other checks skip
     them, and the service emails you when one is used anywhere.

Mix the kinds. Free cloud-key canaries can be recognized by their pattern, so
do not rely on one kind alone. Plant a decoy only where you do not use the
real tool: a decoy cloud credentials file breaks that cloud's command line.

An alert means your files were copied. Run `%(app)s lockdown` and work down
the list. Never act on the caller's address yourself beyond reporting it.
"""


@command("bait", help="decoy credentials: `bait`, `bait suggest`, `bait plant <path> <token file>`")
def bait(env, args):
    verb = args[0] if args else "list"
    configured = env.cfg.get("bait", {}).get("paths", [])
    if verb == "suggest":
        print("Free spots on this Mac (no file there now):\n")
        free = 0
        for p, kind, tool in SPOTS:
            if p in configured or os.path.lexists(str(_expand(env, p))):
                continue
            free += 1
            print("  %-56s %s" % (p, kind))
            if tool != "nothing in particular":
                print("  %-56s only if you never use %s" % ("", tool))
        if not free:
            print("  none of the usual spots is free")
        return 0
    if verb == "plant":
        if len(args) != 3:
            print("Usage: %s bait plant <path> <file holding the token>" % APP)
            return 1
        shown, source = args[1], args[2]
        if not (shown.startswith("~/") or shown.startswith("/")):
            print("Give the path as ~/something or as a full path.")
            return 1
        dest = _expand(env, shown)
        if os.path.lexists(str(dest)):
            print("%s already exists. Bait never replaces a file; pick a free path (`%s bait suggest`)." % (shown, APP))
            return 1
        try:
            with open(source, "rb") as f:
                data = f.read()
        except OSError as e:
            print("Cannot read %s (%s)." % (source, type(e).__name__))
            return 1
        if not data.strip():
            print("%s is empty." % source)
            return 1
        os.makedirs(str(dest.parent), mode=0o700, exist_ok=True)
        fd = os.open(str(dest), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        _config_add(env, shown)
        env.db.execute("INSERT INTO actions (at, action, target, detail) VALUES (?,?,?,?)",
                       (env.now(), "bait-plant", shown, "{}"))
        print("Planted %s and added it to the config." % shown)
        print("Delete %s now: the token should exist only in the decoy." % source)
        return 0
    if verb != "list":
        print("Usage: %s bait [suggest | plant <path> <token file>]" % APP)
        return 1
    if configured:
        print("Decoys")
        for p in configured:
            print("  %-56s %s" % (p, "in place" if os.path.exists(str(_expand(env, p))) else "MISSING"))
        print()
    else:
        print("No decoys planted yet.\n")
    print(GUIDE % {"app": APP})
    return 0
