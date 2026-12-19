"""`lockdown` prints the cut-off checklist: what to sign out, revoke and
rotate, in order, when you think this Mac or one of its accounts was taken.

It runs nothing and changes nothing. It only looks at which credential files
exist here (names, never contents) and what the config watches, so the list
fits this Mac. Links go to each provider's own security page.
"""
import os

from . import APP
from .registry import command

# (path, what it is, where to revoke it)
CREDENTIAL_FILES = (
    ("~/.config/gh/hosts.yml", "GitHub command line login", "github"),
    ("~/.git-credentials", "saved git passwords", "github"),
    ("~/.npmrc", "npm token", "npm"),
    ("~/.pypirc", "PyPI token", "pypi"),
    ("~/.cargo/credentials.toml", "crates.io token", "cargo"),
    ("~/.docker/config.json", "Docker registry login", "docker"),
    ("~/.aws/credentials", "AWS keys", "aws"),
    ("~/.config/gcloud", "Google Cloud login", "gcloud"),
    ("~/.azure", "Azure login", "azure"),
    ("~/.kube/config", "Kubernetes cluster login", "kube"),
    ("~/Library/Application Support/com.vercel.cli/auth.json", "Vercel command line login", "vercel"),
    ("~/.supabase/access-token", "Supabase command line login", "supabase"),
    ("~/.wrangler", "Cloudflare command line login", "cloudflare"),
    ("~/Library/Preferences/.wrangler", "Cloudflare command line login", "cloudflare"),
    ("~/.config/stripe/config.toml", "Stripe command line login", "stripe"),
    ("~/.claude.json", "Claude Code login and MCP server tokens", "agents"),
    ("~/.codex/auth.json", "Codex login", "agents"),
    ("~/.netrc", "saved passwords for command line tools", "netrc"),
)

WHERE = {
    "github": ("GitHub", [
        "Sign out every session: https://github.com/settings/sessions",
        "Delete personal access tokens you do not recognize, then all of them: https://github.com/settings/tokens",
        "Remove SSH and signing keys, add new ones later: https://github.com/settings/keys",
        "Revoke OAuth apps and GitHub Apps you do not use: https://github.com/settings/applications "
        "and https://github.com/settings/installations",
        "Read the security log for logins, new keys and new tokens: https://github.com/settings/security-log",
        "Then, per repository: deploy keys, Actions secrets, webhooks, and any workflow file that changed.",
    ]),
    "vercel": ("Vercel", [
        "Delete tokens: https://vercel.com/account/tokens",
        "Check team members and recent deployments for ones you did not make.",
        "Rotate every environment variable that is a secret, starting with production.",
    ]),
    "supabase": ("Supabase", [
        "Delete access tokens: https://supabase.com/dashboard/account/tokens",
        "Per project: rotate the service role key and the database password, then check Auth users and policies.",
    ]),
    "aws": ("AWS", [
        "Deactivate access keys, then delete them: https://console.aws.amazon.com/iam/home (Users, Security credentials)",
        "Look for users, roles and keys you did not create, and for resources in regions you do not use.",
    ]),
    "gcloud": ("Google Cloud", [
        "Delete service account keys: https://console.cloud.google.com/iam-admin/serviceaccounts",
        "Run `gcloud auth revoke --all` on a clean machine.",
    ]),
    "azure": ("Azure", ["Sign out sessions and review app registrations: https://portal.azure.com"]),
    "kube": ("Kubernetes", ["Rotate the cluster credentials in your provider's console and reissue the config file."]),
    "cloudflare": ("Cloudflare", [
        "Roll API tokens: https://dash.cloudflare.com/profile/api-tokens",
        "Check DNS records and Workers for changes.",
    ]),
    "npm": ("npm", [
        "Delete access tokens: https://www.npmjs.com/settings/~/tokens",
        "Check your packages for versions you did not publish. A stolen publish token harms everyone who installs them.",
    ]),
    "pypi": ("PyPI", ["Delete API tokens: https://pypi.org/manage/account/ and check your projects' release history."]),
    "cargo": ("crates.io", ["Revoke API tokens under Account Settings on crates.io and check your crates' versions."]),
    "docker": ("Docker registry", [
        "Delete access tokens: https://app.docker.com/settings/personal-access-tokens and check your images' recent pushes."]),
    "stripe": ("Stripe", [
        "Roll API keys: https://dashboard.stripe.com/apikeys",
        "Check payouts, bank accounts, team members and webhooks for changes.",
    ]),
    "agents": ("AI coding agents", [
        "Sign out and back in, so the stored login is replaced.",
        "Each MCP server in the config holds its own token or login. Revoke those at each service.",
        "Roll API keys: https://console.anthropic.com/settings/keys and https://platform.openai.com/api-keys",
    ]),
    "netrc": ("Passwords saved for command line tools", ["Open ~/.netrc, and change the password at every host it lists."]),
}

FIRST = """LOCKDOWN CHECKLIST

Work from the top. The order is by how much damage each thing can do.
This list changes nothing on its own. Every step is yours to take.

0. BEFORE ANYTHING
   - If something may still be running on this Mac, turn Wi-Fi off now.
   - Do the steps below from another device you trust, such as your phone.
     A Mac with a stealer on it sees every new password you type.

1. EMAIL (it resets every other password)
   - Change the password and sign out all other sessions.
       Google:  https://myaccount.google.com/device-activity
       Apple:   https://account.apple.com
   - Remove third-party apps you do not recognize.
       Google:  https://myaccount.google.com/connections
   - Look for forwarding addresses, filters that archive or delete, and a
     changed recovery phone or address. Attackers add these to stay in.

2. PASSWORD MANAGER
   - Change the main password, sign out other devices, and check for a new
     device or a new emergency contact.
"""

LAST = """
%(n)d. THE REST OF YOUR LOGINS
   - Stealers take browser cookies, which skip passwords and two-step codes.
     On each site that matters (bank, payments, domain registrar, social),
     use "sign out everywhere", then change the password.
   - Remove browser extensions you do not recognize.
   - New SSH keys: make a new key pair and replace the old public key on
     every server and service that has it.

%(m)d. THIS MAC
   - `%(app)s status` lists what was seen. `%(app)s show <id>` has the evidence.
     Save both before you clean anything up.
   - `%(app)s quarantine <id>` unloads a launch item without deleting it.
   - If a program ran with your password, the safe repair is to erase the
     Mac and reinstall macOS, then restore your files, leaving apps behind.

Not on this list, on purpose: anything that touches someone else's system.
Report an attacker's address to its host or to the service involved, and
leave it there.
"""


def _expand(env, p):
    return env.home / p[2:]


def render(env):
    bait = set(env.cfg.get("bait", {}).get("paths", []))
    found = {}
    for path, what, key in CREDENTIAL_FILES:
        if path in bait:
            continue
        if os.path.lexists(str(_expand(env, path))):
            found.setdefault(key, []).append((path, what))
    # Providers the config watches count even with no login file on this Mac.
    for section, key in (("vercel", "vercel"), ("supabase", "supabase"), ("github", "github")):
        if any(env.cfg.get(section, {}).values()) and key not in found:
            found[key] = []
    out = [FIRST]
    n = 3
    order = ("github", "vercel", "supabase", "aws", "gcloud", "azure", "kube", "cloudflare", "stripe",
             "npm", "pypi", "cargo", "docker", "agents", "netrc")
    if not any(k in found for k in order):
        out.append("\n3. ACCOUNTS WITH A LOGIN ON THIS MAC\n   - None of the usual login files were found here.\n")
        n = 4
    for key in order:
        if key not in found:
            continue
        name, steps = WHERE[key]
        out.append("\n%d. %s\n" % (n, name.upper()))
        for path, what in found[key]:
            out.append("   on this Mac: %s (%s)\n" % (what, path))
        for s in steps:
            out.append("   - %s\n" % s)
        n += 1
    ssh = _expand(env, "~/.ssh")
    try:
        keys = sorted(f for f in os.listdir(str(ssh)) if f.startswith("id_") and not f.endswith(".pub"))
    except OSError:
        keys = []
    if keys:
        out.append("\n   SSH private keys on this Mac: %s\n" % ", ".join(keys))
    if bait:
        out.append("\n   Decoy files are left out of this list: %s\n" % ", ".join(sorted(bait)))
    out.append(LAST % {"n": n, "m": n + 1, "app": APP})
    return "".join(out)


@command("lockdown", help="print the cut-off checklist for a suspected break-in; runs nothing")
def lockdown(env, args):
    print(render(env))
    return 0
