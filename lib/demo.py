"""`demo` plays a made-up month on a made-up Mac and writes what the tool
would have shown at the end of it: the status page, the text snapshot, one
urgent alert, one daily report and one weekly email.

Nothing here reads this machine or the real state folder. The checks are
stand-ins that follow a script, the clock is simulated, and every command,
request and message goes to a fake. The real runner, triage, grouping,
delivery and owner commands do the rest, so every line of the output came out
of the same code that runs for real.

All names are invented: example.test, com.example.*, TEAM000001.
"""
import argparse
import contextlib
import datetime
import io
import json
import os
import shutil
import tempfile
import time

from . import APP, cli, config, deliver, engine, registry, state, status, statuspage
from .paths import Paths
from .registry import Finding, command
from .util import Blind, Cmd

NOW = (2027, 1, 14, 16, 17)   # the moment the page is drawn: a Thursday afternoon
DAYS = 30                     # the install was this many days earlier
FILES = ("status.html", "status.txt", "urgent-alert.txt", "daily-report.txt", "weekly-report.txt")
SPARSE = ("08:02", "13:02", "19:02")   # older days are played with three sweeps each
WEBHOOK = "https://hooks.example.test/alerts"
CONTROL = "https://control.example.test/"

CONFIG = {
    "tiers": ["mac", "sites", "git", "providers", "reader"],
    "network": {"control_url": CONTROL, "control_text": "Success"},
    "deliver": {
        "mode": "live", "notification": True,
        "email": {"enabled": True, "provider": "smtp", "from": "alerts@example.test", "to": "owner@example.test",
                  "keychain_service": "demo-mail", "smtp_host": "mail.example.test", "smtp_port": 465,
                  "smtp_user": "alerts@example.test"},
        "webhook": {"enabled": True, "keychain_service": "demo-webhook"},
    },
}

# The stand-ins carry the ids, titles and schedules of the real checks, so
# the sample page shows the panel a full install has. One difference:
# mac.login_items runs hourly for real and every sweep here, so the three
# findings of the incident reach the same alert.
# id, every, tier, needs the network, title
CHECKS = (
    ("mac.at_jobs", "quick", "mac", False, "One-time jobs in the at queue"),
    ("mac.crontab", "quick", "mac", False, "Cron jobs"),
    ("mac.dev_tools", "quick", "mac", False, "Developer tools"),
    ("mac.disk", "quick", "mac", False, "Disk space"),
    ("mac.dns_proxy", "hourly", "mac", False, "DNS servers and system proxy"),
    ("mac.filevault", "quick", "mac", False, "FileVault disk encryption"),
    ("mac.firewall", "quick", "mac", False, "Firewall"),
    ("mac.gatekeeper", "quick", "mac", False, "Gatekeeper"),
    ("mac.git_config", "quick", "mac", False, "Git settings that run programs"),
    ("mac.launch_items", "quick", "mac", False, "Launch agents and daemons"),
    ("mac.listening_ports", "quick", "mac", False, "Listening network ports"),
    ("mac.login_hook", "quick", "mac", False, "Login and logout hooks"),
    ("mac.login_items", "quick", "mac", False, "Login items"),
    ("mac.memory", "quick", "mac", False, "Memory pressure"),
    ("mac.package_registries", "quick", "mac", False, "Package registry settings"),
    ("mac.panics", "quick", "mac", False, "Kernel panic reports"),
    ("mac.plugin_folders", "quick", "mac", False, "Plug-in folders"),
    ("mac.privileged_helpers", "quick", "mac", False, "Privileged helper tools"),
    ("mac.profiles", "hourly", "mac", False, "Configuration profiles"),
    ("mac.remote_login", "quick", "mac", False, "Remote login (SSH)"),
    ("mac.reopen_apps", "hourly", "mac", False, "Apps set to reopen at login"),
    ("mac.screen_lock", "quick", "mac", False, "Screen lock"),
    ("mac.sensitive_names", "hourly", "mac", False, "Sensitive files left in Downloads and Desktop"),
    ("mac.session_env", "quick", "mac", False, "Session environment"),
    ("mac.sip", "quick", "mac", False, "System Integrity Protection"),
    ("mac.ssh_authorized_keys", "quick", "mac", False, "SSH keys that can log in"),
    ("mac.stealer", "quick", "mac", False, "Stealer traces"),
    ("mac.sudo_pam", "quick", "mac", False, "sudo sign-in rules"),
    ("mac.sudoers", "quick", "mac", False, "sudo rules"),
    ("mac.system_extensions", "hourly", "mac", False, "System extensions"),
    ("mac.token_files", "quick", "mac", False, "Token file permissions"),
    ("mac.watched_files", "quick", "mac", False, "Watched files"),
    ("browser.extensions", "hourly", "mac", False, "Browser extensions"),
    ("browser.policy", "quick", "mac", False, "Browser policies and sideloaded extensions"),
    ("agent.files", "hourly", "mac", False, "Agent instruction and skill files"),
    ("agent.mcp", "quick", "mac", False, "MCP servers for AI agents"),
    ("agent.settings", "quick", "mac", False, "Agent and editor settings that run commands"),
    ("secrets.commits", "daily", "git", False, "Secrets in recent commits"),
    ("secrets.history", "daily", "git", False, "Keys in shell history"),
    ("secrets.identity", "daily", "git", False, "Commit author email"),
    ("repos.autorun", "daily", "git", False, "Repos that carry auto-run config"),
    ("github.actions", "daily", "git", True, "GitHub Actions runners, workflows and secrets"),
    ("github.dependabot", "daily", "git", True, "GitHub Dependabot alerts"),
    ("github.keys", "daily", "git", True, "GitHub deploy keys and account keys"),
    ("github.repos", "daily", "git", True, "GitHub repos turning public"),
    ("vercel.projects", "daily", "providers", True, "Vercel projects, domains and variable names"),
    ("vercel.team", "daily", "providers", True, "Vercel team members and deployers"),
    ("vercel.variables", "daily", "providers", True, "Vercel variables that look exposed"),
    ("supabase.advisors", "daily", "providers", True, "Supabase security advisor"),
    ("supabase.projects", "daily", "providers", True, "Supabase projects"),
    ("sites.certificates", "hourly", "sites", True, "Site certificates"),
    ("sites.uptime", "hourly", "sites", True, "Site uptime"),
    ("dns.expiry", "daily", "sites", True, "Domain registration expiry"),
    ("dns.records", "daily", "sites", True, "DNS records"),
    ("mail.reader", "daily", "reader", True, "Account-security mail"),
    ("bait.decoys", "quick", "mac", False, "Decoy credential files"),
    ("self.code", "quick", "mac", False, "The watcher's own code"),
)

ADVICE = {
    "mac.launch_items": "If you did not just install or update something, open the plist and see what it runs "
                        "before you do anything else.",
    "mac.login_items": "Open Login Items in System Settings and remove anything you do not recognize.",
    "mac.listening_ports": "If you started this program yourself it is fine. If you did not, find what launched "
                           "it before you quit it.",
    "mac.ssh_authorized_keys": "A key in this file can log in to this Mac. If you did not add it, remove the line "
                               "and turn off Remote Login.",
    "mac.firewall": "Turn the firewall back on in System Settings, under Network.",
    "mac.crontab": "Run crontab -l and check that what is left is yours.",
    "mac.plugin_folders": "Check which app installed it. Other programs load whatever sits in these folders.",
    "mac.sensitive_names": "Move the file into your password manager or an encrypted folder.",
    "mac.reopen_apps": "Open the app once and decide if it should start with every login.",
    "mac.profiles": "Open Profiles in System Settings and check what is still installed.",
    "browser.extensions": "Open the extension's page in the browser and read what it can reach now. Remove it if "
                          "the new access makes no sense for what it does.",
    "agent.files": "Open the file and read what it tells the agent to do.",
    "agent.mcp": "Pin the package to a version, so the code cannot change under the same config.",
    "secrets.history": "Rotate the key if it is real, then delete that line from your history file.",
    "repos.autorun": "Open the file before you open the folder in an editor that runs tasks by itself.",
    "secrets.identity": "Set the repository's commit email to your public address before the next push.",
    "github.keys": "If you did not add this key, delete it on GitHub, then rotate what that repository can deploy.",
    "github.actions": "Read the change on GitHub. A workflow can read every secret the repository holds.",
    "vercel.variables": "Mark the variable Sensitive in the project settings so its value cannot be read back.",
    "sites.uptime": "Open the site from another network. If it is down there too, check the host and your last "
                    "deploy.",
    "sites.certificates": "Renew the certificate before it runs out, or find out why automatic renewal stopped.",
    "dns.records": "Compare the record with what your DNS provider shows. If you did not change it, read the "
                   "provider's audit log.",
}


def _ts(day, hhmm):
    """A moment in the story. Day 0 is the last day, -1 the day before."""
    h, m = hhmm.split(":")
    return int(time.mktime((NOW[0], NOW[1], NOW[2] + day, int(h), int(m), 0, 0, 0, -1)))


def _stamp(day, hhmm, fmt):
    return time.strftime(fmt, time.localtime(_ts(day, hhmm)))


SIGNER = "Example Software Ltd (team TEAM000001), no notarization"
PROGRAM = "~/Library/Application Support/SyncHelper/synchelperd"
SYNC = {"signer": "TEAM000001", "signer_name": "Example Software Ltd", "label": "Sync Helper"}
NODE = [("Program", "/opt/homebrew/bin/node"), ("Signed by", "Example Runtime Project (team TEAM000002)"),
        ("Started by", "a terminal window")]


def _port(day, at, who, port, evidence=NODE):
    return (day, at, "mac.listening_ports", "high", "New listening port: %s on %d" % (who, port),
            "It accepts connections from every address.", evidence, None)


def _apple_port(port, who):
    return (-16, "08:02", "mac.listening_ports", "note", "The program on port %d has a new signature: %s" % (port, who),
            "", [("Program", "an Apple system binary"), ("Signed by", "Apple")], {"apple": True, "what": "listening port"})


# Things that happened once: day, time, check, severity, title, detail, evidence, group.
EVENTS = (
    (-29, "13:02", "mac.launch_items", "note", "A launch agent was removed: com.example.oldupdater.plist", "", [], None),
    (-28, "13:02", "browser.extensions", "note", "Extension updated: Example Tab Sorter 4.1.9 to 4.2.0", "", [], None),
    _port(-27, "13:02", "node", 3000),
    (-27, "19:02", "agent.files", "note", "New skill: example-pdf-tools", "", [], None),
    _port(-26, "13:02", "node", 5173),
    (-24, "08:02", "github.keys", "high", "New deploy key on example-org/site: ci-deploy (can write)",
     "A deploy key with write access can push to the repository.",
     [("Repository", "example-org/site"), ("Key", "ci-deploy, ed25519, read and write"), ("Added", "by the owner account")],
     None),
    _port(-24, "19:02", "python3", 8080, [("Program", "/usr/bin/python3"), ("Signed by", "Apple"),
                                          ("Started by", "a terminal window")]),
    (-23, "13:02", "mac.ssh_authorized_keys", "urgent", "A key was added to ~/.ssh/authorized_keys: build@ci.example.test",
     "Whoever holds this key can log in to this Mac while Remote Login is on.",
     [("Key", "ssh-ed25519, comment build@ci.example.test"), ("Remote Login", "on"),
      ("File", "~/.ssh/authorized_keys, 2 keys, changed %s" % _stamp(-23, "12:51", "%Y-%m-%d %H:%M"))], None),
    (-22, "08:02", "dns.records", "note",
     "The A record for www.example.test changed and the host still answers as the same provider", "", [], None),
    _port(-22, "13:02", "node", 3001),
    (-22, "19:02", "mac.launch_items", "note", "Settings changed on a launch agent: com.example.backup.daily", "", [], None),
    _port(-21, "13:02", "node", 4321),
    (-19, "13:02", "mac.reopen_apps", "note", "An app was added to the reopen list: Example Notes", "", [], None),
    _port(-18, "13:02", "node", 5173),
    (-17, "08:02", "github.actions", "note", "New Actions secret name on example-org/shop-api: DEPLOY_TOKEN", "", [], None),
    _apple_port(5000, "ControlCenter"),
    _apple_port(7000, "ControlCenter"),
    _apple_port(49152, "rapportd"),
    (-13, "08:02", "repos.autorun", "note", "A cloned repo carries a task that runs when the folder opens: site-starter",
     "", [], None),
    (-15, "13:02", "agent.mcp", "note", "An MCP server starts from an unpinned package: example-notes", "", [], None),
    (-14, "13:02", "agent.files", "note", "New skill: example-commit-helper", "", [], None),
    (-12, "13:02", "browser.extensions", "high", "New extension: Example Page Ruler (can read every site)",
     "It was installed from the browser's own store.",
     [("Extension", "Example Page Ruler 1.0.2, Chrome, profile Default"), ("Access", "<all_urls>"),
      ("Update source", "the browser's own store")], None),
    _port(-11, "19:02", "node", 3000),
    (-11, "19:02", "mac.profiles", "note", "A configuration profile was removed: Example Wi-Fi", "", [], None),
    (-10, "13:02", "browser.extensions", "note", "Extension updated: Example Page Ruler 1.0.2 to 1.0.3", "", [], None),
    (-9, "08:02", "github.actions", "high", "A workflow changed with no matching local commit: example-org/shop-api "
     "release.yml", "The change was made on GitHub or pushed from another machine.",
     [("Repository", "example-org/shop-api"), ("File", ".github/workflows/release.yml"),
      ("Local clones", "no commit matches the new content")], None),
    (-8, "08:02", "secrets.identity", "note", "1 commit in a public repo used an email outside your list: "
     "example-org/site", "", [], None),
    (-7, "13:02", "mac.launch_items", "note", "A launch agent is back: com.example.backup.daily", "", [], None),
    (-6, "08:02", "dns.records", "note", "The DMARC policy for example.test changed: none to quarantine", "", [], None),
    _port(-4, "13:02", "node", 3000),
    (-4, "19:02", "mac.plugin_folders", "note", "New Quick Look plug-in: ExamplePreview.qlgenerator", "", [], None),
    (-3, "13:02", "agent.files", "note", "New skill: example-changelog", "", [], None),
    (-3, "19:02", "browser.extensions", "note", "Extension updated: Example Tab Sorter 4.2.0 to 4.2.1", "", [], None),
    (-2, "08:02", "secrets.history", "high", "A line in shell history looks like an access key",
     "Only the place and the kind of key are recorded. The key itself is never copied.",
     [("Where", "~/.zsh_history, line 2291"), ("Looks like", "a deploy token passed on a command line")], None),
    (-2, "08:02", "github.actions", "note", "A workflow changed and matches a local commit: example-org/site deploy.yml",
     "", [], None),
    (-1, "11:32", "browser.extensions", "note", "Extension updated: Example Tab Sorter 4.2.1 to 4.3.0", "", [], None),
    (-1, "11:32", "browser.extensions", "high", "Example Tab Sorter can now read every site",
     "Version 4.3.0 asks for a host pattern that 4.2.1 did not have.",
     [("Extension", "Example Tab Sorter 4.3.0, Chrome, profile Default"), ("New access", "<all_urls>"),
      ("Update source", "the browser's own store")], None),
    (-1, "16:47", "mac.launch_items", "note", "A launch agent was removed: com.example.trialapp.helper.plist", "", [], None),
    (-1, "20:17", "mac.crontab", "note", "A cron job was removed: example-backup.sh, daily at 03:00", "", [], None),
    (0, "11:17", "agent.files", "note", "New skill: example-release-notes", "", [], None),
    # The incident: one installer adds a launch agent, a login item and a
    # listening port, all signed by the same team.
    (0, "14:03", "mac.launch_items", "urgent", "New launch agent: com.example.synchelper.agent",
     "It runs %s." % PROGRAM,
     [("Program", PROGRAM), ("Signed by", SIGNER),
      ("Downloaded from", "https://downloads.example.test/synchelper-2.4.pkg"),
      ("Added", _stamp(0, "13:58", "%Y-%m-%d %H:%M")), ("Starts", "at login or boot, kept running"),
      ("File", "~/Library/LaunchAgents/com.example.synchelper.agent.plist, owned by you"),
      ("Same signer", "nothing from this team was known before")], dict(SYNC, what="launch agent")),
    (0, "14:03", "mac.login_items", "high", "New login item: Sync Helper", "It opens %s at every login." % PROGRAM,
     [("Program", PROGRAM), ("Signed by", SIGNER), ("Opens", "at every login, hidden")], dict(SYNC, what="login item")),
    (0, "14:03", "mac.listening_ports", "high", "New listening port: synchelperd on 47213",
     "It accepts connections from every address.",
     [("Program", PROGRAM), ("Signed by", SIGNER), ("Listens on", "every address, port 47213")],
     dict(SYNC, what="listening port")),
)


def _cert_title(now):
    left = datetime.date.fromtimestamp(_ts(9, "12:00")) - datetime.date.fromtimestamp(now)
    return "The certificate for shop.example.test expires in %d days" % max(0, left.days)


# Things that stay true for a while: start, end (None runs to the end),
# check, severity, title or a function of the time, detail, evidence.
CONDITIONS = (
    ((-9, "08:02"), None, "vercel.variables", "note", "2 production variables in shop are not marked Sensitive",
     "Their values can be read back by anyone with access to the project.",
     [("Project", "shop"), ("Names", "PAYMENT_WEBHOOK_SECRET, SESSION_SECRET"), ("Values", "never read")]),
    ((-7, "19:02"), (-6, "08:00"), "sites.uptime", "high", "shop.example.test is down",
     "It failed two checks in a row.", [("Host", "shop.example.test"), ("Last answer", "no connection within 10 seconds")]),
    ((-5, "08:02"), None, "sites.certificates", "high", _cert_title, "Automatic renewal has not run.",
     [("Host", "shop.example.test"), ("Expires", _stamp(9, "12:00", "%Y-%m-%d")), ("Issuer", "Example Trust CA")]),
    ((-5, "13:02"), None, "mac.sensitive_names", "note", "A file named like recovery codes has sat in Downloads for "
     "over 3 days", "Only the name is read.", [("Folder", "~/Downloads"), ("Matched", "the file name, never its contents")]),
    ((-1, "10:17"), (-1, "15:32"), "mac.firewall", "high", "The firewall is off",
     "Incoming connections are not filtered.", [("Setting", "Firewall: off"), ("Stealth mode", "off")]),
)

BLIND = (("github.keys", (-3, "08:00"), None, "the token lacks the read:gpg_key scope (HTTP 403)"),)
PARTIAL = (("dns.records", (0, "08:00"), None, "shop.example.test", "the resolver did not answer in 5 seconds"),)

# What the owner typed: day, time, command, text that finds the finding, options.
OWNER = (
    (-27, "13:40", "false", "node on 3000", {}),
    (-26, "14:10", "false", "node on 5173", {}),
    (-24, "09:10", "ack", "New deploy key", {}),
    (-24, "19:20", "false", "python3 on 8080", {}),
    (-23, "13:25", "ack", "authorized_keys", {}),
    (-22, "13:15", "false", "node on 3001", {}),
    (-21, "13:20", "false", "node on 4321", {}),
    (-21, "13:22", "ignore", "", {"title": "port: node on", "check": "mac.listening_ports",
                                  "reason": "local dev servers come and go"}),
    (-12, "13:45", "ack", "New extension: Example Page Ruler", {}),
    (-9, "19:30", "ack", "A workflow changed with no matching", {}),
    (-5, "08:40", "ack", "certificate for shop.example.test", {}),
    (-2, "09:20", "false", "looks like an access key", {}),
)

OS_UPDATE = (-16, "07:00")       # the build number changes here
WEBHOOK_DOWN = (0, "13:30")      # and the chat webhook starts failing here


class _Clock(object):
    """Wall time and awake time, moved by hand. Nights do not count as awake."""

    def __init__(self, t):
        self.t, self.a = t, 900.0

    def __call__(self):
        return self.t

    def awake(self):
        return self.a

    def goto(self, t, asleep=False):
        if not asleep:
            self.a += max(0, t - self.t)
        self.t = max(self.t, t)


class _World(object):
    """The made-up machine: what each stand-in check sees at a given time,
    and what the fake commands and servers answer."""

    def __init__(self, clock):
        self.clock = clock
        self.events, self.conditions, self.blind, self.partial = {}, {}, {}, {}
        for i, (day, at, cid, sev, title, detail, evidence, group) in enumerate(EVENTS):
            f = Finding("e%02d" % i, sev, title, detail, evidence=evidence, group=group, advice=ADVICE.get(cid, ""))
            self.events.setdefault(cid, []).append((_ts(day, at), f))
        for i, (start, end, cid, sev, title, detail, evidence) in enumerate(CONDITIONS):
            self.conditions.setdefault(cid, []).append(
                (_ts(*start), _ts(*end) if end else None, "c%02d" % i, sev, title, detail, evidence))
        for cid, start, end, reason in BLIND:
            self.blind.setdefault(cid, []).append((_ts(*start), _ts(*end) if end else None, reason))
        for cid, start, end, part, reason in PARTIAL:
            self.partial.setdefault(cid, []).append((_ts(*start), _ts(*end) if end else None, part, reason))
        self.boot = _ts(-DAYS - 1, "07:30")

    def check(self, cid):
        def fn(ctx):
            now = ctx.now
            for start, end, reason in self.blind.get(cid, ()):
                if start <= now and (end is None or now < end):
                    raise Blind(reason)
            for start, end, part, reason in self.partial.get(cid, ()):
                if start <= now and (end is None or now < end):
                    ctx.blind_part(part, reason)
            out, fired = [], ctx.get("fired", [])
            for at, f in self.events.get(cid, ()):
                if at <= now and f.key not in fired:
                    out.append(f)
                    fired.append(f.key)
            ctx.put("fired", fired)
            for start, end, key, sev, title, detail, evidence in self.conditions.get(cid, ()):
                if start <= now and (end is None or now < end):
                    out.append(Finding(key, sev, title(now) if callable(title) else title, detail, kind="condition",
                                       evidence=evidence, advice=ADVICE.get(cid, "")))
            return out
        return fn

    def run(self, cmd, timeout=20, input=None, env=None):
        cmd = [str(c) for c in cmd]
        if cmd[0] == "/usr/sbin/sysctl":
            return Cmd(0, "{ sec = %d, usec = 0 }\n" % self.boot)
        if cmd[0] == "/usr/bin/sw_vers":
            return Cmd(0, "26Z114\n" if self.clock() >= _ts(*OS_UPDATE) else "26Z101\n")
        if cmd[0] == "/usr/bin/osascript":
            return Cmd(0, "")
        if cmd[:2] == ["/usr/bin/security", "find-generic-password"]:
            return Cmd(0, (WEBHOOK if "demo-webhook" in cmd else "demo-only") + "\n")
        return Cmd(127, "", "not part of the demo")

    def http(self, url, headers=None, timeout=20, data=None, method=None, follow=True):
        if url == CONTROL:
            return 200, b"Success", {}
        if url == WEBHOOK:
            return (502 if self.clock() >= _ts(*WEBHOOK_DOWN) else 200), b"", {}
        raise Blind("request failed (not part of the demo)")

    def smtp(self, email_cfg, secret, subject, body):
        return None


def _agenda():
    """Every sweep and every owner command, in order of time."""
    out = []
    for day in range(-DAYS, 1):
        if day >= -1:
            times = ["%02d:%02d" % divmod(8 * 60 + 2 + 15 * k, 60) for k in range(60)]
        else:
            times = list(SPARSE)
        for at in times:
            out.append((_ts(day, at), 1, "sweep", None))
    out.append((_ts(0, "14:03"), 1, "sweep", None))   # the launch agent folder changed, so launchd ran it early
    for day, at, verb, match, opts in OWNER:
        out.append((_ts(day, at), 0, verb, (match, opts)))
    end = _ts(0, "%02d:%02d" % (NOW[3], NOW[4]))
    return sorted((item for item in out if item[0] <= end), key=lambda item: item[:2])


def _owner(env, verb, match, opts):
    """Run a real owner command against the demo ledger."""
    args = argparse.Namespace(home=None, id=None, title=None, check=None, days=None, reason=None)
    if verb == "ignore":
        args.title, args.check, args.reason = opts["title"], opts["check"], opts["reason"]
    else:
        row = env.db.execute("SELECT id FROM findings WHERE title LIKE ? ORDER BY id DESC LIMIT 1",
                             ("%" + match + "%",)).fetchone()
        if row is None:
            raise RuntimeError("the demo script answers a finding that was never raised: %s" % match)
        args.id = row["id"]
    fn = {"ack": cli.cmd_ack, "false": cli.cmd_false_alarm, "ignore": cli.cmd_ignore}[verb]
    with contextlib.redirect_stdout(io.StringIO()):
        if fn(args):
            raise RuntimeError("the demo's `%s` command failed" % verb)


def _message(db, kind):
    row = db.execute("SELECT subject, body FROM deliveries WHERE kind=? ORDER BY id DESC LIMIT 1", (kind,)).fetchone()
    if row is None:
        raise RuntimeError("the demo produced no %s message" % kind)
    return "Subject: %s\n\n%s" % (row["subject"], row["body"])


def build(out_dir):
    """Play the month in a throwaway folder and write the sample files into
    out_dir. Returns the data the status page was drawn from."""
    out_dir = os.path.abspath(str(out_dir))
    tmp = tempfile.mkdtemp(prefix="%s-demo-" % APP)
    saved_checks, saved_advice = dict(registry.CHECKS), dict(deliver._ADVICE)
    saved_load, saved_open = engine.load_checks, cli._open
    db = None
    try:
        clock = _Clock(_ts(-DAYS, "08:00"))
        world = _World(clock)
        registry.CHECKS.clear()
        for cid, every, tier, net, title in CHECKS:
            registry.check(cid, every=every, net=net, title=title, tier=tier)(world.check(cid))
        # The real modules in checks/ stay out of this run, loaded or not.
        engine.load_checks = lambda: []
        paths = Paths(os.path.join(tmp, "state")).ensure()
        with open(str(paths.config), "w") as f:
            json.dump(CONFIG, f)
        cfg, errors = config.load(paths.config, registry.SECTIONS, registry.CHECKS)
        if errors:
            raise RuntimeError("the demo config is not valid: %s" % "; ".join(errors))
        doors = {"run": world.run, "http": world.http, "smtp": world.smtp, "clock": clock, "awake": clock.awake,
                 "home": os.path.join(tmp, "home"), "root": os.path.join(tmp, "root")}
        db = state.open_db(paths.db)
        state.meta_set(db, "demo", "1")
        owner = engine.Env(db, cfg, paths, **doors)
        cli._open = lambda args: owner
        day = None
        for when, _, what, detail in _agenda():
            today = time.localtime(when)[:3]
            clock.goto(when, asleep=day is not None and today != day)
            day = today
            if what == "sweep":
                if engine.tick(paths, trigger="launchd", doors=doors):
                    raise RuntimeError("a demo sweep stopped early")
            else:
                _owner(owner, what, *detail)
        data = statuspage.collect(owner)
        texts = {
            "status.html": statuspage.render(data),
            "status.txt": status.text(owner),
            "urgent-alert.txt": _message(db, "urgent"),
            "daily-report.txt": _message(db, "daily"),
            "weekly-report.txt": _message(db, "weekly"),
        }
        os.makedirs(out_dir, exist_ok=True)
        for name in FILES:
            with open(os.path.join(out_dir, name), "w", encoding="utf-8") as f:
                f.write(texts[name])
        return data
    finally:
        engine.load_checks, cli._open = saved_load, saved_open
        registry.CHECKS.clear()
        registry.CHECKS.update(saved_checks)
        deliver._ADVICE.clear()
        deliver._ADVICE.update(saved_advice)
        if db is not None:
            db.close()
        shutil.rmtree(tmp, ignore_errors=True)


@command("demo", help="write a sample status page and reports from a made-up month; reads and changes nothing real",
         state=False)
def demo(env, args):
    """`demo [folder]`. The folder defaults to ./demo-out. The state behind
    `env` is never read or written."""
    out_dir = os.path.abspath(args[0] if args else "demo-out")
    build(out_dir)
    print("A made-up month, played through the real engine. Wrote:")
    for name in FILES:
        print("  %s" % os.path.join(out_dir, name))
    print("Open status.html in a browser. Nothing in it is real.")
    return 0
