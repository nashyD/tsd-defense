"""What this Mac listens on, and where its traffic is steered.

Listening TCP ports come from netstat, which sees every socket. lsof run as
the user sees only the user's own. Each listener is remembered by the program
behind it and its port, so a process that restarts raises nothing. Ports in
the temporary range move on every launch, so there the program alone is the
key. Programs come and go all day: only a listener never seen before is news.

DNS servers set by hand and system proxies are baselined. The resolvers each
Wi-Fi network hands out are left alone, because they change with the network.
"""
import re

from lib import evidence, util
from lib.registry import Finding, check, section
from lib.sanitize import mask_credentials
from lib.util import Blind

section("mac", {"port_allow": []})

EPHEMERAL = 49152
NETWORKSETUP = "/usr/sbin/networksetup"
PROXY_KINDS = (("HTTP", "web proxy"), ("HTTPS", "secure web proxy"), ("SOCKS", "SOCKS proxy"),
               ("FTP", "FTP proxy"), ("RTSP", "streaming proxy"), ("Gopher", "Gopher proxy"))
# Folder names that change when an app updates itself: 1.2.3, v22.1.0, or the
# random id macOS gives each copy of a system extension.
_MOVING = re.compile(r"^(v?\d+(\.\d+)+([-_+][\w.]+)?|[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12})$")
_ADDRESS = re.compile(r"^(?=.*[.:])[0-9A-Fa-f:.]+(%\w+)?$")


def _why(c):
    return "timed out" if c.timed_out else "failed (exit %d)" % c.rc


# ---------------------------------------------------------------- ports

def parse_netstat(ctx, text):
    """[(host, port, pid)] for every listening TCP socket in `netstat -anv`."""
    lines = text.splitlines()
    head = next((i for i, line in enumerate(lines[:5]) if line.startswith("Proto")), None)
    ctx.expect(head is not None, "netstat printed no header row")
    cols = lines[head].split()
    ctx.expect(cols[:8] == ["Proto", "Recv-Q", "Send-Q", "Local", "Address", "Foreign", "Address", "(state)"]
               and "process:pid" in cols, "netstat columns have changed")
    # The two address headings are two words each and one field in a row. A
    # process name may hold spaces, so its field is found from both ends.
    before = cols.index("process:pid") - 2
    after = len(cols) - 1 - cols.index("process:pid")
    out = []
    for line in lines[head + 1:]:
        t = line.split()
        if len(t) < 6 or not t[0].startswith("tcp") or t[5] != "LISTEN":
            continue
        ctx.expect(len(t) >= before + after, "a netstat row is shorter than its header")
        host, _, port = t[3].rpartition(".")
        # A socket held by the kernel has an empty process field.
        pid = " ".join(t[before:len(t) - after]).rpartition(":")[2] or "0"
        ctx.expect(host and port.isdigit() and pid.isdigit(), "a netstat row could not be read")
        out.append((host, int(port), int(pid)))
    return out


def _scope(host):
    h = host.split("%")[0]
    if h.startswith("127.") or h in ("::1", "localhost") or h.startswith("::ffff:127.") or host.endswith("%lo0"):
        return "local"
    return "open"


def _stable(path):
    """The path with version folders masked, so an app that updates itself
    into a new numbered folder is still the same program."""
    return "/".join("*" if _MOVING.match(part) else part for part in path.split("/"))


def _allowed(allow, exe, port):
    base = exe.rsplit("/", 1)[-1]
    return any(str(a) in (str(port), exe, base, "%s:%d" % (base, port)) for a in allow)


def _program(ctx, pid, memo):
    """The executable behind a pid, or "" when the process is already gone."""
    if pid == 0:
        return "(no process shown)"
    if pid not in memo:
        c = ctx.run(["/bin/ps", "-p", str(pid), "-o", "comm="], timeout=10)
        if c.timed_out or c.rc == 127:
            raise Blind("ps did not answer")
        memo[pid] = c.out.strip() if c.ok else ""
    return memo[pid]


@check("mac.listening_ports", every="quick", title="Listening network ports", playbook="mac-listening-ports")
def listening_ports(ctx):
    c = ctx.run(["/usr/sbin/netstat", "-anv", "-p", "tcp"], timeout=20)
    ctx.expect(c.ok, "netstat %s" % _why(c))
    socks = parse_netstat(ctx, c.out)
    allow = ctx.opt("mac", "port_allow", [])
    memo, cur, lost = {}, {}, 0
    for host, port, pid in socks:
        exe = _program(ctx, pid, memo)
        if not exe:
            lost += 1
            continue
        if _allowed(allow, exe, port):
            continue
        scope = _scope(host)
        key = "%s|%s|%s" % (_stable(exe), "temporary" if port >= EPHEMERAL else port, scope)
        cur.setdefault(key, (exe, host, port, scope))
    # One process can exit between the two commands. Most of them cannot.
    ctx.expect(lost * 2 <= len(socks), "ps could not name the programs behind most listening ports")
    # Removals, returns and mass drops are left out on purpose: quitting an
    # app or restarting the Mac closes ports, and that is not news.
    # Programs that have listened on the network before. Many apps pick a
    # fresh port at every start, so the news is a program that has never listened before.
    before = ctx.known("listeners")
    listened = set(k.rsplit("|", 2)[0] for k in before if k.endswith("|open"))
    d = ctx.diff("listeners", list(cur))
    out = []
    for key in d.added:
        exe, host, port, scope = cur[key]
        name = exe.rsplit("/", 1)[-1]
        where = "port %d" % port if port < EPHEMERAL else "a temporary port (%d)" % port
        if exe.startswith("/"):
            _, lines, group = evidence.program(ctx, exe, "listening port")
        else:
            lines = [("Program", exe), ("Signed by", "not checked, it was started with a relative path")]
            group = {"what": "listening port"}
        if scope == "open":
            reach = "all interfaces" if host == "*" else "the address %s" % host
            lines.insert(0, ("Listening on", "%s, %s" % (where, reach)))
            if group.get("apple"):
                out.append(Finding("new:" + key, "note", "New system listener: %s, %s" % (name, where),
                                   "Part of macOS. Other devices on the network can connect to it.",
                                   evidence=lines, group=group))
            elif _stable(exe) in listened and key[:-len("open")] + "local" not in before:
                # The same port going from this-Mac-only to the network stays
                # loud. A further port from a program that already listens does not.
                out.append(Finding("new:" + key, "note", "A program that already listens opened another port: %s, %s" % (name, where),
                                   "It has listened on the network before, on a different port.",
                                   evidence=lines, group=group))
            else:
                out.append(Finding("new:" + key, "high", "New program listening on the network: %s, %s" % (name, where),
                                   "Other devices on the same network can connect to it.",
                                   evidence=lines, group=group))
        else:
            lines.insert(0, ("Listening on", "%s, this Mac only" % where))
            out.append(Finding("new:" + key, "note", "New local-only listener: %s, %s" % (name, where),
                               "Only programs on this Mac can connect to it.", evidence=lines, group=group))
    return out


# ------------------------------------------------------- DNS and proxy

def _mask(value):
    """Hide a user name and password carried inside an address, and anything
    after a question mark, where tokens travel."""
    value = mask_credentials(str(value))
    value = re.sub(r"^[^/@\s]+@", "***@", value)
    return re.sub(r"\?.*$", "?***", value)


def _servers(c):
    """The DNS servers set by hand, from one networksetup answer. None when
    the answer is not one this check knows."""
    if not c.ok:
        return None
    text = c.out.strip()
    if text.startswith("There aren't any DNS Servers set"):
        return []
    found = text.split()
    return found if found and all(_ADDRESS.match(a) for a in found) else None


def _dns(ctx):
    c = ctx.run([NETWORKSETUP, "-listallnetworkservices"], timeout=15)
    ctx.expect(c.ok, "networksetup %s" % _why(c))
    lines = [line.strip() for line in c.out.splitlines() if line.strip()]
    ctx.expect(lines and lines[0].startswith("An asterisk (*) denotes"), "the list of network services has changed shape")
    listed = [line[1:] if line.startswith("*") else line for line in lines[1:]]
    answers = {}
    for name in listed:
        servers = _servers(ctx.run([NETWORKSETUP, "-getdnsservers", name], timeout=10))
        if servers is None:
            ctx.blind_part("dns %s" % name, "networksetup gave no usable answer")
        else:
            answers[name] = ", ".join(servers)
    # Every answer is in hand before any baseline changes, so nothing below can fail halfway.
    known, out = ctx.get("dns_services"), []
    for name, now in sorted(answers.items()):
        d = ctx.diff("dns", {"servers": now}, part=name)
        changes = [(old, new) for _, old, new in d.changed]
        if d.first and known is not None and name not in known and now:
            changes = [("", now)]  # a service added later starts from "nothing set", so this is told
        for old, new in changes:
            lines = [("Network service", name), ("Before", old or "none set by hand"), ("Now", new or "none set by hand")]
            key = "dns:%s:%s" % (name, util.sha(new))
            if new:
                out.append(Finding(key, "high", "DNS servers set by hand on %s: %s" % (name, new),
                                   "Every name this Mac looks up on that connection now goes to these servers.",
                                   evidence=lines))
            else:
                out.append(Finding(key, "note", "Hand-set DNS servers removed from %s" % name,
                                   "The connection is back to the servers its network hands out.", evidence=lines))
    ctx.put("dns_services", sorted(set(known if known is not None else listed) | set(answers)))
    return out


def parse_proxy(ctx, text):
    """The top level of `scutil --proxy` as a dict of strings."""
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    ctx.expect(lines and lines[0] == "<dictionary> {" and lines[-1] == "}", "scutil proxy output has changed shape")
    conf, depth = {}, 0
    for line in lines:
        if line.endswith("{"):
            depth += 1
        elif line == "}":
            depth -= 1
        elif depth == 1 and " : " in line:
            k, v = line.split(" : ", 1)
            conf[k.strip()] = v.strip()
    ctx.expect(depth == 0, "scutil proxy output has changed shape")
    return conf


def _proxy(ctx):
    c = ctx.run(["/usr/sbin/scutil", "--proxy"], timeout=15)
    ctx.expect(c.ok, "scutil %s" % _why(c))
    conf = parse_proxy(ctx, c.out)
    cur = {}
    for kind, label in PROXY_KINDS:
        cur[label] = "off"
        if conf.get(kind + "Enable") == "1":
            host, port = _mask(conf.get(kind + "Proxy", "")), conf.get(kind + "Port", "")
            cur[label] = ("%s:%s" % (host, port) if port else host) or "on"
    cur["proxy script (PAC file)"] = "off"
    if conf.get("ProxyAutoConfigEnable") == "1":
        cur["proxy script (PAC file)"] = _mask(conf.get("ProxyAutoConfigURLString", "")) or "a script with no address"
    cur["automatic proxy discovery"] = "on" if conf.get("ProxyAutoDiscoveryEnable") == "1" else "off"
    # Every setting is always present, so each move is a change with a before and an after.
    d = ctx.diff("proxy", cur)
    if not d.changed:
        return []
    lines = [(label, "%s, was %s" % (new, old)) for label, old, new in sorted(d.changed)]
    key = "proxy:%s" % util.sha(*["%s=%s" % kv for kv in sorted(cur.items())])
    turned_on = [label for label, old, new in sorted(d.changed) if new != "off"]
    if turned_on:
        return [Finding(key, "high", "System proxy changed: %s" % ", ".join(turned_on),
                        "Traffic from this Mac can now be sent through another machine, which can read what is not encrypted.",
                        evidence=lines)]
    return [Finding(key, "note", "System proxy turned off: %s" % ", ".join(label for label, _, _ in sorted(d.changed)),
                    evidence=lines)]


@check("mac.dns_proxy", every="hourly", title="DNS servers and system proxy", playbook="mac-dns-proxy")
def dns_proxy(ctx):
    out, failed = [], []
    for part, read in (("dns", _dns), ("proxy", _proxy)):
        try:
            out += read(ctx)
        except Blind as e:
            failed.append((part, str(e)))
    if len(failed) == 2:
        raise Blind("; ".join("%s: %s" % f for f in failed))
    for part, why in failed:
        ctx.blind_part(part, why)
    return out
