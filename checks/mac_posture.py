"""Settings that defend this Mac, and the health signs that come before a crash.

Disk encryption, System Integrity Protection, Gatekeeper, the firewall, the
screen lock and remote login each get their own check, so one command that
hangs leaves the others seeing. A setting in the wrong state is a condition:
it stays open while it is true and clears by itself.

A command that times out, or answers without the words it is known to use, is
blind. It is never read as "off".

Disk space, memory pressure and new kernel panic reports are here too.
"""
import re

from lib import evidence
from lib.registry import Finding, check, section

section("mac", {"disk_low_gb": 40, "disk_urgent_gb": 15, "memory_low_percent": 15})


def _ask(ctx, cmd):
    """Run one status command. Returns (result, its text on one line). The
    text joins both streams, because sysadminctl answers on stderr."""
    tool = cmd[0].rsplit("/", 1)[-1]
    c = ctx.run(cmd, timeout=15)
    ctx.expect(not c.timed_out, "%s timed out" % tool)
    ctx.expect(c.rc != 127, "%s could not be run" % tool)
    return c, " ".join((c.out + " " + c.err).split())


def _setting(ctx, cmd, on, off):
    """None when the setting is on, or the words the command used to say it is
    off. An answer with neither, or with both, is blind."""
    c, text = _ask(ctx, cmd)
    is_on, is_off = re.search(on, text), re.search(off, text)
    ctx.expect(bool(is_on) != bool(is_off),
               "%s gave an answer without the expected words (exit %d)" % (cmd[0].rsplit("/", 1)[-1], c.rc))
    return None if is_on else text[is_off.start():][:160]


def _off(severity, title, detail, answer, cmd, key="off"):
    asked = " ".join([cmd[0].rsplit("/", 1)[-1]] + cmd[1:])
    return [Finding(key, severity, title, detail, kind="condition",
                    evidence=[("Answer", answer), ("Asked with", asked)])]


@check("mac.filevault", every="quick", title="FileVault disk encryption")
def filevault(ctx):
    cmd = ["/usr/bin/fdesetup", "status"]
    answer = _setting(ctx, cmd, r"FileVault is On", r"FileVault is Off")
    if answer is None:
        return []
    return _off("urgent", "FileVault is off",
                "The disk is not encrypted. Anyone who takes this Mac can read everything on it.", answer, cmd)


@check("mac.sip", every="quick", title="System Integrity Protection")
def sip(ctx):
    cmd = ["/usr/bin/csrutil", "status"]
    # "enabled (Custom Configuration)" and "unknown (Custom Configuration)" both mean some parts are off.
    answer = _setting(ctx, cmd, r"System Integrity Protection status: enabled(?! \(Custom)",
                      r"System Integrity Protection status: (disabled|\w+ \(Custom Configuration\))")
    if answer is None:
        return []
    if "Custom Configuration" in answer:
        return _off("urgent", "System Integrity Protection is partly off",
                    "Some of the protections that stop software from changing macOS itself are switched off.",
                    answer, cmd, key="custom")
    return _off("urgent", "System Integrity Protection is off",
                "Software running as an administrator can now change macOS itself and hide there.", answer, cmd)


@check("mac.gatekeeper", every="quick", title="Gatekeeper")
def gatekeeper(ctx):
    cmd = ["/usr/sbin/spctl", "--status"]
    answer = _setting(ctx, cmd, r"assessments enabled", r"assessments disabled")
    if answer is None:
        return []
    return _off("high", "Gatekeeper is off",
                "macOS no longer checks who made a downloaded app before it runs.", answer, cmd)


@check("mac.firewall", every="quick", title="Firewall")
def firewall(ctx):
    cmd = ["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"]
    answer = _setting(ctx, cmd, r"Firewall is enabled", r"Firewall is disabled")
    if answer is None:
        return []
    return _off("high", "The firewall is off",
                "Any program that listens on the network can be reached by other devices on the same network.",
                answer, cmd)


@check("mac.screen_lock", every="quick", title="Screen lock", playbook="mac-screen-lock")
def screen_lock(ctx):
    cmd = ["/usr/sbin/sysadminctl", "-screenLock", "status"]
    answer = _setting(ctx, cmd, r"screenLock delay is \S+", r"screenLock is off")
    if answer is None:
        return []
    return _off("high", "The screen lock is off",
                "This Mac does not ask for a password after sleep or the screen saver.", answer, cmd)


@check("mac.remote_login", every="quick", title="Remote login (SSH)", playbook="mac-remote-login")
def remote_login(ctx):
    # launchctl answers as the user. systemsetup would need an administrator.
    cmd = ["/bin/launchctl", "print", "system/com.openssh.sshd"]
    c, _ = _ask(ctx, cmd)
    if c.rc == 113:
        return []
    ctx.expect(c.rc == 0 and "com.openssh.sshd" in c.out,
               "launchctl gave an answer this check does not know (exit %d)" % c.rc)
    state = re.search(r"\bstate = ([\w ]+)", c.out)
    lines = [("Service", "com.openssh.sshd is loaded")]
    if state:
        lines.append(("State", state.group(1).strip()))
    lines.append(("Asked with", "launchctl print system/com.openssh.sshd"))
    return [Finding("on", "high", "Remote login is on",
                    "This Mac accepts SSH connections from the network.", kind="condition", evidence=lines)]


@check("mac.disk", every="quick", title="Disk space")
def disk(ctx):
    c = ctx.run(["/bin/df", "-k", "/"], timeout=15)
    ctx.expect(c.ok, "df %s" % ("timed out" if c.timed_out else "failed (exit %d)" % c.rc))
    lines = [line.split() for line in c.out.splitlines() if line.strip()]
    ctx.expect(len(lines) >= 2 and lines[0][:1] == ["Filesystem"] and "Available" in lines[0],
               "df output has changed shape")
    head, row = lines[0], lines[1]
    col = head.index("Available")
    # "Mounted on" is two words in the header and one field in the row.
    ctx.expect(len(row) == len(head) - 1 and row[col].isdigit(), "df output has changed shape")
    free = int(row[col]) / 1048576.0
    low, floor = ctx.opt("mac", "disk_low_gb", 40), ctx.opt("mac", "disk_urgent_gb", 15)
    facts = [("Free", "%.1f GB" % free), ("Thresholds", "look today under %s GB, urgent under %s GB" % (low, floor))]
    if free < floor:
        return [Finding("urgent", "urgent", "Disk nearly full: %d GB free" % free,
                        "With this little room the swap file cannot grow, and a Mac under load can crash.",
                        kind="condition", evidence=facts)]
    if free < low:
        return [Finding("low", "high", "Disk low: %d GB free" % free,
                        "Free space is under the level set in the config.", kind="condition", evidence=facts)]
    return []


@check("mac.memory", every="quick", title="Memory pressure")
def memory(ctx):
    c = ctx.run(["/usr/sbin/sysctl", "-n", "kern.memorystatus_level"], timeout=10)
    text = c.out.strip()
    ctx.expect(c.ok and text.isdigit() and int(text) <= 100,
               "sysctl did not give a memory level (%s)" % ("timed out" if c.timed_out else "exit %d" % c.rc))
    level, floor = int(text), ctx.opt("mac", "memory_low_percent", 15)
    if level >= floor:
        return []
    return [Finding("low", "urgent", "Memory nearly exhausted: %d%% free" % level,
                    "This is the state that comes before a freeze or a kernel panic.", kind="condition",
                    evidence=[("Free memory", "%d%%" % level), ("Threshold", "under %s%%" % floor)])]


@check("mac.panics", every="quick", title="Kernel panic reports")
def panics(ctx):
    folder = ctx.path("/Library/Logs/DiagnosticReports")
    names = [n for n in ctx.listdir(folder) if n.endswith(".panic")]
    # macOS retires old reports by itself, so only arrivals are news.
    d = ctx.diff("reports", names)
    return [Finding("new:" + n, "high", "New kernel panic report: %s" % n,
                    "The Mac restarted itself after a kernel panic.", evidence=evidence.file_facts(folder / n))
            for n in d.added]
