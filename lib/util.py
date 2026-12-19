"""Helpers every check uses: commands, HTTP, the Keychain, clocks, hashes.

Nothing here raises on a failed command or request except Blind, which is the
one signal a check sends when it could not get an answer it can trust.
"""
import hashlib
import os
import plistlib
import re
import subprocess
import time
import urllib.error
import urllib.request

from . import UA

# python.org builds of Python ship without the macOS certificate store.
if os.path.exists("/etc/ssl/cert.pem"):
    os.environ.setdefault("SSL_CERT_FILE", "/etc/ssl/cert.pem")

MAX_BODY = 4 * 1024 * 1024


class Blind(Exception):
    """The check could not see. It creates no findings and closes none."""


class Missing(Exception):
    """A Keychain item that does not exist (exit code 44)."""


class TimeLimit(BaseException):
    """Raised by the runner's alarm. BaseException, so a broad `except
    Exception` inside a check cannot swallow it."""


class Cmd(object):
    __slots__ = ("rc", "out", "err", "timed_out")

    def __init__(self, rc, out="", err="", timed_out=False):
        self.rc, self.out, self.err, self.timed_out = rc, out, err, timed_out

    @property
    def ok(self):
        return self.rc == 0


def count(n, word, plural=None):
    """'1 note', '2 notes'."""
    return "%d %s" % (n, word if n == 1 else (plural or word + "s"))


def run_cmd(cmd, timeout=20, input=None, env=None):
    """Run a command given as a list. Never raises: a timeout is rc 124 and a
    missing program is rc 127. `env` adds variables to the ones inherited."""
    full = None
    if env:
        full = dict(os.environ)
        full.update(env)
    try:
        r = subprocess.run([str(c) for c in cmd], capture_output=True, text=True,
                           errors="replace", timeout=timeout, input=input, env=full)
        return Cmd(r.returncode, r.stdout, r.stderr)
    except subprocess.TimeoutExpired:
        return Cmd(124, "", "timeout", True)
    except OSError as e:
        return Cmd(127, "", type(e).__name__)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def http_request(url, headers=None, timeout=20, data=None, method=None, follow=True):
    """Return (status, body bytes, lower-cased headers). An HTTP error status
    is a normal return. A transport failure raises Blind, and the message
    never includes the URL because URLs can carry tokens."""
    h = {"User-Agent": UA}
    h.update(headers or {})
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    opener = urllib.request.build_opener() if follow else urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, r.read(MAX_BODY), dict((k.lower(), v) for k, v in r.headers.items())
    except urllib.error.HTTPError as e:
        try:
            body = e.read(MAX_BODY)
        except Exception:
            body = b""
        hdrs = dict((k.lower(), v) for k, v in e.headers.items()) if e.headers else {}
        return e.code, body, hdrs
    except Exception as e:
        raise Blind("request failed (%s)" % type(e).__name__)


def keychain(service, run=run_cmd):
    """Read a generic password. Missing means the item is not there. Any other
    failure (a locked Keychain during a dark wake) is Blind."""
    c = run(["/usr/bin/security", "find-generic-password", "-s", service, "-w"], timeout=10)
    if c.rc == 0 and c.out.strip():
        return c.out.strip()
    if c.rc == 44:
        raise Missing(service)
    raise Blind("the Keychain did not answer (exit %d)" % c.rc)


def expect(cond, reason):
    """Shape check. A tool or API that changes its output must read as blind,
    never as an empty list."""
    if not cond:
        raise Blind(reason)


def sha(*parts):
    joined = "\x1f".join(str(p) for p in parts)
    return hashlib.sha256(joined.encode("utf-8", "replace")).hexdigest()[:20]


def file_sha(path):
    """Hex digest of a file, None if it does not exist, Blind if unreadable."""
    try:
        with open(str(path), "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except FileNotFoundError:
        return None
    except IsADirectoryError:
        return None
    except OSError as e:
        raise Blind("cannot read %s (%s)" % (os.path.basename(str(path)), type(e).__name__))


def read_plist(path):
    """Parsed plist, None if the file does not exist, Blind if unreadable."""
    try:
        with open(str(path), "rb") as f:
            return plistlib.load(f)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise Blind("cannot read %s (%s)" % (os.path.basename(str(path)), type(e).__name__))
    except Exception:
        raise Blind("cannot parse %s" % os.path.basename(str(path)))


def awake_seconds():
    """Seconds the Mac has been awake since boot. Sleep does not count, so a
    night asleep never reads as a check gone quiet."""
    clk = getattr(time, "CLOCK_UPTIME_RAW", None)
    return time.clock_gettime(clk) if clk is not None else time.monotonic()


def boot_time(run=run_cmd):
    c = run(["/usr/sbin/sysctl", "-n", "kern.boottime"], timeout=5)
    m = re.search(r"sec = (\d+)", c.out or "")
    return int(m.group(1)) if m else 0
