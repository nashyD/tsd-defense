"""Sites: is each one up, and is its certificate good.

  sites.uptime        a site that failed two runs in a row is down
  sites.certificates  a certificate that is close to expiry, expired, issued
                      for another name, or not trusted

`sites.urls` is a plain list of full URLs. Certificate facts come from the
system's openssl, run as two commands: the first fetches the certificate and
its output is fed to the second, which prints the end date and the names.
"""
import calendar
import re
import time
from urllib.parse import urlsplit

from lib.registry import Finding, check, section
from lib.util import Blind

section("sites", {"urls": [], "cert_days": 10})

OPENSSL = "/usr/bin/openssl"
MONTHS = dict((m, i + 1) for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")))
_VERIFY = re.compile(r"Verify return code:\s*(\d+)\s*\(([^)]*)\)")
_END = re.compile(r"notAfter=(\w{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\d{4})")
_SAN = re.compile(r"(?:DNS|IP Address):([^,\s]+)")


def _sites(ctx):
    """[(url, host, port, label)] for every usable entry. One that is not a
    full URL is a blind part, so a typo cannot pass for a healthy site."""
    out, seen = [], set()
    for raw in ctx.opt("sites", "urls", []) or []:
        url = str(raw).strip()
        if url and "://" not in url:
            url = "https://%s/" % url.strip("/")  # a bare name means its https front page
        try:
            u = urlsplit(url)
            scheme, host, port, path = u.scheme, u.hostname, u.port, u.path
        except ValueError:
            scheme = host = port = path = None
        if not host or scheme not in ("http", "https"):
            ctx.blind_part(url[:60] or "(empty)", "not a web address; write it as https://name/")
            continue
        if url in seen:
            continue
        seen.add(url)
        label = host + (path if path not in ("", "/") else "")
        out.append((url, host, port or (443 if scheme == "https" else 80), label))
    return out


def _group(host):
    return {"project": "site/%s" % host}


# ------------------------------------------------------------------ uptime

@check("sites.uptime", every="hourly", net=True, tier="sites", title="Site uptime")
def uptime(ctx):
    sites = _sites(ctx)
    if not sites:
        return []
    before, state, out = ctx.get("sites", {}), {}, []
    for url, host, port, label in sites:
        try:
            code = ctx.http(url, timeout=20)[0]
            up, seen = code < 500, "HTTP %d" % code
        except Blind:
            up, seen = False, "no answer"
        s = dict(before.get(url) or {"fails": 0, "ever_up": False, "since": 0})
        if up:
            s.update(fails=0, ever_up=True, since=0)
        else:
            s.update(fails=s["fails"] + 1, since=s["since"] or ctx.now)
        state[url] = s
        # One failed run is a blip. Two in a row is an outage.
        if s["fails"] < 2:
            continue
        lines = [("URL", url), ("Last answer", seen), ("Failed runs in a row", str(s["fails"])),
                 ("First failure", time.strftime("%Y-%m-%d %H:%M", time.localtime(s["since"])))]
        if s["ever_up"]:
            out.append(Finding("down:%s" % url, "urgent", "Site down: %s" % label,
                               "Two runs in a row failed (%s)." % seen, kind="condition", evidence=lines, group=_group(host)))
        else:
            out.append(Finding("never:%s" % url, "high", "Site has not answered since it was added: %s" % label,
                               "Check the address in sites.urls.", kind="condition", evidence=lines, group=_group(host)))
    ctx.put("sites", state)
    return out


# ------------------------------------------------------------ certificates

def _covers(pattern, host):
    pattern, host = pattern.lower().rstrip("."), host.lower().rstrip(".")
    if pattern.startswith("*."):
        return "." in host and host.split(".", 1)[1] == pattern[2:]
    return pattern == host


def _certificate(ctx, host, port):
    """What openssl says about the certificate a host serves:
    {verify, reason, expires, names}."""
    first = ctx.run([OPENSSL, "s_client", "-connect", "%s:%d" % (host, port), "-servername", host], timeout=20, input="")
    if first.rc == 127:
        raise Blind("openssl is not available")
    if first.timed_out:
        raise Blind("openssl timed out")
    ctx.expect("BEGIN CERTIFICATE" in first.out, "could not connect to read the certificate")
    verify = _VERIFY.search(first.out)
    ctx.expect(verify, "openssl gave no verify result")
    second = ctx.run([OPENSSL, "x509", "-noout", "-enddate", "-text"], timeout=10, input=first.out)
    end = _END.search(second.out or "")
    ctx.expect(second.ok and end and end.group(1) in MONTHS, "openssl gave no end date")
    mon, day, hh, mm, ss, year = end.groups()
    expires = calendar.timegm((int(year), MONTHS[mon], int(day), int(hh), int(mm), int(ss), 0, 0, 0))
    names = []
    block = second.out.split("Subject Alternative Name", 1)
    if len(block) == 2:
        names = _SAN.findall("\n".join(block[1].splitlines()[:2]))
    ctx.expect(names, "openssl printed no certificate names")
    return {"verify": int(verify.group(1)), "reason": verify.group(2).strip(), "expires": expires, "names": names}


def _fetch_fails(ctx, host, port):
    """A second opinion from this program's own TLS check."""
    try:
        ctx.http("https://%s%s/" % (host, "" if port == 443 else ":%d" % port), timeout=20)
        return False
    except Blind:
        return True


@check("sites.certificates", every="hourly", net=True, tier="sites", title="Site certificates")
def certificates(ctx):
    hosts, seen = [], set()
    for url, host, port, label in _sites(ctx):
        if url.lower().startswith("https://") and (host, port) not in seen:
            seen.add((host, port))
            hosts.append((host, port))
    if not hosts:
        return []
    limit = float(ctx.opt("sites", "cert_days", 10))
    out, ok, first = [], 0, ""
    for host, port in hosts:
        where = host if port == 443 else "%s:%d" % (host, port)
        try:
            cert = _certificate(ctx, host, port)
        except Blind as e:
            ctx.blind_part(where, str(e))
            first = first or str(e)
            continue
        ok += 1
        days = (cert["expires"] - ctx.now) / 86400.0
        when = time.strftime("%Y-%m-%d", time.gmtime(cert["expires"]))
        lines = [("Site", where), ("Expires", when), ("Certificate names", ", ".join(cert["names"][:6]))]
        problem = ""
        if days < 0:
            problem = "it expired on %s" % when
        elif cert["verify"] != 0:
            problem = "it is not trusted (%s)" % cert["reason"]
        elif not any(_covers(n, host) for n in cert["names"]):
            problem = "it was issued for other names"
        if problem:
            # openssl and this program's own TLS check must agree before anyone is woken up.
            if days >= 0 and not _fetch_fails(ctx, host, port):
                ctx.blind_part(where, "openssl rejects the certificate but a normal request accepts it")
                continue
            out.append(Finding("bad:%s" % where, "urgent", "Bad certificate on %s: %s" % (where, problem),
                               "Visitors get a browser warning. A wrong or untrusted certificate can also mean the name now points at someone else's server.",
                               kind="condition", evidence=[("Problem", problem)] + lines, group=_group(host)))
        elif days < limit:
            n = int(days)
            soon = "within a day" if n < 1 else "in %d day%s" % (n, "" if n == 1 else "s")
            out.append(Finding("expiring:%s" % where, "high", "Certificate for %s expires %s" % (where, soon),
                               "Hosts that renew by themselves do it weeks ahead. This close to the end, renewal is failing.",
                               kind="condition", evidence=lines, group=_group(host)))
    if first and not ok:
        raise Blind(first)
    return out
