"""DNS: where each domain points, and when its registration runs out.

  dns.records  NS, MX, TXT and DMARC records, and the address behind the name
  dns.expiry   days left on the registration, asked of the registry over RDAP

`dns.domains` is a list of names. Records are read with the system's dig, one
baseline per domain.

A hosting provider hands out a different address on every lookup, so a new
address alone means nothing. With `dns.provider_header` set (a header name and
a piece of its value), an address is judged by one request to the name: while
the answer still carries the provider's header, the address is whatever the
provider says it is and nothing is raised. Without it, the check learns the
pool of addresses and reports one it has never seen.
"""
import calendar
import json
import re
import time
from urllib.parse import quote

from lib import util
from lib.registry import Finding, check, section
from lib.util import Blind

section("dns", {"domains": [], "provider_header": {"name": "", "contains": ""}})

DIG = "/usr/bin/dig"
# IANA publishes which registry answers RDAP for which ending. The list is
# fetched about once a week and the request carries no domain name.
RDAP_LIST = "https://data.iana.org/rdap/dns.json"
RDAP_LIST_DAYS = 7
RETRY_PAUSE = 5    # seconds before the names whose connection dropped are asked again
RETRY_UNTIL = 200  # no second try once the lookups have run this long, so a slow network never costs the whole check
_pause, _clock = time.sleep, time.monotonic
# (baseline key, record type, name prefix)
LOOKUPS = (("NS", "NS", ""), ("MX", "MX", ""), ("TXT", "TXT", ""), ("DMARC", "TXT", "_dmarc."))
SEVERITY = {"NS": "urgent", "MX": "urgent", "TXT": "high", "DMARC": "high"}
WORDS = {"NS": "Name server (NS) records", "MX": "Mail (MX) records", "TXT": "TXT records", "DMARC": "The DMARC record"}
MEANS = {
    "NS": "Whoever runs the name servers decides where the whole domain points.",
    "MX": "Mail for the domain is delivered to the servers these records name.",
    "TXT": "TXT records prove ownership to other services and say who may send mail as the domain.",
    "DMARC": "DMARC tells other mail servers what to do with mail that fakes the domain.",
}
_NAME = re.compile(r"^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")
_STATUS = re.compile(r"status:\s*([A-Z]+)")
_DATE = re.compile(r"^(\d{4})-(\d\d)-(\d\d)[Tt ](\d\d):(\d\d):(\d\d)(?:\.\d+)?\s*(Z|z|[+-]\d\d:?\d\d)?$")


def _domains(ctx):
    """The configured names. One that is not a domain name never reaches a
    command line; it is a blind part."""
    out = []
    for raw in ctx.opt("dns", "domains", []) or []:
        name = str(raw).strip().lower().rstrip(".")
        if not _NAME.match(name):
            ctx.blind_part(name[:60] or "(empty)", "not a domain name")
        elif name not in out:
            out.append(name)
    return out


def _group(domain):
    return {"project": "domain/%s" % domain}


# ----------------------------------------------------------------- records

def _ask(ctx, form, rtype, name):
    c = ctx.run([DIG] + form + ["+time=5", "+tries=1", rtype, name], timeout=15)
    if c.rc == 127:
        raise Blind("dig is not available")
    if c.timed_out or c.rc == 9 or "connection timed out" in (c.out or ""):
        raise Blind("dig timed out")
    if c.rc != 0:
        raise Blind("dig could not get an answer (exit %d)" % c.rc)
    return c.out or ""


def _dig(ctx, rtype, name):
    """Sorted answers for one lookup. An empty list is a real "no such
    record"; a timeout or a failed lookup is blind."""
    lines = [l.strip() for l in _ask(ctx, ["+short"], rtype, name).splitlines()]
    lines = [l for l in lines if l and not l.startswith(";")]
    if not lines:
        # The short form prints nothing for a server failure, the same as for
        # "no such record". The status line tells the two apart.
        status = _STATUS.search(_ask(ctx, ["+noall", "+comments"], rtype, name))
        ctx.expect(status, "dig gave no status")
        ctx.expect(status.group(1) in ("NOERROR", "NXDOMAIN"), "the DNS server answered %s" % status.group(1))
    if rtype in ("NS", "MX", "A"):
        lines = [l.lower() for l in lines]
    return sorted(set(lines))


def _provider(ctx):
    h = ctx.opt("dns", "provider_header", {}) or {}
    name, piece = str(h.get("name") or "").strip().lower(), str(h.get("contains") or "").strip().lower()
    return (name, piece) if name and piece else None


def _answers_as_provider(ctx, domain, header):
    """Does the host behind the name still answer with the provider's header?
    Redirects are not followed: the answer judged is the host's own. Plain
    HTTP is the fallback, because a host that took the name over rarely has a
    certificate for it."""
    for scheme in ("https", "http"):
        try:
            headers = ctx.http("%s://%s/" % (scheme, domain), timeout=15, follow=False)[2]
        except Blind:
            continue
        return header[1] in str((headers or {}).get(header[0], "")).lower()
    raise Blind("the host did not answer, so its address could not be judged")


def _records(ctx, out, domain, rec):
    d = ctx.diff("records", rec, part=domain)
    for label, old_text, new_text in d.changed:
        old, new = json.loads(old_text), rec[label]
        lines = [("Domain", domain)]
        lines += [("Added", v) for v in new if v not in old][:6]
        lines += [("Removed", v) for v in old if v not in new][:6]
        out.append(Finding("chg:%s:%s:%s" % (domain, label, util.sha(new_text)), SEVERITY[label],
                           "%s changed for %s" % (WORDS[label], domain), MEANS[label], evidence=lines, group=_group(domain)))
    for label, title in [(l, "appeared on") for l in d.added] + [(l, "came back on") for l in d.returned]:
        out.append(Finding("new:%s:%s:%s" % (domain, label, util.sha(json.dumps(rec[label]))), SEVERITY[label],
                           "%s %s %s" % (WORDS[label], title, domain), MEANS[label],
                           evidence=[("Domain", domain)] + [("Now", v) for v in rec[label][:6]], group=_group(domain)))
    for label in d.removed:
        out.append(Finding("gone:%s:%s" % (domain, label), SEVERITY[label],
                           "%s vanished from %s" % (WORDS[label], domain),
                           "Two runs in a row found none. " + MEANS[label], evidence=[("Domain", domain)], group=_group(domain)))
    if d.mass_drop:
        out.append(Finding("drop:%s" % domain, "high", "%d of %d kinds of DNS record vanished from %s at once" % (d.mass_drop + (domain,)),
                           "Removals are confirmed on the next run.", group=_group(domain)))


_DMARC = re.compile(r'^"?\s*v\s*=\s*DMARC1\b', re.I)
# Labels a registry puts in front of a country code: co.uk, com.au, org.nz.
_SECOND = frozenset(("ac", "co", "com", "edu", "go", "gob", "gov", "ltd", "me", "ne", "net", "nom", "or", "org", "plc", "sch"))


def _registry_name(name):
    """Whether a two-label name looks like one a registry hands names out
    under, such as co.uk. A record there would cover nobody's mail, so it is
    not asked for. This goes by the shape of the name and knows no list."""
    labels = name.split(".")
    return len(labels) == 2 and len(labels[1]) == 2 and labels[0] in _SECOND


def _no_dmarc(ctx, domain, own):
    """A standing note when neither the name nor a parent of it publishes a
    DMARC record, or None. A mail server asks at the name and then walks up,
    so a record on example.com covers shop.example.com."""
    asked = ["_dmarc." + domain]
    found = any(_DMARC.match(a) for a in own)
    labels = domain.split(".")
    for i in range(1, len(labels) - 1):
        parent = ".".join(labels[i:])
        if found or _registry_name(parent):
            break
        asked.append("_dmarc." + parent)
        found = any(_DMARC.match(a) for a in _dig(ctx, "TXT", asked[-1]))
    if found:
        return None
    return Finding("no-dmarc:%s" % domain, "note", "%s has no DMARC record" % domain,
                   "Without one, other mail servers have no instruction for mail that fakes this domain, and you get "
                   "no reports of it. This note stays until a record is published.",
                   kind="condition", group=_group(domain), evidence=[("Domain", domain), ("Looked up", ", ".join(asked))],
                   advice="Publish a TXT record at _dmarc.%s that starts with v=DMARC1. The playbook has a safe "
                          "first one. If the name sits on a domain that belongs to someone else, such as a hosting "
                          "company's, the record is theirs to publish and you can ignore this note." % domain)


def _pool(ctx, out, domain, addrs):
    """No provider header to ask for. Every address ever seen is remembered,
    so rotation among known ones is quiet and a stranger is reported once."""
    d = ctx.diff("pool", addrs, part=domain)
    if d.added:
        out.append(Finding("addr:%s:%s" % (domain, util.sha(json.dumps(d.added))), "high",
                           "%s points at an address not seen before" % domain,
                           "Set dns.provider_header and a provider that hands out new addresses stays quiet.",
                           evidence=[("Domain", domain)] + [("New", a) for a in d.added[:6]]
                           + [("All addresses now", ", ".join(addrs[:6]))], group=_group(domain)))


def _address(ctx, out, domain, addrs, header):
    if not header:
        return _pool(ctx, out, domain, addrs)
    cur = {}
    if addrs:
        try:
            cur["A"] = "provider:%s=%s" % header if _answers_as_provider(ctx, domain, header) else addrs
        except Blind as e:
            # The address baseline is left alone, so the change is judged on the next good run.
            ctx.blind_part("%s address" % domain, str(e))
            return
    d = ctx.diff("address", cur, part=domain)
    now = cur.get("A")
    before = [old for _, old, _ in d.changed] + ["" for _ in d.added + d.returned]
    if before and isinstance(now, list):
        lines = [("Domain", domain), ("Addresses now", ", ".join(now[:6]))]
        if before[0].startswith("["):
            lines.append(("Before", ", ".join(json.loads(before[0])[:6])))
        lines.append(("Provider header", "%s does not contain %s" % header))
        title = "%s no longer answers as its provider" % domain if before[0].startswith("provider:") \
            else "The address of %s changed and it does not answer as its provider" % domain
        out.append(Finding("addr:%s:%s" % (domain, util.sha(json.dumps(now))), "high", title,
                           "The name points somewhere that does not answer like the provider it is hosted with.",
                           evidence=lines, group=_group(domain)))
    if d.removed:
        out.append(Finding("addr-gone:%s" % domain, "note", "The address (A record) of %s is gone" % domain, group=_group(domain)))


@check("dns.records", every="daily", net=True, tier="sites", title="DNS records")
def records(ctx):
    domains = _domains(ctx)
    if not domains:
        return []
    header = _provider(ctx)
    out, ok, first = [], 0, ""
    for domain in domains:
        try:
            rec = {}
            for label, rtype, prefix in LOOKUPS:
                found = _dig(ctx, rtype, prefix + domain)
                if found:
                    rec[label] = found
            addrs = _dig(ctx, "A", domain)
            ctx.expect(rec or addrs, "no records came back at all")
        except Blind as e:
            ctx.blind_part(domain, str(e))
            first = first or str(e)
            continue
        ok += 1
        try:
            note = _no_dmarc(ctx, domain, rec.get("DMARC", []))
        except Blind as e:
            # Only the standing note is unknown, and a note that is open
            # stays open. The records of this domain are still judged.
            ctx.blind_part("%s DMARC" % domain, str(e))
            note = None
        if note:
            out.append(note)
        _records(ctx, out, domain, rec)
        _address(ctx, out, domain, addrs, header)
    if first and not ok:
        raise Blind(first)
    return out


# ------------------------------------------------------------------ expiry

def _when(text):
    """Seconds since 1970 for an RDAP date, or None."""
    m = _DATE.match(text.strip())
    if not m:
        return None
    y, mo, d, hh, mm, ss, zone = m.groups()
    try:
        t = calendar.timegm((int(y), int(mo), int(d), int(hh), int(mm), int(ss), 0, 0, 0))
    except (ValueError, OverflowError):
        return None
    if zone and zone not in ("Z", "z"):
        sign = 1 if zone[0] == "+" else -1
        digits = zone[1:].replace(":", "")
        t -= sign * (int(digits[:2]) * 3600 + int(digits[2:]) * 60)
    return t


def _read_list(body):
    """{ending: the registry's RDAP address} from IANA's list, or None."""
    try:
        data = json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        return None
    if not isinstance(data, dict) or not isinstance(data.get("services"), list):
        return None
    servers = {}
    for entry in data["services"]:
        if not (isinstance(entry, list) and len(entry) == 2 and isinstance(entry[0], list) and isinstance(entry[1], list)):
            return None
        urls = [u for u in entry[1] if isinstance(u, str) and u.startswith("https://")]
        if not urls:
            continue
        for ending in entry[0]:
            if isinstance(ending, str) and ending:
                servers[ending.lower().strip(".")] = urls[0] if urls[0].endswith("/") else urls[0] + "/"
    return servers or None


def _servers(ctx):
    """Which registry answers for which ending. A kept copy is used for a week,
    and an older copy is still better than none when IANA cannot be reached."""
    kept = ctx.get("rdap_servers")
    kept = kept if isinstance(kept, dict) and isinstance(kept.get("map"), dict) and kept["map"] else None
    if kept and 0 <= ctx.now - kept.get("at", 0) < RDAP_LIST_DAYS * 86400:
        return kept["map"]
    servers = None
    try:
        code, body, _ = ctx.http(RDAP_LIST, headers={"Accept": "application/json"}, timeout=20)
        servers = _read_list(body) if code == 200 else None
    except Blind:
        if not kept:
            raise
    if servers:
        ctx.put("rdap_servers", {"at": ctx.now, "map": servers})
        return servers
    if kept:
        return kept["map"]
    raise Blind("IANA's list of RDAP servers could not be read")


def _server(servers, name):
    """The registry's RDAP address for a name: the longest listed ending wins."""
    labels = name.split(".")
    for i in range(1, len(labels)):
        base = servers.get(".".join(labels[i:]))
        if base:
            return base
    return None


class _Dropped(Blind):
    """The connection failed before the registry gave any answer."""


def _expiry(ctx, name, servers):
    """When one registered name expires. None when the registry has no such name."""
    base = _server(servers, name)
    if not base:
        raise Blind("the registry for .%s publishes no RDAP service" % name.rsplit(".", 1)[-1])
    try:
        code, body, _ = ctx.http(base + "domain/" + quote(name, safe=""), headers={"Accept": "application/rdap+json"}, timeout=20)
    except Blind as e:
        raise _Dropped(str(e))
    if code == 404:
        return None
    if code == 429:
        raise Blind("RDAP's rate limit was reached")
    ctx.expect(code == 200, "RDAP answered HTTP %d" % code)
    try:
        data = json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        raise Blind("RDAP's answer was not JSON")
    ctx.expect(isinstance(data, dict) and isinstance(data.get("events"), list), "RDAP's answer changed shape")
    ctx.expect(str(data.get("ldhName") or name).lower().rstrip(".") == name, "RDAP answered for a different name")
    for ev in data["events"]:
        if isinstance(ev, dict) and str(ev.get("eventAction", "")).lower() == "expiration":
            when = _when(str(ev.get("eventDate", "")))
            ctx.expect(when is not None, "RDAP's expiry date could not be read")
            return when
    raise Blind("RDAP gave no expiry date for this domain")


def _registration(ctx, domain, memo, servers):
    """(registered name, when it expires). RDAP knows registered names only,
    so for a name under one, labels are dropped from the left until it answers."""
    name = domain
    while True:
        if name not in memo:
            try:
                memo[name] = _expiry(ctx, name, servers)
            except _Dropped:
                raise
            except Blind:
                if name == domain:
                    raise
                memo[name] = None
        if memo[name] is not None:
            return name, memo[name]
        if name.count(".") < 2:
            raise Blind("RDAP has no record of this domain (HTTP 404)")
        name = name.split(".", 1)[1]


def _registrations(ctx, domains, servers):
    """{domain: (registered name, when it expires)}, with a Blind in place of
    the pair for a domain that could not be read.

    A registry sometimes closes the connection without an answer, more often
    when several names are asked in a row. Those names are asked once more
    after all the others. Any answer, a refusal included, is final."""
    memo, got, todo, began = {}, {}, domains, _clock()
    for last in (False, True):
        dropped = []
        for domain in todo:
            if last and _clock() - began > RETRY_UNTIL:
                break
            try:
                got[domain] = _registration(ctx, domain, memo, servers)
            except Blind as e:
                got[domain] = e
                if isinstance(e, _Dropped):
                    dropped.append(domain)
        if last or not dropped:
            break
        todo = dropped
        _pause(RETRY_PAUSE)
    return got


@check("dns.expiry", every="daily", net=True, tier="sites", title="Domain registration expiry")
def expiry(ctx):
    domains = _domains(ctx)
    if not domains:
        return []
    out, ok, first, told = [], 0, "", set()
    got = _registrations(ctx, domains, _servers(ctx))
    for domain in domains:
        if isinstance(got[domain], Blind):
            ctx.blind_part(domain, str(got[domain]))
            first = first or str(got[domain])
            continue
        name, expires = got[domain]
        ok += 1
        days = (expires - ctx.now) / 86400.0
        if days >= 30 or name in told:
            continue
        told.add(name)
        n = int(abs(days))
        count = "%d day%s" % (n, "" if n == 1 else "s")
        if days < 0:
            title = "Domain %s expired %s" % (name, "%s ago" % count if n else "today")
        else:
            title = "Domain %s expires %s" % (name, "in %s" % count if n else "within a day")
        # Two keys, so crossing from a month to a week is a new alert.
        out.append(Finding(("week:%s" if days < 7 else "month:%s") % name, "urgent" if days < 7 else "high", title,
                           "When a registration lapses the site and the mail stop, and later anyone can register the name.",
                           kind="condition", group=_group(name),
                           evidence=[("Domain", name), ("Expires", time.strftime("%Y-%m-%d", time.gmtime(expires))),
                                     ("Source", "the registry, over RDAP")]))
    if first and not ok:
        raise Blind(first)
    return out
