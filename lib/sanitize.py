"""Outside text is hostile all the way to the inbox.

Extension names, process names, email subjects and API strings are written by
other people. Before any of it reaches a notification, an email or the status
page it loses its control characters, gets a length cap and has its URLs
defanged so nothing in a report is one click from a lure.
"""
import re
import unicodedata

_URL = re.compile(r"\b(https?|ftp)://([^\s/<>\"']+)([^\s<>\"']*)", re.I)
_CRED = re.compile(r"(\b[a-z][a-z0-9+.-]*://)[^/\s@]+@", re.I)
_DROP = ("Cc", "Cf", "Cs", "Co", "Cn")


def strip_controls(text):
    out = []
    for ch in str(text):
        if ch in "\n\r\t":
            out.append(" ")
        elif unicodedata.category(ch) in _DROP:
            continue
        else:
            out.append(ch)
    return "".join(out)


def mask_credentials(text):
    """scheme://user:secret@host becomes scheme://***@host."""
    return _CRED.sub(r"\1***@", str(text))


def defang(text):
    def sub(m):
        scheme = m.group(1).lower().replace("http", "hxxp").replace("ftp", "fxp")
        return "%s://%s%s" % (scheme, m.group(2).replace(".", "[.]"), m.group(3))
    return _URL.sub(sub, mask_credentials(text))


def clean(text, limit=200):
    s = " ".join(strip_controls(text).split())
    s = defang(s)
    if len(s) > limit:
        s = s[:max(1, limit - 1)].rstrip() + "\u2026"
    return s
