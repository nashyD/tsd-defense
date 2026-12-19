"""One JSON config file. Unknown keys are errors, so a typo cannot silently
turn a check off. Secrets never live here: the config names Keychain items."""
import copy
import json

from . import SEVERITIES
from .registry import TIERS

CORE = {
    "tiers": ["mac"],
    "schedule": {"daily_hour": 7, "weekly_day": 0},
    "network": {"control_url": "https://captive.apple.com/hotspot-detect.html", "control_text": "Success"},
    "budget": {"quick_seconds": 60, "seconds": 300},
    "deliver": {
        "mode": "live",
        "notification": True,
        "email": {"enabled": False, "provider": "resend", "from": "", "to": "", "keychain_service": "",
                  "smtp_host": "", "smtp_port": 465, "smtp_user": ""},
        "webhook": {"enabled": False, "keychain_service": ""},
        "heartbeat_keychain_service": "",
    },
    "checks": {},
}
CHECK_KEYS = {"enabled": bool, "max_severity": str}


def _merge(defaults, given, where, errors):
    out = copy.deepcopy(defaults)
    if not isinstance(given, dict):
        errors.append("%s must be an object" % (where or "config"))
        return out
    for k, v in given.items():
        path = "%s.%s" % (where, k) if where else k
        if k not in defaults:
            errors.append("unknown key %s" % path)
            continue
        d = defaults[k]
        if isinstance(d, dict) and d:
            out[k] = _merge(d, v, path, errors)
        elif d is None:
            out[k] = v
        elif isinstance(d, bool) or isinstance(v, bool):
            if not (isinstance(d, bool) and isinstance(v, bool)):
                errors.append("%s must be %s" % (path, "true or false" if isinstance(d, bool) else type(d).__name__))
            else:
                out[k] = v
        elif isinstance(d, (int, float)) and isinstance(v, (int, float)):
            out[k] = v
        elif isinstance(v, type(d)):
            out[k] = v
        else:
            errors.append("%s must be a %s" % (path, type(d).__name__))
    return out


def load(path, sections, checks):
    """Return (config, errors). A missing file is a valid config: Mac checks
    with notifications and no accounts."""
    defaults = copy.deepcopy(CORE)
    for name, d in sections.items():
        defaults[name] = copy.deepcopy(d)
    errors = []
    try:
        with open(str(path)) as f:
            given = json.load(f)
    except FileNotFoundError:
        given = {}
    except ValueError as e:
        return defaults, ["config.json is not valid JSON: %s" % e]
    except OSError as e:
        return defaults, ["config.json cannot be read (%s)" % type(e).__name__]
    given_checks = given.pop("checks", {}) if isinstance(given, dict) else {}
    cfg = _merge(defaults, given, "", errors)
    cfg["checks"] = {}
    if not isinstance(given_checks, dict):
        errors.append("checks must be an object")
        given_checks = {}
    for cid, opts in given_checks.items():
        if cid not in checks:
            errors.append("unknown check %s" % cid)
            continue
        if not isinstance(opts, dict):
            errors.append("checks.%s must be an object" % cid)
            continue
        for k, v in opts.items():
            if k not in CHECK_KEYS:
                errors.append("unknown key checks.%s.%s" % (cid, k))
            elif not isinstance(v, CHECK_KEYS[k]):
                errors.append("checks.%s.%s has the wrong type" % (cid, k))
            elif k == "max_severity" and v not in SEVERITIES:
                errors.append("checks.%s.max_severity must be one of %s" % (cid, ", ".join(SEVERITIES)))
        cfg["checks"][cid] = dict(opts)
    for t in cfg["tiers"]:
        if t not in TIERS:
            errors.append("unknown tier %s" % t)
    if cfg["deliver"]["mode"] not in ("live", "outbox"):
        errors.append("deliver.mode must be live or outbox")
    hour = cfg["schedule"]["daily_hour"]
    if not (isinstance(hour, int) and 0 <= hour <= 23):
        errors.append("schedule.daily_hour must be 0 to 23")
    return cfg, errors
