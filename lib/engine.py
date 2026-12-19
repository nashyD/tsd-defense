"""The runner. One tick decides what is due, runs it, triages and delivers.

Every check ends in one of three states:
  ok       it saw clearly and found nothing new
  finding  it saw clearly and has something to say
  blind    it could not see; it creates no findings and closes none

A check runs inside a database savepoint. If it goes blind halfway, whatever
it wrote to its baselines is rolled back, so a change it had already noticed
is found again on the next good run and is never lost.
"""
import fcntl
import importlib
import json
import os
import pkgutil
import signal
import threading
import time
import traceback
from contextlib import contextmanager
from pathlib import Path

from . import RANK, baseline, config, deliver, registry, state, status, util
from .registry import Finding
from .sanitize import clean
from .util import Blind, TimeLimit

# How long a check may go without a good run, in awake seconds, before it
# counts as stale. Daily work should succeed within a day of awake time.
AWAKE_INTERVAL = {"quick": 900, "hourly": 3600, "daily": 8 * 3600, "weekly": 56 * 3600}
STAGES = ("quick", "hourly", "daily", "weekly")
BURST = 10
EVENT_QUIET_SECONDS = 24 * 3600
CONDITION_QUIET_SECONDS = 6 * 3600


def load_checks():
    """Import every module in checks/. One that fails to import is reported
    and the rest still run."""
    import checks
    failed = []
    for m in sorted(pkgutil.iter_modules(checks.__path__), key=lambda m: m.name):
        try:
            importlib.import_module("checks." + m.name)
        except Exception as e:
            failed.append((m.name, "%s: %s" % (type(e).__name__, e)))
    return failed


class Env(object):
    """What one run shares: the database, config, and the injectable doors to
    the outside world (commands, HTTP, clocks). Tests swap the doors."""

    def __init__(self, db, cfg, paths, run=None, http=None, home=None, clock=None, awake=None, smtp=None, root=None):
        self.db, self.cfg, self.paths = db, cfg, paths
        self.run = run or util.run_cmd
        self.http = http or util.http_request
        self.smtp = smtp or deliver.smtp_send
        self.home = Path(home) if home else Path.home()
        self.root = Path(root) if root else Path("/")
        self.clock = clock or time.time
        self.awake = awake or util.awake_seconds
        self.boot = 0
        self.cache = {}
        self._net = None

    def now(self):
        return int(self.clock())

    def log(self, msg):
        try:
            self.paths.logs.mkdir(parents=True, exist_ok=True)
            with open(str(self.paths.logs / "run.log"), "a") as f:
                f.write("%s %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.now())), msg))
        except OSError:
            pass

    def network_ok(self):
        """Fetch a control URL once per run. Without it, network checks report
        blind and raise nothing about sites or records."""
        if self._net is None:
            n = self.cfg["network"]
            try:
                code, body, _ = self.http(n["control_url"], timeout=8)
                self._net = code == 200 and n["control_text"].encode() in body
            except Blind:
                self._net = False
        return self._net


class Ctx(object):
    """What a check is handed."""

    def __init__(self, env, chk):
        self.env, self.check = env, chk
        self.now = env.now()
        self.home = env.home
        self.cache = env.cache
        self.blind_parts = {}

    def path(self, p):
        """Resolve "~/x" under the home folder and "/x" under the system root.
        Checks always go through this, so tests can point both at a sandbox."""
        p = str(p)
        if p == "~" or p.startswith("~/"):
            return self.home / p[2:]
        return self.env.root / p.lstrip("/")

    def opt(self, section, key, default=None):
        return self.env.cfg.get(section, {}).get(key, default)

    def run(self, cmd, timeout=20, input=None, env=None):
        if env:
            return self.env.run(cmd, timeout=timeout, input=input, env=env)
        return self.env.run(cmd, timeout=timeout, input=input)

    def http(self, url, **kw):
        return self.env.http(url, **kw)

    def http_json(self, url, **kw):
        code, body, _ = self.env.http(url, **kw)
        try:
            return code, json.loads(body.decode("utf-8", "replace"))
        except ValueError:
            raise Blind("the answer was not JSON (HTTP %s)" % code)

    def keychain(self, service):
        return util.keychain(service, self.env.run)

    def expect(self, cond, reason):
        util.expect(cond, reason)

    def diff(self, name, current, part=""):
        return baseline.diff(self.env.db, self.check.id, name, part, current, self.now)

    def known(self, name, part=""):
        """Every key the baseline has ever held for this name, gone or not,
        as it stood before this run's diff."""
        rows = self.env.db.execute("SELECT key FROM baseline WHERE check_id=? AND name=? AND part=?",
                                   (self.check.id, name, part)).fetchall()
        return set(r[0] for r in rows)

    def blind_part(self, part, reason):
        """One source failed and the others are fine. Its baseline is left
        alone and the check is shown as partly blind."""
        self.blind_parts[str(part)] = clean(reason, 120)

    def get(self, k, default=None):
        return state.kv_get(self.env.db, self.check.id, k, default)

    def put(self, k, v):
        state.kv_set(self.env.db, self.check.id, k, v)

    def listdir(self, path):
        """Names in a folder. A folder that does not exist is an empty answer;
        one that cannot be read is blind."""
        try:
            return sorted(os.listdir(str(path)))
        except (FileNotFoundError, NotADirectoryError):
            return []
        except OSError as e:
            raise Blind("cannot list %s (%s)" % (os.path.basename(str(path)) or str(path), type(e).__name__))


@contextmanager
def time_limit(seconds):
    if threading.current_thread() is not threading.main_thread() or not hasattr(signal, "SIGALRM"):
        yield
        return

    def on_alarm(signum, frame):
        raise TimeLimit()

    old = signal.signal(signal.SIGALRM, on_alarm)
    signal.setitimer(signal.ITIMER_REAL, max(1, seconds))
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


def run_check(env, chk):
    """Run one check and triage what it found. Returns (state, new finding ids)."""
    db = env.db
    ctx = Ctx(env, chk)
    b = env.cfg["budget"]
    budget = chk.budget or (b["quick_seconds"] if chk.every == "quick" else b["seconds"])
    started = time.time()
    st, reason, new_ids = "ok", "", []
    db.execute("SAVEPOINT run_check")
    try:
        if chk.net and not env.network_ok():
            raise Blind("no network")
        with time_limit(budget):
            found = list(chk.fn(ctx) or [])
        for f in found:
            if not isinstance(f, Finding):
                raise TypeError("a check must return Finding objects")
        new_ids = triage(env, chk, found, partial=bool(ctx.blind_parts))
    except Blind as e:
        st, reason = "blind", clean(str(e), 160)
    except TimeLimit:
        st, reason = "blind", "timed out after %d seconds" % budget
    except Exception as e:
        st, reason = "blind", clean("error: %s: %s" % (type(e).__name__, e), 160)
        env.log("check %s failed:\n%s" % (chk.id, traceback.format_exc()))
    if st == "blind":
        db.execute("ROLLBACK TO run_check")
        new_ids = []
    db.execute("RELEASE run_check")
    _record(env, chk, st, reason, ctx.blind_parts, time.time() - started)
    return st, new_ids


def _record(env, chk, st, reason, parts, duration):
    db, now = env.db, env.now()
    row = db.execute("SELECT * FROM checks WHERE check_id=?", (chk.id,)).fetchone()
    last_ok = row["last_ok"] if row else None
    last_ok_awake = row["last_ok_awake"] if row else None
    last_ok_boot = row["last_ok_boot"] if row else None
    blind_since = row["blind_since"] if row else None
    blind_reported = row["blind_reported"] if row else 0
    if st == "blind":
        blind_since = blind_since or now
    else:
        last_ok, last_ok_awake, last_ok_boot = now, env.awake(), env.boot
        if parts:
            st = "partial"
            reason = "; ".join("%s: %s" % (k, v) for k, v in sorted(parts.items()))[:300]
            blind_since = blind_since or now
        else:
            open_n = db.execute("SELECT COUNT(*) FROM findings WHERE check_id=? AND status='open'", (chk.id,)).fetchone()[0]
            st = "finding" if open_n else "ok"
            reason, blind_since, blind_reported = "", None, 0
    db.execute("INSERT OR REPLACE INTO checks (check_id, state, reason, last_run, last_ok, last_ok_awake, "
               "last_ok_boot, blind_since, blind_reported, duration) VALUES (?,?,?,?,?,?,?,?,?,?)",
               (chk.id, st, reason, now, last_ok, last_ok_awake, last_ok_boot, blind_since, blind_reported, duration))


def _ignored(db, rules, check_id, fp, title):
    low = title.lower()
    for r in rules:
        if r["check_id"] and r["check_id"] != check_id:
            continue
        hit = (r["fp"] == fp) if r["fp"] else bool(r["pattern"]) and r["pattern"].lower() in low
        if hit:
            db.execute("UPDATE ignores SET hits=hits+1 WHERE id=?", (r["id"],))
            return True
    return False


def _incident_key(grp):
    if grp.get("incident"):
        return grp["incident"]
    for kind in ("signer", "app", "project"):
        if grp.get(kind):
            return "%s:%s" % (kind, grp[kind])
    return None


def _attach_incident(db, fid, grp, now):
    key = _incident_key(grp)
    if not key:
        return
    kind = key.split(":", 1)[0]
    row = db.execute("SELECT id FROM incidents WHERE key=? AND last_seen>=? ORDER BY id DESC",
                     (key, now - 3600)).fetchone()
    if row:
        iid = row[0]
        db.execute("UPDATE incidents SET last_seen=? WHERE id=?", (now, iid))
    else:
        label = grp.get("label") or grp.get("signer_name") or key.split(":", 1)[1]
        if kind == "app" or (kind == "signer" and grp.get("app")):
            label = grp.get("label") or os.path.basename(str(grp.get("app", ""))) or label
        iid = db.execute("INSERT INTO incidents (key, kind, label, first_seen, last_seen) VALUES (?,?,?,?,?)",
                         (key, kind, clean(label, 80), now, now)).lastrowid
    db.execute("UPDATE findings SET incident_id=? WHERE id=?", (iid, fid))


def triage(env, chk, found, partial=False):
    """Merge a healthy check's findings into the ledger. Returns ids that are new."""
    db, now = env.db, env.now()
    cap = env.cfg.get("checks", {}).get(chk.id, {}).get("max_severity")
    rules = db.execute("SELECT * FROM ignores WHERE expires IS NULL OR expires > ?", (now,)).fetchall()
    os_until = int(state.meta_get(db, "os_update_until", "0") or 0)
    os_build = state.meta_get(db, "os_update_build", "")
    seen, new_ids = set(), []
    for f in found:
        sev = f.severity
        if cap and RANK[sev] < RANK[cap]:
            sev = cap
        title, detail = clean(f.title, 160), clean(f.detail, 600)
        evidence = [[clean(a, 40), clean(v, 300)] for a, v in f.evidence][:20]
        grp = dict((clean(k, 30), clean(v, 200) if isinstance(v, str) else v) for k, v in f.group.items())
        if grp.get("apple") and now < os_until:
            # A macOS update renames and re-signs system pieces. Tell it once.
            sev, grp["incident"], grp["label"] = "note", "osupdate:%s" % os_build, os_build
        fp = util.sha(chk.id, f.key)
        seen.add(fp)
        if _ignored(db, rules, chk.id, fp, title):
            continue
        ev, gj, advice = json.dumps(evidence), json.dumps(grp, sort_keys=True), clean(f.advice, 200)
        row = db.execute("SELECT * FROM findings WHERE fp=?", (fp,)).fetchone()
        if row is None:
            fid = db.execute(
                "INSERT INTO findings (fp, check_id, key, severity, kind, title, detail, evidence, grp, advice, "
                "status, first_seen, opened, last_seen) VALUES (?,?,?,?,?,?,?,?,?,?,'open',?,?,?)",
                (fp, chk.id, f.key, sev, f.kind, title, detail, ev, gj, advice, now, now, now)).lastrowid
            new_ids.append((fid, grp, sev))
            continue
        reopen = row["status"] == "closed" or (row["status"] == "snoozed" and now >= (row["snooze_until"] or 0))
        if reopen and f.kind == "event" and row["closed_at"] and now - row["closed_at"] < EVENT_QUIET_SECONDS:
            # The owner was told about this event within the day. A check that
            # keeps repeating it does not get to ring the bell again.
            reopen = False
        if reopen:
            # A condition that cleared and came straight back is flapping
            # (memory under load, a site on the edge). It is listed as open
            # again and does not ring a second time within the quiet window.
            flap = (f.kind == "condition" and row["status"] == "closed" and (row["alerted"] or row["reported"]) and row["closed_at"]
                    and now - row["closed_at"] < CONDITION_QUIET_SECONDS and RANK[sev] >= RANK[row["severity"]])
            quiet = 1 if flap else 0
            db.execute("UPDATE findings SET status='open', severity=?, kind=?, title=?, detail=?, evidence=?, grp=?, "
                       "advice=?, opened=?, last_seen=?, closed_at=NULL, snooze_until=NULL, alerted=?, reported=?, "
                       "told=?, incident_id=NULL, collapsed_into=NULL, reopened=reopened+1 WHERE id=?",
                       (sev, f.kind, title, detail, ev, gj, advice, now, now, quiet, quiet, quiet, row["id"]))
            if not flap:
                new_ids.append((row["id"], grp, sev))
        elif row["status"] == "closed":
            db.execute("UPDATE findings SET last_seen=? WHERE id=?", (now, row["id"]))
        else:
            db.execute("UPDATE findings SET last_seen=?, severity=?, title=?, detail=?, evidence=?, advice=? WHERE id=?",
                       (now, sev, title, detail, ev, advice, row["id"]))
    if not partial:
        # A healthy run that no longer reports a condition clears it.
        for r in db.execute("SELECT id, fp FROM findings WHERE check_id=? AND kind='condition' "
                            "AND status IN ('open','acked','snoozed')", (chk.id,)).fetchall():
            if r["fp"] not in seen:
                db.execute("UPDATE findings SET status='closed', closed_at=? WHERE id=?", (now, r["id"]))
    for fid, grp, sev in new_ids:
        db.execute("INSERT INTO raised (check_id, severity, at) VALUES (?,?,?)", (chk.id, sev, now))
    if len(new_ids) > BURST:
        _collapse(db, chk, new_ids, now)
    else:
        for fid, grp, sev in new_ids:
            _attach_incident(db, fid, grp, now)
    return [fid for fid, grp, sev in new_ids]


def _collapse(db, chk, new_ids, now):
    """More than ten new findings from one check in one run become one, with
    a count and three examples. The members stay in the ledger."""
    ids = [fid for fid, grp, sev in new_ids]
    top = min((sev for fid, grp, sev in new_ids), key=lambda s: RANK[s])
    marks = ",".join("?" * len(ids))
    titles = [r[0] for r in db.execute("SELECT title FROM findings WHERE id IN (%s) ORDER BY id LIMIT 3" % marks, ids)]
    key = "burst:%d" % now
    bid = db.execute(
        "INSERT INTO findings (fp, check_id, key, severity, kind, title, detail, status, first_seen, opened, last_seen) "
        "VALUES (?,?,?,?,'event',?,?,'open',?,?,?)",
        (util.sha(chk.id, key), chk.id, key, top, clean("%s: %d changes at once" % (chk.title, len(ids)), 160),
         clean("For example: %s. The full list is in `show`." % "; ".join(titles), 600), now, now, now)).lastrowid
    db.execute("UPDATE findings SET collapsed_into=? WHERE id IN (%s)" % marks, [bid] + ids)


def stale(env, chk, row):
    """True when a check has gone too long, in awake time, without a good run."""
    if row is None or row["last_ok"] is None:
        return True
    if row["last_ok_boot"] == env.boot and row["last_ok_awake"] is not None:
        age = env.awake() - row["last_ok_awake"]
    else:
        age = env.awake()  # awake time since this boot; an undercount, never an overcount
    return age > 3 * AWAKE_INTERVAL[chk.every]


def _note_boot(env):
    db, now = env.db, env.now()
    env.boot = util.boot_time(env.run)
    state.meta_set(db, "boot", env.boot)
    c = env.run(["/usr/bin/sw_vers", "-buildVersion"], timeout=5)
    build = c.out.strip() if c.ok else ""
    if build:
        prev = state.meta_get(db, "os_build")
        if prev and prev != build:
            state.meta_set(db, "os_update_until", now + 2 * 3600)
            state.meta_set(db, "os_update_build", build)
            env.log("macOS build changed from %s to %s" % (prev, build))
        if prev != build:
            state.meta_set(db, "os_build", build)


def enabled(cfg, chk):
    if chk.tier not in cfg["tiers"]:
        return False
    return cfg["checks"].get(chk.id, {}).get("enabled") is not False


def _due(env, chk, now, daily_due, weekly_due):
    if chk.every == "quick":
        return True
    if chk.every == "hourly":
        row = env.db.execute("SELECT last_run FROM checks WHERE check_id=?", (chk.id,)).fetchone()
        return row is None or row[0] is None or now - row[0] >= 3300
    return daily_due if chk.every == "daily" else weekly_due


def _housekeeping(env):
    db, now = env.db, env.now()
    month = now - 30 * 86400
    db.execute("DELETE FROM findings WHERE status='closed' AND closed_at < ?", (month,))
    db.execute("DELETE FROM deliveries WHERE (delivered_at IS NOT NULL OR gave_up=1) AND created < ?", (month,))
    db.execute("DELETE FROM runs WHERE started < ?", (month,))
    db.execute("DELETE FROM incidents WHERE last_seen < ? AND id NOT IN "
               "(SELECT incident_id FROM findings WHERE incident_id IS NOT NULL)", (month,))
    db.execute("DELETE FROM raised WHERE at < ?", (now - 90 * 86400,))
    db.execute("DELETE FROM verdicts WHERE at < ?", (now - 90 * 86400,))
    db.execute("DELETE FROM ignores WHERE expires IS NOT NULL AND expires < ?", (month,))
    log = env.paths.logs / "run.log"
    try:
        if log.exists() and log.stat().st_size > 1024 * 1024:
            for i in (2, 1):
                older = env.paths.logs / ("run.log.%d" % i)
                if older.exists():
                    older.replace(env.paths.logs / ("run.log.%d" % (i + 1)))
            log.replace(env.paths.logs / "run.log.1")
        for f in env.paths.outbox.glob("*.txt"):
            if f.stat().st_mtime < month:
                f.unlink()
    except OSError:
        pass


def tick(paths, trigger="timer", only=None, force_daily=False, force_weekly=False, doors=None):
    """One scheduled run. Quick Mac checks go first and their alerts are
    delivered before any slower work starts."""
    paths.ensure()
    lock = open(str(paths.lock), "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return 0  # another run is in progress; the next tick will sweep again
    failed = load_checks()
    cfg, errors = config.load(paths.config, registry.SECTIONS, registry.CHECKS)
    db = state.open_db(paths.db)
    env = Env(db, cfg, paths, **(doors or {}))
    try:
        if errors:
            deliver.config_error(env, errors)
            status.write(env, config_errors=errors)
            env.log("config errors, nothing ran: %s" % "; ".join(errors))
            return 2
        now = env.now()
        run_id = db.execute("INSERT INTO runs (started, trigger) VALUES (?,?)", (now, trigger)).lastrowid
        _note_boot(env)
        db.execute("UPDATE runs SET boot=? WHERE id=?", (env.boot, run_id))
        for name, why in failed:
            deliver.self_finding(env, "load:" + name, "high", "A check module failed to load: %s" % name, why, "condition")
        if not failed:
            deliver.self_clear(env, "load:")
        lt = time.localtime(now)
        today, week = time.strftime("%Y-%m-%d", lt), time.strftime("%G-W%V", lt)
        sched = cfg["schedule"]
        daily_due = force_daily or (state.meta_get(db, "daily_done") != today and lt.tm_hour >= sched["daily_hour"])
        weekly_due = force_weekly or (daily_due and state.meta_get(db, "weekly_done") != week
                                      and lt.tm_wday >= sched["weekly_day"])
        counts = {"ok": 0, "blind": 0, "new": 0}
        for stage in STAGES:
            ran = False
            for chk in sorted(registry.CHECKS.values(), key=lambda c: c.id):
                if chk.every != stage:
                    continue
                if only is not None:
                    if chk.id not in only:
                        continue
                elif not (enabled(cfg, chk) and _due(env, chk, now, daily_due, weekly_due)):
                    continue
                st, new_ids = run_check(env, chk)
                counts["blind" if st == "blind" else "ok"] += 1
                counts["new"] += len(new_ids)
                ran = True
            if ran:
                deliver.urgent(env)
                deliver.flush(env)
        if only is None:
            if daily_due:
                deliver.daily_report(env)
                state.meta_set(db, "daily_done", today)
                deliver.heartbeat(env)
            if weekly_due:
                deliver.weekly_report(env)
                state.meta_set(db, "weekly_done", week)
        deliver.flush(env)
        _housekeeping(env)
        summary = "%d checks, %d blind, %d new" % (counts["ok"] + counts["blind"], counts["blind"], counts["new"])
        db.execute("UPDATE runs SET finished=?, summary=? WHERE id=?", (env.now(), summary, run_id))
        status.write(env)
        env.log("%s run: %s" % (trigger, summary))
        return 0
    finally:
        db.close()
        lock.close()
