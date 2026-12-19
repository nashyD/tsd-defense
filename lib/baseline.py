"""Baselines change only on complete answers.

A baseline is a set of keyed values, split into partitions by source (a team,
a project, a domain) so one failed source keeps its old data. The check passes
what it sees now; diff() updates the baseline and says what changed.

Rules, each one paid for by a false alarm in the first week:
  - The first complete answer for a partition is recorded silently.
  - A removal is reported after two complete runs in a row without the item,
    so a port that flaps or one bad page of an API raises nothing.
  - If a partition of four or more items loses more than half at once, that
    is reported as one mass drop on the first run. The removals themselves
    still wait for the second run.
  - An item that was removed and comes back is reported as returned.
"""
import json


class Diff(object):
    __slots__ = ("first", "added", "returned", "changed", "removed", "mass_drop")

    def __init__(self):
        self.first = False
        self.added = []      # keys never seen before
        self.returned = []   # keys seen before, gone, back again
        self.changed = []    # (key, old value, new value)
        self.removed = []    # keys missing on two complete runs in a row
        self.mass_drop = None  # (missing, total) on the run where most of a partition vanished

    def __bool__(self):
        return bool(self.added or self.returned or self.changed or self.removed or self.mass_drop)

    __nonzero__ = __bool__


def _text(v):
    return v if isinstance(v, str) else json.dumps(v, sort_keys=True)


def diff(db, check_id, name, part, current, now):
    """current: dict of key -> value, or any iterable of keys."""
    if isinstance(current, dict):
        cur = dict((str(k), _text(v)) for k, v in current.items())
    else:
        cur = dict((str(k), "") for k in current)
    part = str(part)
    d = Diff()
    where = (check_id, name, part)
    established = db.execute(
        "SELECT 1 FROM baseline_parts WHERE check_id=? AND name=? AND part=?", where).fetchone()
    if not established:
        db.execute("INSERT INTO baseline_parts (check_id, name, part, established) VALUES (?, ?, ?, ?)",
                   where + (now,))
        for k, v in cur.items():
            db.execute("INSERT OR REPLACE INTO baseline (check_id, name, part, key, value, first_seen, last_seen) "
                       "VALUES (?, ?, ?, ?, ?, ?, ?)", where + (k, v, now, now))
        d.first = True
        return d
    known = dict((r["key"], r) for r in db.execute(
        "SELECT key, value, missing_runs, active FROM baseline WHERE check_id=? AND name=? AND part=?", where))
    for k, v in cur.items():
        row = known.get(k)
        if row is None:
            d.added.append(k)
            db.execute("INSERT INTO baseline (check_id, name, part, key, value, first_seen, last_seen) "
                       "VALUES (?, ?, ?, ?, ?, ?, ?)", where + (k, v, now, now))
            continue
        if not row["active"]:
            d.returned.append(k)
        elif row["value"] != v:
            d.changed.append((k, row["value"], v))
        db.execute("UPDATE baseline SET value=?, last_seen=?, missing_runs=0, active=1 "
                   "WHERE check_id=? AND name=? AND part=? AND key=?", (v, now) + where + (k,))
    active = [k for k, r in known.items() if r["active"]]
    missing = [k for k in active if k not in cur]
    fresh = [k for k in missing if known[k]["missing_runs"] == 0]
    if len(active) >= 4 and len(missing) * 2 > len(active) and len(fresh) == len(missing):
        d.mass_drop = (len(missing), len(active))
    for k in missing:
        runs = known[k]["missing_runs"] + 1
        if runs >= 2:
            d.removed.append(k)
            db.execute("UPDATE baseline SET missing_runs=?, active=0 WHERE check_id=? AND name=? AND part=? AND key=?",
                       (runs,) + where + (k,))
        else:
            db.execute("UPDATE baseline SET missing_runs=? WHERE check_id=? AND name=? AND part=? AND key=?",
                       (runs,) + where + (k,))
    d.added.sort()
    d.returned.sort()
    d.removed.sort()
    return d
