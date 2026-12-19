"""State is one SQLite file in WAL mode. Findings, deliveries, runs and
baselines share it, so a step either happened or it did not, and `ack` can run
from the command line while a scheduled run is writing."""
import json
import os
import sqlite3
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY,
  fp TEXT UNIQUE NOT NULL,
  check_id TEXT NOT NULL,
  key TEXT NOT NULL,
  severity TEXT NOT NULL,
  kind TEXT NOT NULL,
  title TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  evidence TEXT NOT NULL DEFAULT '[]',
  grp TEXT NOT NULL DEFAULT '{}',
  advice TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open',
  first_seen INTEGER NOT NULL,
  opened INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  closed_at INTEGER,
  snooze_until INTEGER,
  incident_id INTEGER,
  collapsed_into INTEGER,
  alerted INTEGER NOT NULL DEFAULT 0,
  reported INTEGER NOT NULL DEFAULT 0,
  told INTEGER NOT NULL DEFAULT 0,
  reopened INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS findings_by_status ON findings (status, check_id);
CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY, key TEXT NOT NULL, kind TEXT NOT NULL, label TEXT NOT NULL,
  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS deliveries (
  id INTEGER PRIMARY KEY, channel TEXT NOT NULL, kind TEXT NOT NULL, subject TEXT NOT NULL,
  body TEXT NOT NULL, finding_ids TEXT NOT NULL DEFAULT '[]', created INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0, last_try INTEGER, last_error TEXT,
  delivered_at INTEGER, gave_up INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY, started INTEGER, finished INTEGER, trigger TEXT, boot INTEGER, summary TEXT);
CREATE TABLE IF NOT EXISTS checks (
  check_id TEXT PRIMARY KEY, state TEXT, reason TEXT, last_run INTEGER, last_ok INTEGER,
  last_ok_awake REAL, last_ok_boot INTEGER, blind_since INTEGER,
  blind_reported INTEGER NOT NULL DEFAULT 0, duration REAL);
CREATE TABLE IF NOT EXISTS baseline (
  check_id TEXT, name TEXT, part TEXT, key TEXT, value TEXT, first_seen INTEGER, last_seen INTEGER,
  missing_runs INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (check_id, name, part, key));
CREATE TABLE IF NOT EXISTS baseline_parts (
  check_id TEXT, name TEXT, part TEXT, established INTEGER, PRIMARY KEY (check_id, name, part));
CREATE TABLE IF NOT EXISTS kv (check_id TEXT, k TEXT, v TEXT, PRIMARY KEY (check_id, k));
CREATE TABLE IF NOT EXISTS ignores (
  id INTEGER PRIMARY KEY, check_id TEXT, fp TEXT, pattern TEXT, reason TEXT,
  created INTEGER, expires INTEGER, hits INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS verdicts (id INTEGER PRIMARY KEY, check_id TEXT, fp TEXT, verdict TEXT, at INTEGER);
CREATE TABLE IF NOT EXISTS raised (id INTEGER PRIMARY KEY, check_id TEXT, severity TEXT, at INTEGER);
CREATE TABLE IF NOT EXISTS actions (id INTEGER PRIMARY KEY, at INTEGER, action TEXT, target TEXT, detail TEXT);
"""
SCHEMA_VERSION = "1"


def open_db(path):
    db = sqlite3.connect(str(path), timeout=15, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA busy_timeout=15000")
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=NORMAL")
    db.executescript(SCHEMA)
    if meta_get(db, "schema") is None:
        meta_set(db, "schema", SCHEMA_VERSION)
    if str(path) != ":memory:":
        for suffix in ("", "-wal", "-shm"):
            try:
                os.chmod(str(path) + suffix, 0o600)
            except OSError:
                pass
    return db


@contextmanager
def tx(db, name="step"):
    """A savepoint. Nests, and rolls back on any exception."""
    db.execute("SAVEPOINT %s" % name)
    try:
        yield
    except BaseException:
        db.execute("ROLLBACK TO %s" % name)
        db.execute("RELEASE %s" % name)
        raise
    else:
        db.execute("RELEASE %s" % name)


def meta_get(db, k, default=None):
    row = db.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
    return row[0] if row else default


def meta_set(db, k, v):
    db.execute("INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, str(v)))


def kv_get(db, check_id, k, default=None):
    row = db.execute("SELECT v FROM kv WHERE check_id=? AND k=?", (check_id, k)).fetchone()
    if not row:
        return default
    try:
        return json.loads(row[0])
    except ValueError:
        return default


def kv_set(db, check_id, k, v):
    db.execute("INSERT INTO kv (check_id, k, v) VALUES (?, ?, ?) "
               "ON CONFLICT(check_id, k) DO UPDATE SET v=excluded.v", (check_id, k, json.dumps(v)))
