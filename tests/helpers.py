"""Test doubles. Commands, HTTP and clocks are injected, so no test touches
the real machine, and every fixture is written by hand with fake data."""
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from lib import config, engine, registry, state  # noqa: E402
from lib.paths import Paths  # noqa: E402
from lib.util import Blind, Cmd  # noqa: E402


class FakeRun(object):
    """Answers commands from a table keyed by command prefix. The longest
    matching prefix wins. Anything not in the table is "program not found"."""

    def __init__(self, table=None):
        self.table = dict(table or {})
        self.calls = []
        self.envs = []

    def __call__(self, cmd, timeout=20, input=None, env=None):
        cmd = [str(c) for c in cmd]
        self.calls.append(cmd)
        self.envs.append(env or {})
        best = None
        for key, val in self.table.items():
            k = list(key) if isinstance(key, tuple) else key.split()
            if cmd[:len(k)] == k and (best is None or len(k) > len(best[0])):
                best = (k, val)
        if best is None:
            return Cmd(127, "", "not faked")
        val = best[1]
        if callable(val):
            val = val(cmd)
        return val if isinstance(val, Cmd) else Cmd(0, val)


class FakeHTTP(object):
    """Answers URLs from a table keyed by URL prefix: (status, body)."""

    def __init__(self, table=None):
        self.table = dict(table or {})
        self.calls = []

    def __call__(self, url, headers=None, timeout=20, data=None, method=None, follow=True):
        self.calls.append((url, data, headers or {}))
        for prefix in sorted(self.table, key=len, reverse=True):
            if url.startswith(prefix):
                val = self.table[prefix]
                if callable(val):
                    val = val(url, data)
                if isinstance(val, Exception):
                    raise val
                code, body = val[0], val[1]
                hdrs = val[2] if len(val) > 2 else {}
                if not isinstance(body, bytes):
                    body = json.dumps(body).encode()
                return code, body, hdrs
        raise Blind("request failed (not faked)")


class Clock(object):
    def __init__(self):
        self.t = 1800000000
        self.a = 5000.0

    def __call__(self):
        return self.t

    def awake(self):
        return self.a

    def advance(self, seconds, asleep=0):
        self.t += seconds + asleep
        self.a += seconds


def _overlay(base, extra):
    for k, v in extra.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _overlay(base[k], v)
        else:
            base[k] = v


def make_env(overrides=None, run=None, http=None):
    tmp = tempfile.mkdtemp(prefix="watch-test-")
    paths = Paths(os.path.join(tmp, "state")).ensure()
    cfg, errors = config.load(paths.config, registry.SECTIONS, registry.CHECKS)
    assert not errors, errors
    _overlay(cfg, overrides or {})
    clock = Clock()
    home = os.path.join(tmp, "home")
    os.makedirs(home)
    os.makedirs(os.path.join(tmp, "root"))
    env = engine.Env(state.open_db(":memory:"), cfg, paths, run=run or FakeRun(), http=http or FakeHTTP(),
                     home=home, clock=clock, awake=clock.awake, root=os.path.join(tmp, "root"))
    env.boot = 1799990000
    env.time = clock
    env.tmp = tmp
    return env


def make_check(fn, id="test.check", every="quick", net=False, title="Test check", tier="mac", budget=None):
    return registry.Check(id, fn, every, net, title, id.replace(".", "-"), tier, budget)


def ctx_for(env, chk=None):
    return engine.Ctx(env, chk or make_check(lambda ctx: []))


def run_fn(env, fn, id="test.check", **kw):
    """Run a check function through the real runner: (state, new ids)."""
    return engine.run_check(env, make_check(fn, id=id, **kw))


def open_findings(env, check_id=None):
    q = "SELECT * FROM findings WHERE status='open' AND collapsed_into IS NULL"
    rows = env.db.execute(q).fetchall()
    return [r for r in rows if check_id is None or r["check_id"] == check_id]


def write(path, text, mode=None):
    os.makedirs(os.path.dirname(str(path)), exist_ok=True)
    with open(str(path), "w") as f:
        f.write(text)
    if mode is not None:
        os.chmod(str(path), mode)
    return path
