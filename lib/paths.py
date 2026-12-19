"""Where state lives. The source tree holds no state of its own."""
import os
from pathlib import Path

from . import APP

ENV_HOME = APP.upper().replace("-", "_") + "_HOME"
ROOT = Path(__file__).resolve().parent.parent


class Paths(object):
    def __init__(self, home=None):
        chosen = home or os.environ.get(ENV_HOME)
        self.default = not chosen
        # Always absolute. launchd refuses a job whose paths are relative, and a
        # relative home would also move with the folder a command is run from.
        self.home = (Path(os.path.abspath(str(Path(chosen).expanduser()))) if chosen
                     else Path.home() / "Library" / "Application Support" / APP)
        self.logs = (Path.home() / "Library" / "Logs" / APP) if self.default else self.home / "logs"
        self.config = self.home / "config.json"
        self.db = self.home / "state.db"
        self.lock = self.home / "run.lock"
        self.status_txt = self.home / "status.txt"
        self.status_html = self.home / "status.html"
        self.status_json = self.home / "status.json"
        self.outbox = self.home / "outbox"
        self.quarantine = self.home / "quarantine"

    def ensure(self):
        for d in (self.home, self.logs, self.outbox):
            d.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(str(d), 0o700)
            except OSError:
                pass
        return self
