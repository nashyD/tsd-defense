"""Regenerate the parts of the docs that come from the code: the table of
checks in the README, the sample message, config.example.json, and the demo
status page in docs/, which is the copy shown on the web.

    python3 -I tools/update_docs.py          rewrite them
    python3 -I tools/update_docs.py --check  exit 1 if they are out of date
"""
import json
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from lib import cli, config, engine, registry  # noqa: E402

TIERS = (("mac", "This Mac", "On by default. Needs no accounts."),
         ("sites", "Sites and domains", "Your own URLs and DNS names."),
         ("git", "Code and GitHub", "Local repositories and your GitHub account, through the `gh` tool."),
         ("providers", "Cloud providers", "Read-only API tokens kept in the Keychain."),
         ("reader", "Account mail", "The one check that uses a model. Off by default."))
EVERY = {"quick": "every 15 minutes", "hourly": "hourly", "daily": "daily", "weekly": "weekly"}


def load():
    engine.load_checks()
    cli._load_features()


def checks_table():
    out = []
    for tier, name, note in TIERS:
        rows = sorted((c for c in registry.CHECKS.values() if c.tier == tier), key=lambda c: c.id)
        if not rows:
            continue
        out.append("**%s.** %s\n" % (name, note))
        out.append("| Check | Runs | Watches |")
        out.append("| --- | --- | --- |")
        for c in rows:
            out.append("| `%s` | %s | %s |" % (c.id, EVERY[c.every], c.title))
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def demo_files(*names):
    """Run the demo once in a throwaway folder and return the files asked for."""
    demo = registry.COMMANDS.get("demo")
    if demo is None:
        return {}
    folder = tempfile.mkdtemp(prefix="docs-demo-")
    try:
        with open(os.devnull, "w") as quiet:
            old = sys.stdout
            sys.stdout = quiet
            try:
                demo[0](None, [folder])
            finally:
                sys.stdout = old
        out = {}
        for name in names:
            with open(os.path.join(folder, name)) as f:
                out[name] = f.read()
        return out
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def between(text, name, body):
    start, end = "<!-- %s:start -->" % name, "<!-- %s:end -->" % name
    a, b = text.index(start) + len(start), text.index(end)
    return text[:a] + "\n" + body + text[b:]


def example_config():
    cfg, errors = config.load(os.path.join(ROOT, "no-such-file.json"), registry.SECTIONS, registry.CHECKS)
    assert not errors, errors
    return json.dumps(cfg, indent=2, sort_keys=True) + "\n"


def build():
    load()
    with open(os.path.join(ROOT, "README.md")) as f:
        readme = f.read()
    readme = between(readme, "checks", checks_table())
    out = {"config.example.json": example_config()}
    made = demo_files("urgent-alert.txt", "status.html")
    if made:
        readme = between(readme, "sample", "```text\n%s\n```\n" % made["urgent-alert.txt"].rstrip())
        out["docs/index.html"] = made["status.html"]   # the page exactly as the demo writes it
    out["README.md"] = readme
    return out


def main(argv):
    stale = []
    for name, text in build().items():
        path = os.path.join(ROOT, name)
        try:
            with open(path) as f:
                current = f.read()
        except OSError:
            current = None
        if current != text:
            stale.append(name)
            if "--check" not in argv:
                with open(path, "w") as f:
                    f.write(text)
    if "--check" in argv and stale:
        print("Out of date: %s. Run python3 -I tools/update_docs.py" % ", ".join(stale))
        return 1
    print("%s" % ("Up to date." if not stale else "Rewrote: %s" % ", ".join(stale)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
