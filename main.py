"""Entry point. Run with `python3 -I main.py <command>`.

Isolated mode keeps the working directory and user site-packages off the
import path, so only this folder's own modules load.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lib.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
