#!/bin/sh
# Picks the newest Python 3 on this Mac and runs the installer with it.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
best=""
bestv=0
for py in /Library/Frameworks/Python.framework/Versions/3.*/bin/python3 /opt/homebrew/bin/python3 /usr/local/bin/python3 /usr/bin/python3; do
  [ -x "$py" ] || continue
  # /usr/bin/python3 is a stub that opens an install dialog until the
  # command line tools are present.
  if [ "$py" = /usr/bin/python3 ] && ! /usr/bin/xcode-select -p >/dev/null 2>&1; then continue; fi
  v=$("$py" -c 'import sys; print(sys.version_info[0] * 1000 + sys.version_info[1])' 2>/dev/null) || continue
  if [ "$v" -gt "$bestv" ]; then
    best=$py
    bestv=$v
  fi
done
if [ "$bestv" -lt 3009 ]; then
  echo "Python 3.9 or newer is needed. Install it from python.org or with Homebrew, then run this again."
  exit 1
fi
exec "$best" -I "$here/main.py" install "$@"
