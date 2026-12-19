# Watched files

Advice: Open the file, go to the line numbers in the finding and make sure the change is yours.

**What it means.** Shell profiles run every time a terminal opens. `~/.ssh/config` decides how SSH connects, and `/etc/hosts` decides where names lead. A line added to any of them can start a program or send a connection somewhere else. The finding counts the lines that were added and removed. It never shows them, because these files often hold tokens.

**Innocent causes.** An installer added a line to your shell profile. You edited the file. A tool manages its own block in `/etc/hosts`.

**Check it in two minutes.** Open the file at the line numbers given. In a shell profile, look for a download piped into a shell, an `eval` of something fetched, or a changed `PATH`. In SSH settings, look for `ProxyCommand` and `Include`.

**If it is real.** Save a copy, remove the lines and open a new terminal. Then run `lockdown` and work down the list.

**Silence it.** `ack <id>`. More files can be listed under `mac.watch_files` in the config.
