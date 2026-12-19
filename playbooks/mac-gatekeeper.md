# Gatekeeper

Advice: Turn it back on with `sudo spctl --global-enable`, then find out what turned it off.

**What it means.** Gatekeeper checks that a downloaded app is signed by a known developer and scanned by Apple before it opens. With it off, any download runs without that check.

**Innocent causes.** You or an install guide ran a command to turn it off so an unsigned app would open. Some older installers do this and never undo it.

**Check it in two minutes.** Run `spctl --status` in Terminal. Search your shell history for `spctl` and think about what you installed lately.

**If it is real.** Turn it on again. Look at the apps and launch items added since it went off, because nothing vetted them.

**Silence it.** `ack <id>` keeps it listed and stops the alerts.
