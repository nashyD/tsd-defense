# Screen lock

Advice: In System Settings, Lock Screen, set "Require password after screen saver begins or display is turned off".

**What it means.** The Mac does not ask for a password when it wakes. Anyone who opens the lid has your session, your saved logins and your keys.

**Innocent causes.** It was never set up. You turned it off because the prompt got in the way.

**Check it in two minutes.** Open System Settings, Lock Screen and read the "Require password" line. In Terminal, `sysadminctl -screenLock status` gives the same answer.

**If it is real.** Set it to "Immediately" or a few seconds. If it was on before and you did not change it, find out who else uses this Mac.

**Silence it.** `ack <id>` keeps it listed and stops the alerts.
