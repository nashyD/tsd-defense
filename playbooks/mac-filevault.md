# FileVault disk encryption

Advice: Turn FileVault back on in System Settings, Privacy & Security, then find out who or what turned it off.

**What it means.** FileVault encrypts the disk. With it off, anyone who takes this Mac or its drive can read every file without your password.

**Innocent causes.** You turned it off yourself, perhaps before a repair or a migration. A new Mac or a fresh install has not had it turned on yet.

**Check it in two minutes.** Run `fdesetup status` in Terminal. Open System Settings, Privacy & Security, FileVault and read what it says. If it shows decryption in progress, someone with an administrator password started it.

**If it is real.** Turn it on again and keep the recovery key somewhere safe. If you did not turn it off, another administrator account or a program holding your password did. Look at the user accounts on this Mac and at the other findings from the same day.

**Silence it.** `ack <id>` keeps it listed and stops the alerts. To stop the check, set `"mac.filevault": {"enabled": false}` under `checks` in the config.
