# sudo sign-in rules

Advice: If you just turned on Touch ID for sudo, this is expected. Any other new line needs a look today.

**What it means.** The files `/etc/pam.d/sudo` and `/etc/pam.d/sudo_local` list what sudo accepts as proof that it is you. One extra line can let sudo skip the password. The check compares the lines that do something and ignores comments.

**Innocent causes.** You turned on Touch ID for sudo, which adds a `pam_tid.so` line. A macOS update rewrote the main file.

**Check it in two minutes.** The evidence shows the lines that were added and removed. `pam_tid.so` is Touch ID and `pam_smartcard.so` is a smart card. An `auth` line with `pam_permit.so` marked `sufficient` lets anyone through.

**If it is real.** Edit the file with `sudo nano` and take the line out. Keep that terminal open until `sudo -k` followed by `sudo true` asks for your password again. Then run `lockdown` and work down the list.

**Silence it.** `ack <id>`.
