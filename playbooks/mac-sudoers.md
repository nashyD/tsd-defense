# sudo rules

Advice: Run `sudo cat` on the file named in the finding and look for NOPASSWD or a user you did not add.

**What it means.** The sudoers files decide who may run commands as root and whether a password is asked. Only root can read them, so this check follows their names and sizes. Any change is urgent, because one line here can hand out root without a password.

**Innocent causes.** You edited the rules with `visudo`. A tool you installed with admin rights added a file. A macOS update replaced the main file.

**Check it in two minutes.** `sudo cat /etc/sudoers.d/<name>` shows the content and `sudo visudo -c` checks every file for errors. Look for `NOPASSWD`, for accounts you do not know and for commands that should never run as root.

**If it is real.** Remove the file, or fix the line with `sudo visudo`. Then run `lockdown` and work down the list.

**Silence it.** `ack <id>`.
