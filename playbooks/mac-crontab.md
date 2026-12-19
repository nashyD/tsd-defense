# Cron jobs

Advice: Run `crontab -l`, read the line named in the finding, and delete it with `crontab -e` if it is not yours.

**What it means.** cron runs commands on a schedule for your account. Few Macs use it, which makes a new line stand out. The finding gives the line number and the program. Arguments and setting values are left out because cron lines can hold passwords.

**Innocent causes.** You added a scheduled job, or a tool you installed did. A backup or sync script rewrote its own line.

**Check it in two minutes.** `crontab -l` shows the full line. Look at the program path and what it is told to do. A download piped into a shell is a bad sign, and so is a program in a hidden or temporary folder.

**If it is real.** Save a copy of the line, remove it with `crontab -e` and move the program aside. Then run `lockdown` and work down the list.

**Silence it.** `ack <id>` once you know the line. `ignore <id>` hides that exact line for good.
