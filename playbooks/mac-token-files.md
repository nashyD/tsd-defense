# Token file permissions

Advice: Run the `chmod 600` command shown in the finding.

**What it means.** Tools such as npm, the AWS and GitHub command lines and Docker keep sign-in tokens in plain files in your home folder. The permissions on this one let other accounts on the Mac read it. The check looks at the permissions and never opens the file.

**Innocent causes.** You made the file by hand, or a tool wrote it with loose permissions.

**Check it in two minutes.** `ls -l <file>` shows the mode. If other people have accounts on this Mac, assume they could have read the token.

**If it is real.** Run `chmod 600 <file>`. If anyone else uses this Mac, also replace the token at the service that issued it.

**Silence it.** Fixing the permissions clears it. `ack <id>` keeps it listed quietly. Extra files go under `mac.token_files` in the config.
