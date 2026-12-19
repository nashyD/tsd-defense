# Remote login (SSH)

Advice: If you never sign in to this Mac from another computer, turn Remote Login off in System Settings, General, Sharing.

**What it means.** The Mac accepts SSH connections. Anyone on the network who has a password or a key for an account here can open a shell.

**Innocent causes.** You turned it on to copy files or to work from another machine. A remote support session turned it on.

**Check it in two minutes.** Open System Settings, General, Sharing. Look at Remote Login and at who is allowed. Read `~/.ssh/authorized_keys` and make sure you know every key in it.

**If it is real.** Turn Remote Login off. Remove keys you do not know from `~/.ssh/authorized_keys` and change your account password. Run `lockdown` if a key was there that you never added.

**Silence it.** `ack <id>` if you use it. It stays listed and will not alert again.
