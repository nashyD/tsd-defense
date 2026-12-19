# SSH keys that can log in

Advice: If you did not add this key yourself, delete its line from `~/.ssh/authorized_keys` now.

**What it means.** Each line in `~/.ssh/authorized_keys` is a key that may log in to this Mac over SSH while Remote Login is on. A new key means someone new can get in. The finding gives the key type, its comment and the start of its fingerprint.

**Innocent causes.** You added a key from another computer of yours. A tool you use for remote work added one.

**Check it in two minutes.** On the computer you think the key belongs to, run `ssh-keygen -lf ~/.ssh/id_ed25519.pub` and compare the fingerprint. The comment is written by whoever made the key, so it proves nothing.

**If it is real.** Delete the line and turn off Remote Login in System Settings, General, Sharing. Then run `lockdown` and work down the list.

**Silence it.** `ack <id>`.
