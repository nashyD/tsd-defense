# Privileged helper tools

Advice: Match the helper with an app you installed. An unsigned helper, or one with a new signer, needs a closer look today.

**What it means.** A helper tool in `/Library/PrivilegedHelperTools` runs as root whenever its app asks. Installing one takes your admin password. The check reports a new helper, and a helper whose signer changed while its name stayed the same.

**Innocent causes.** You installed or updated an app that needs admin rights, such as a VPN, a disk tool or an updater. An update from the same developer raises nothing.

**Check it in two minutes.** Read the signer line. A helper's name usually starts with its app's bundle id. An unsigned file here is a bad sign, and so is a signer you cannot connect with any app you use.

**If it is real.** Remove the helper and the launch daemon of the same name in `/Library/LaunchDaemons`, both with `sudo rm`, and restart. Then run `lockdown` and work down the list.

**Silence it.** `ack <id>`.
