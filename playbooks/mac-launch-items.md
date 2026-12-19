# Launch agents and daemons

Advice: If you did not just install or update something, open the plist and see what it runs before you do anything else.

**What it means.** A launch item tells macOS to start a program by itself, at login, at boot or on a schedule. It is the most common way software keeps running on a Mac, and the most common way malware does too.

**Innocent causes.** You installed an app or it updated itself. A package manager started a service. You or a tool you use added a scheduled job.

**Check it in two minutes.** The evidence lines say who signed the program, whether Apple notarized it and when the file arrived. Open the plist in a text editor and look at the program path and arguments. An unsigned program, a script run through a shell, or a path in a temporary or hidden folder deserves a closer look.

**If it is real.** Run `quarantine <id>` to unload it and move its plist aside. Nothing is deleted and `restore <id>` puts it back. Then change the passwords and keys this Mac had access to, starting with the ones that can spend money or publish code. `lockdown` prints that list in order.

**Silence it.** `ack <id>` if you know what it is. For an updater that keeps changing, add its label prefix to `mac.launch_ignore_labels` in the config.
