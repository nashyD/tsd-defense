# System Integrity Protection

Advice: If you did not switch it off in Recovery yourself, treat this Mac as changed by someone else and run `lockdown`.

**What it means.** System Integrity Protection stops any program, even one with an administrator password, from changing macOS itself. With it off, malware can hide inside the system where other tools cannot see it. "Partly off" means a custom setup with some of the protections disabled.

**Innocent causes.** You turned it off in Recovery to install a kernel extension, a window manager or a developer tool, and it was never turned back on.

**Check it in two minutes.** Run `csrutil status` in Terminal. The setting can only be changed from Recovery, so think back. Did you, or anyone holding this Mac, start it in Recovery mode?

**If it is real.** Restart into Recovery, open Terminal there and run `csrutil enable`. Then run `lockdown` and work through the list, because someone had this Mac in their hands.

**Silence it.** `ack <id>` if you keep it off on purpose. It stays listed and will not alert again.
