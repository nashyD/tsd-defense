# System extensions

Advice: Open System Settings, General, Login Items & Extensions and switch the extension off unless you just installed its app.

**What it means.** A system extension is a part of an app that runs by itself with wide access. Some see all network traffic and some watch every file that opens. VPNs, security tools and a few drivers use them, and macOS asks for your approval before one starts.

**Innocent causes.** You installed a VPN, a security tool or a driver and approved its extension. A new version of an extension you already have raises nothing.

**Check it in two minutes.** The evidence gives the name, the team id and the kind. Match the team with an app you installed. `systemextensionsctl list` shows the current state.

**If it is real.** Switch it off in System Settings and delete the app it came with. Then run `lockdown` and work down the list.

**Silence it.** `ack <id>`.
