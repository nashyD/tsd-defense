# Browser policies and sideloaded extensions

Advice: If no employer or school manages this Mac, treat a forced extension as hostile and remove the policy before you use the browser again.

**What it means.** A policy file can tell a browser to install an extension, or to change the home page, the search engine or the proxy. A file in an External Extensions folder does the same for one extension. Both work without asking you, and a forced extension cannot be removed from the extensions page.

**Innocent causes.** An employer or school manages the Mac. Security or meeting software installed its own companion extension. You set a policy yourself with `defaults write`.

**Check it in two minutes.** Read the evidence for the file and the extension id. Open the browser's policy page (`chrome://policy` in Chrome) to see every policy in force and where it comes from. Look in System Settings, General, Device Management for a profile you did not install. Search the extension id in the browser's store.

**If it is real.** Remove the profile in Device Management, or delete the key with `defaults delete <bundle id> <key>`, or delete the file from the External Extensions folder. Restart the browser and confirm on the policy page that it is gone. Then run `lockdown`, because writing these files took access to your account or an administrator password.

**Silence it.** `ack <id>` if the policy is expected. `ignore <id>` stops that exact entry from being reported again.
