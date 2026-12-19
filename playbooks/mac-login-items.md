# Login items

Advice: Open System Settings, General, Login Items and remove the item if you do not know it.

**What it means.** A login item opens every time you log in. This check asks System Events for the list under "Open at Login" and reports each new entry with the developer who signed it. Apps that are allowed to run in the background show up in the launch items check.

**Innocent causes.** You installed an app that asked to open at login. You added one yourself in System Settings.

**Check it in two minutes.** Read the signer and the path in the evidence. A notarized app in the Applications folder that you remember installing is fine. An unsigned program, or one that lives in a hidden or temporary folder, deserves a closer look.

**If it is real.** Remove it in System Settings, General, Login Items and move the program somewhere it cannot run. Then change the passwords and keys this Mac had access to. `lockdown` prints that list in order.

**Silence it.** `ack <id>` if you know what it is. If the check reports blind, macOS has not let the watcher ask System Events. Allow it under Privacy & Security, Automation, or switch the check off with `"mac.login_items": {"enabled": false}` under `checks` in the config.
