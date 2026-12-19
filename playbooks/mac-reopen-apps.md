# Apps set to reopen at login

Advice: If you do not recognize the app, quit it and find out where it came from before you log out again.

**What it means.** When you log out with "Reopen windows when logging back in" ticked, macOS saves the list of open apps and starts them at the next login. The list changes every day, so ordinary changes are ignored. The check speaks up when an entry lives outside the Applications folders, or when no known developer signed it.

**Innocent causes.** You ran an app straight from Downloads or from a disk image. You are building an app yourself and it was open when you logged out.

**Check it in two minutes.** Look at the path and the signer in the evidence. An app you built, or one you just downloaded and meant to run, explains it.

**If it is real.** Quit the app, move it out of reach and log out with the reopen box cleared. Then run `lockdown` and work down the list.

**Silence it.** Move the app into the Applications folder, or add its folder to `mac.reopen_allow` in the config. `ack <id>` covers a single case.
