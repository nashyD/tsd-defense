# Plug-in folders

Advice: See who signed the new item and whether you just installed something. If neither answer reassures you, move it out of the folder.

**What it means.** macOS loads code or settings from a set of folders. They hold authorization plug-ins, kernel extensions, startup items, input methods, Spotlight and Quick Look plug-ins, screen savers, Folder Action scripts, Services, DNS resolver files and SSH server settings. Something new in one of them runs or takes effect without asking again. A new entry in the authorization, kernel extension or startup item folder is urgent.

**Innocent causes.** An app installed its plug-in. A VPN added a resolver file. A macOS update changed a settings file.

**Check it in two minutes.** The evidence shows the signer for bundles and programs, and the owner and date for plain files. Match the date with something you installed. If it is a settings file, open it and read it.

**If it is real.** Move the item out of the folder and restart. The system folders need admin rights for that. Then run `lockdown` and work down the list.

**Silence it.** `ack <id>`. The folders are listed under `mac.plugin_folders` and `mac.plugin_folders_urgent` in the config, so you can drop one that is too busy on your Mac.
