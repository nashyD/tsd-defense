# Disk space

Advice: Empty the Trash and move finished work off this Mac until free space is back above the limit.

**What it means.** Free space on the startup disk is under the limit in the config. Under about 15 GB the swap file cannot grow, and a Mac under load can freeze or crash.

**Innocent causes.** Large downloads, video renders, caches, local snapshots, a full Trash.

**Check it in two minutes.** Open System Settings, General, Storage. In Terminal, `df -h /` shows free space and `du -sh ~/* | sort -h` lists the biggest folders in your home.

**If it is real.** Free space first, starting with the Trash and Downloads. If the disk filled fast and you cannot say why, look for one file or folder that keeps growing.

**Silence it.** Change `mac.disk_low_gb` and `mac.disk_urgent_gb` in the config. `ack <id>` keeps the finding listed and stops the alerts.
