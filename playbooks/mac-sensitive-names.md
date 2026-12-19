# Sensitive files left in Downloads and Desktop

Advice: Move the content into your password manager or an encrypted folder, then delete the file.

**What it means.** A file has sat in Downloads or on the Desktop for more than three days, and its name suggests recovery codes, a private key, an `.env` file, wallet seed words or exported passwords. Those folders get synced, shared and searched by other apps. Only the name is read. The file is never opened.

**Innocent causes.** You downloaded recovery codes and have not filed them yet. The name only sounds sensitive.

**Check it in two minutes.** Open the file yourself and see what it holds.

**If it is real.** This one is housekeeping. Store the content in your password manager, delete the file and empty the Trash.

**Silence it.** The note clears by itself when the file moves. `ignore <id>` hides one file for good. The age and the folders are `mac.sensitive_days` and `mac.sensitive_folders` in the config.
