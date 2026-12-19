# Stealer traces

Advice: If you pasted a command from a web page, a message or a "fix" pop-up today, assume your passwords were taken and run `lockdown`.

**What it means.** Password stealers for the Mac usually arrive as a command someone talks you into pasting into Terminal. This check reads new shell history lines for a few very specific command shapes, looks for the file where stealers park your login password, and watches for an unsigned program that stays in the temporary folder.

**Innocent causes.** You ran an installer from a plain http address or from a machine on your own network. You decoded a script you wrote. A build left a compiled program in `/tmp`.

**Check it in two minutes.** A history finding gives the pattern name and the line number. Open the history file at that line, read the command and ask where you got it. For a program in `/tmp`, the evidence shows who signed it and when it arrived.

**If it is real.** Run `lockdown` and work down the list, starting with your login password and whatever your browser has saved. Use another device for that if you have one. Note the date of the staging file before you delete it.

**Silence it.** `ack <id>` when the command was yours. A history line is reported once, and the program finding clears when the file is gone. Change `shell.history_files` or `stealer.temp_folders` in the config to watch different places.
