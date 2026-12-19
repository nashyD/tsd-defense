# Keys in shell history

Advice: Change the keys named here, then delete those lines from the history file.

**What it means.** Your shell history file holds strings shaped like API keys or tokens, usually because a key was typed or pasted on a command line. Any program running as you can read that file, and it is one of the first places a stealer looks.

**Innocent causes.** You exported a key to test something. You pasted a curl command from a dashboard. The string is an example value with a real-looking prefix.

**Check it in two minutes.** The evidence gives the kind of key and the line numbers. Values are never copied. Open the history file at those lines and see which keys are still in use.

**If it is real.** You usually cannot tell whether anything read the file, so change the keys that can spend money or publish code. Delete the lines, then open a new shell so the old history is not written back.

**Silence it.** The finding clears when the lines are gone. Keep keys in the Keychain or in an env file from now on. Change `shell.history_files` in the config to watch other files.
