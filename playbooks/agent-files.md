# Agent instruction and skill files

Advice: Open the file at the listed lines in an editor that shows invisible characters, and delete anything you cannot see or explain.

**What it means.** Your agents read these files as instructions. Characters that do not show on screen can carry text the agent reads and you never see. The check also lists the skills, plugins, commands and agents that appeared since the last run. Each new one is read once against a few plain rules. A new add-on that names a credential store next to a network command, or tells the agent to copy text into other projects' instruction files, gets a finding of its own. Three weaker signs only add a line to the list. They are a script that is downloaded and run, a keychain read next to a network command, and text that tells the agent to ignore earlier instructions.

**Innocent causes.** Text pasted from a web page or a chat app can carry a zero-width space. Right-to-left languages use direction marks. A skill you installed on purpose shows up in the list of new add-ons. A backup skill has good reason to copy a key file with `scp`. A setup guide may tell you to add a snippet to the `CLAUDE.md` of every project. An installer step often pipes a script into a shell, and a safety note may quote the very phrase it warns about. A key handed to a tool as its own login, as in `scp -i`, is not counted.

**Check it in two minutes.** The evidence names the file, the line numbers and the kind of character. The text itself is never copied. Turn on "Render Control Characters" in VS Code, or run `cat -v` on the file and look at those lines. For new add-ons, ask whether you installed each name on the list. When a rule matched, the evidence gives the file and the line numbers inside the add-on. Open those lines and read what the agent is told to do with the file or the address named there.

**If it is real.** Delete the hidden characters or the whole file. Find where the file came from, such as a skill or plugin, and remove that too. If an agent ran with the file in place, work through `lockdown`.

**Limits.** The rules go by wording and read an add-on once, when it first appears. An update to an add-on you already have is not read again, and text written to dodge the wording passes. Reading one add-on stops after 20 seconds, and a whole run stops after 60. At most 600 files of an add-on are read, each to 256 KB. Folders of installed or built code (`node_modules`, `dist`, `build`, `.venv`), folders more than six levels down and files that are not plain text are passed over. A plugin installed outside the plugin folder is not read. Whenever part of an add-on was left unread, the note says which part. A scanner built for this job, such as agent-scan, looks deeper.

**Silence it.** Cleaning the file clears the finding by itself. `ack <id>` for the note about new add-ons. To stop scanning a folder, take it out of `agent.instruction_paths` in the config.
