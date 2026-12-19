# Agent and editor settings that run commands

Advice: Open the settings file and read the command. If you did not put it there, remove it before your next agent session.

**What it means.** Some settings hold a command that runs by itself, such as a hook before each tool call or a helper that prints a key. This finding says one of them is new or different, or that an agent now starts in a mode that skips permission prompts, or that your editor will start tasks when a folder opens.

**Innocent causes.** You added a hook or a status line. A plugin or installer added one. You switched modes for a long job and left it that way.

**Check it in two minutes.** The evidence gives the file, the key path and the program name. Open the file at that key and read the whole command. A command that downloads something, or one that points into a temporary or hidden folder, deserves a closer look.

**If it is real.** Remove the setting and quit open agent sessions. Treat every key those sessions could read as exposed and work through `lockdown`.

**Silence it.** `ack <id>` if the change is yours. For the editor finding, set `task.allowAutomaticTasks` to `off`. To stop watching an editor, take its settings file out of `agent.editor_settings` in the config.
