# Repos that carry auto-run config

Advice: Read the file named in the finding before you open that folder in an editor or start an agent in it.

**What it means.** Some files in a repo make things run without you asking. An editor task can start when the folder opens, an agent hook runs in every session, a project MCP config adds a server, and an instruction file can carry hidden text or a download-to-shell line. This finding says a repo arrived with one of these, or a pull added a new one.

**Innocent causes.** A project you trust ships a setup task or a hook. A teammate added an MCP server for the team. An instruction file shows an installer line as an example.

**Check it in two minutes.** The evidence lists the repo, the file and the program each entry runs. Open the file in a plain text viewer such as `less` and read the command. `git log -p -- <file>` shows who added it and when.

**If it is real.** Keep the folder closed in your editor and your agents. Delete the clone, or remove the file and tell the project. If the task or hook already ran, treat this Mac's keys as exposed and work through `lockdown`.

**Silence it.** `ack <id>`. A repo is reported once when it arrives and again only when a new command appears. To stop watching a folder of repos, take it out of `secrets.roots` in the config.
