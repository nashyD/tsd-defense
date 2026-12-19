# MCP servers for AI agents

Advice: If you did not add or change this server yourself, remove it from the config file before you start another agent session.

**What it means.** An MCP server is a program or web address your AI agents can call for tools. A new one, or one whose command or address changed, can read whatever the agent reads and act with the agent's permissions.

**Innocent causes.** You added a server or connected a new service. An app or plugin registered one for you. A tool rewrote its own entry during an update.

**Check it in two minutes.** The evidence names the config file, the command or package, the host and the names of the env variables. Values are never shown. Open the config file and read the entry. Ask whether you know the package and the host, and whether the server needs the keys it is given.

**If it is real.** Delete the entry and quit every agent session that was open. Change the keys named in its env variables, then the other keys those sessions could reach. `lockdown` prints that list in order.

**Silence it.** `ack <id>` once you know the server. The note about unpinned packages goes away when each package has a version after its name, such as `name@1.2.3`.
