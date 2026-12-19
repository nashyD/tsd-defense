# Listening network ports

Advice: If you do not know the program, find it by the path in the evidence and quit it before anything else.

**What it means.** A program opened a port and is waiting for connections. "On the network" means other devices can reach it. "Local-only" means only programs on this Mac can.

**Innocent causes.** You started a development server, a sync app, a game or a screen sharing tool. An app updated and its helper has a new name. macOS turned on a sharing feature.

**Check it in two minutes.** Read the evidence for the program's path, who signed it and when it arrived. In Terminal, `netstat -anv -p tcp | grep LISTEN` shows the port and `ps -p <pid> -o comm=` shows the program behind it. An unsigned program in a temporary or hidden folder deserves a closer look.

**If it is real.** Quit the program, then find what started it. Look at the launch item findings from the same hour. Turn the firewall on so nothing else can be reached while you look.

**Silence it.** `ack <id>`. For a program you trust on any port, or a port you use for development, add an entry to `mac.port_allow` in the config. An entry is a port number, a program name or path, or `name:port`. A program that picks a new port at every start belongs there by name.
