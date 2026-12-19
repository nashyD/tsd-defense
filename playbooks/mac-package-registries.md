# Package registry settings

Advice: If you did not point this tool at a new registry on purpose, put the old address back before you install anything.

**What it means.** npm, pip, twine and cargo fetch packages from the server named in their config. Whoever runs that server decides what code you install. The check reads the registry settings in `~/.npmrc`, the pip config files, `~/.pypirc` and the cargo config. It keeps nothing else from those files.

**Innocent causes.** Your company uses a private registry or a mirror. You followed the setup steps for a private package.

**Check it in two minutes.** The evidence shows the address before and after, with the file and the line. Compare the new address with your company's instructions.

**If it is real.** Put the old address back. Delete what you installed since the change, such as `node_modules` folders and virtual environments, and install again. Replace any token the tool used. Then run `lockdown`.

**Silence it.** `ack <id>`.
