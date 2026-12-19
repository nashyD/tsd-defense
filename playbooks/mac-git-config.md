# Git settings that run programs

Advice: Run `git config --global --show-origin --list` and remove the setting if you did not put it there.

**What it means.** A few settings in your global git config make git run a program or talk to another server. `core.sshCommand`, `core.fsmonitor` and `core.hooksPath` run code. `url.*.insteadOf` swaps one repository address for another. A credential helper is handed your passwords, and an include pulls in another file of settings. The check reads the global files and the files they include. Passwords inside addresses are masked.

**Innocent causes.** You set up a credential helper or a hooks folder. A git client or a signing tool changed your config.

**Check it in two minutes.** The evidence shows the value before and after, with the file and the line. Ask yourself whether you ran a tool today that would set it.

**If it is real.** Remove it with `git config --global --unset <name>`. Look through your repositories for commits and pushes you did not make, and replace your git tokens. Then run `lockdown`.

**Silence it.** `ack <id>`.
