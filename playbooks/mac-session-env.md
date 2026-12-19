# Session environment

Advice: Clear it with `launchctl unsetenv <NAME>` unless you set it yourself, then find out what set it.

**What it means.** A variable set with `launchctl setenv` is handed to every app you open. Some variables change what programs load or where their traffic goes. `DYLD_INSERT_LIBRARIES` and its two relatives load extra code. The proxy variables send web traffic through another machine. `NODE_OPTIONS`, `PYTHONSTARTUP`, `GIT_SSH_COMMAND` and `BASH_ENV` make common tools run something first.

**Innocent causes.** Your employer requires a proxy. You set a variable for development and forgot about it.

**Check it in two minutes.** The evidence shows the value, with any password masked. Search your launch agents and shell profiles for the `launchctl setenv` call that sets it.

**If it is real.** Run `launchctl unsetenv <NAME>`, remove whatever sets it at login, then log out and back in. Run `lockdown` and work down the list.

**Silence it.** `ack <id>` keeps it listed and quiet while the variable stays set.
