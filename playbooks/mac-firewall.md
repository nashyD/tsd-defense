# Firewall

Advice: Turn the firewall on in System Settings, Network, Firewall.

**What it means.** The macOS firewall decides which programs may accept connections from other devices. With it off, every listening program can be reached by anything on the same network. That matters most on shared Wi-Fi.

**Innocent causes.** It is off by default on a new Mac. You turned it off while fixing a connection problem.

**Check it in two minutes.** Open System Settings, Network, Firewall. The "Listening network ports" check shows what can be reached right now.

**If it is real.** Turn it on. If you had it on and did not turn it off, something with an administrator password did. Read the other findings from the same day.

**Silence it.** `ack <id>` if you run without it on purpose. To stop the check, set `"mac.firewall": {"enabled": false}` under `checks` in the config.
