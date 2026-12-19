# DNS servers and system proxy

Advice: If you did not set this yourself, remove it in System Settings, Network, Details, and find out what put it there.

**What it means.** DNS servers turn names into addresses, and a proxy carries your traffic. Whoever runs them can send you to a fake site or read what is not encrypted. This check watches the DNS servers set by hand and the system proxy settings. The servers each Wi-Fi network hands out are left alone.

**Innocent causes.** You chose a DNS service. A VPN, an ad blocker, a parental filter or a debugging proxy set it while running. Your workplace uses a proxy script.

**Check it in two minutes.** Open System Settings, Network, pick the connection, Details, then DNS and Proxies. In Terminal, `networksetup -getdnsservers Wi-Fi` and `scutil --proxy` show the same. Look up who owns an address you do not know.

**If it is real.** Remove the servers or the proxy. Then find what set them, because it needed an administrator password. Change the passwords you typed while the setting was in place, starting with email and banking.

**Silence it.** `ack <id>` if it is yours. `ignore <id>` stops that exact setting from being reported again.
