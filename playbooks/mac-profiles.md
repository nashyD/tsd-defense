# Configuration profiles

Advice: Open System Settings, General, Device Management and remove any profile you did not install on purpose.

**What it means.** A configuration profile changes many settings at once. It can add a trusted certificate, send traffic through a proxy or a VPN, change DNS and lock settings so you cannot change them back. Scam pages ask people to install one. The evidence lists what each profile carries. Run as your user, the check sees the profiles on your account. Profiles for the whole Mac are listed only for root.

**Innocent causes.** Your employer or school manages the Mac. You installed a profile for Wi-Fi, mail or a beta program. Screen Time keeps one of its own.

**Check it in two minutes.** Open Device Management and read what the profile contains. A root certificate, a proxy or a DNS setting from a source you do not know is a bad sign.

**If it is real.** Remove the profile there and look in Keychain Access for certificates it added. Then run `lockdown` and work down the list.

**Silence it.** `ack <id>`.
