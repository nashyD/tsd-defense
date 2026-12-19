# Site uptime

Advice: Open the site in a browser. If it loads, wait for the next run. If it does not, look at your host's status page.

**What it means.** A site listed in `sites.urls` failed two runs in a row. It gave no answer, or it answered with a server error. One failed run is treated as a blip and is never reported.

**Innocent causes.** The host has an outage. A deployment is broken. The domain or the hosting plan lapsed. A firewall rule blocks this Mac.

**Check it in two minutes.** Load the URL on your phone over mobile data, so the test comes from another network. Then look at the host's status page and at your last deployment.

**If it is real.** Roll back the last deployment or fix the host. If the site answers with pages you do not recognize, read the DNS findings for the same domain, since a changed record can send visitors to another server.

**Silence it.** It clears by itself when the site answers again. Remove a retired site from `sites.urls`.
