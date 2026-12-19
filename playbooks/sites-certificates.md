# Site certificates

Advice: For a certificate close to expiry, open your host's domain settings and renew it. For a bad certificate, look at the domain's DNS records first.

**What it means.** A certificate is what lets browsers trust a site. High means it expires within the number of days set in the config. Urgent means browsers already reject it, because it expired, was issued for another name, or was signed by no trusted authority.

**Innocent causes.** Automatic renewal failed, often after a DNS record changed. The site moved to a new host that has not issued a certificate yet.

**Check it in two minutes.** Open the site in a browser and click the padlock to read the certificate's names and dates. A certificate for a name you do not know means the domain points at someone else's server.

**If it is real.** Renew the certificate at your host. If the certificate belongs to someone else, look at the domain's address and name server records, restore them at your registrar or DNS host and change that account's password.

**Limits.** A bad certificate is reported only when openssl and a normal request both reject it. When they disagree, the check says it is blind for that site.

**Silence it.** It clears by itself after renewal. `sites.cert_days` sets how early the warning starts.
