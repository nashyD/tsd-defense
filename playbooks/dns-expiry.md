# Domain registration expiry

Advice: Renew the domain at your registrar today and turn on automatic renewal.

**What it means.** A domain's registration ends soon. High means under 30 days. Urgent means under 7 days, or already past. After it lapses the site and the mail stop, and some weeks later anyone can register the name and receive mail sent to it.

**Innocent causes.** Automatic renewal is on and the registrar renews close to the date. You are letting the domain go on purpose.

**Check it in two minutes.** Sign in to the registrar and read the expiry date and the renewal setting. Check that the card on file is still valid.

**If it is real.** Renew it. If the domain already lapsed, most registrars allow recovery for about a month at a higher price.

**Limits.** The date comes from the domain's own registry over RDAP, so the registry sees the lookup and nobody else does. Some registries run no RDAP service or publish no date there, and the check says it is blind for those domains. When a registry drops the connection, the name is asked once more at the end. If that fails too, the check is blind for that domain until the next day's run.

**Silence it.** It clears by itself after renewal. Remove a domain you are letting go from `dns.domains`.
