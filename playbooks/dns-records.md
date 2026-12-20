# DNS records

Advice: Sign in to your registrar and DNS host and compare the records there with the evidence. If they differ from what you set, change those passwords first.

**What it means.** A domain's records changed. Name servers decide where everything else points. MX records decide who receives the domain's mail, password reset mail included. TXT and DMARC records decide who may send mail as you. A changed address is reported only when the host behind it stops answering like your hosting provider. A domain with no DMARC record at all gets a standing note, which clears by itself once a record is published.

**Innocent causes.** You moved the domain to a new DNS host, mail provider or web host. You verified the domain with a new service, which adds a TXT record. Your provider renamed its servers.

**Check it in two minutes.** The evidence lists what was added and what was removed. Run `dig +short NS <domain>` yourself and compare the answer with your DNS host's dashboard. A name server or mail server at a company you do not use is the sign to act on.

**No DMARC record.** Without one, anyone can send mail that claims to come from the domain and the receiving server has no instruction from you. A safe first record is a TXT record at `_dmarc.<domain>` with the value `v=DMARC1; p=none; rua=mailto:<an address you read>`. It changes nothing about delivery and starts the reports. Once the reports show only your own senders passing, move to `p=quarantine` and then `p=reject`. A domain that sends no mail can go straight to `p=reject`. A record on the parent name covers its subdomains, and the check looks there before it reports. A name on a domain that belongs to someone else, such as a hosting company's, is covered by whatever that company publishes. The record is theirs to add, so `ignore <id>` the note for that name.

**If it is real.** Sign in to the registrar, restore the records, change the password, turn on two-step sign-in and lock the domain against transfer. Mail may have been read while the MX records pointed elsewhere, so reset the passwords of accounts that send reset mail to that domain.

**Limits.** Someone who points the domain at a server on the same hosting provider still answers with that provider's header, and the address rule does not see it. The DMARC lookup walks up to a two-label parent and skips one shaped like a registry's own name, such as `co.uk`. It goes by shape and keeps no list, so a rarer registry name is still asked.

**Silence it.** `ack <id>`. Set `dns.provider_header` so a provider that hands out new addresses stays quiet.
