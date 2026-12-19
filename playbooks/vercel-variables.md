# Vercel variables that look exposed

Advice: Rename the variable so it loses the public prefix, deploy again, then replace the key it held.

**What it means.** Web frameworks copy every variable whose name starts with a prefix such as `NEXT_PUBLIC_` or `VITE_` into the code sent to browsers. When such a name also says SECRET, PRIVATE, PASSWORD or SERVICE_ROLE the finding is urgent, because anyone who opens the site can probably read the value. A name that says KEY or TOKEN is high. A separate note lists secret-shaped variables that are not marked Sensitive, which means team members can read them in the dashboard.

**Innocent causes.** Some keys are public by design and are skipped. These are anon and publishable keys, site keys, client ids and measurement ids. Browser keys from a few well-known services, such as Firebase, PostHog and the map providers, are skipped too. A key from another service can be public even though its name does not say so.

**Check it in two minutes.** The check sees names only and cannot tell what a value is. Open the variable in Vercel and find out whether the service that issued it calls it a public key. That service's docs describe each key type.

**If it is real.** Replace the key at the service that issued it, since the old one has already gone out to browsers. Store the new one under a name without the public prefix, read it only in server code and mark it Sensitive.

**Silence it.** Add a name that is public by design to `vercel.env_public_ok`. Marking variables Sensitive clears the note.
