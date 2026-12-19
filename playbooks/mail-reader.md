# Account-security mail

Advice: Open the account's security page by typing its address yourself, and compare what it shows with the email.

**What it means.** A provider emailed about your account. It may be a sign-in, a new key or token, an app given access, or a changed password or recovery detail. The reader sorted the mail. The kind and the advice come from fixed lists in the code, and the service name comes from the sender's address.

**Innocent causes.** You signed in on a new device or browser. You created the key yourself. A tool you use asked for a login code.

**Check it in two minutes.** Read the subject, sender and date in the evidence. Go to the provider's security page directly, never through a link in the email, and look at recent sessions, keys and connected apps.

**If it is real.** Remove the key, session or app, change the password, and run `lockdown` for the full order of work.

**About the reader.** It is a model reading hostile text, so it is boxed in. It has two read-only mail tools and nothing else, and that lock is tested weekly. Mail from your listed provider senders always appears, whatever the model says. A finding that says the lock failed means the reader is switched off until `selftest` passes.

**Silence it.** `ack <id>`. To stop a sender's routine mail from showing as notes, take it out of `reader.provider_senders`.
