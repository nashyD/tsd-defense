# Supabase security advisor

Advice: Open the project's Security Advisor in Supabase and fix the errors first. The link in the evidence explains each one.

**What it means.** Supabase checks each database for settings that leave data open. An error, such as a public table with row level security turned off, means anyone with the project's public key can probably read or change that table. Each error is its own finding. Warnings are gathered into one note per project.

**Innocent causes.** The table holds only public data. The table is new and still in development. The table is reached only through server code that uses the service key.

**Check it in two minutes.** The evidence names the table or function. Ask whether a stranger holding your site's public key should be able to read it. If the answer is no, it needs a policy.

**If it is real.** Turn on row level security for the table and add a policy that fits. If the table held personal or payment data while it was open, read the project's API logs for requests you cannot explain.

**Limits.** Paused projects are skipped.

**Silence it.** Fixing the setting clears the finding on the next run. `ack <id>` keeps it listed quietly.
