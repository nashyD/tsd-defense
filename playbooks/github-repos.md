# GitHub repos turning public

Advice: If you did not mean to publish it, make the repo private again in its settings, then check what was in it.

**What it means.** A repo on your GitHub account is public, and the last time this check looked it was private or did not exist. Anyone can now read the code and the whole history, including files that were committed once and deleted later.

**Innocent causes.** You published a project on purpose. You forked a public repo. You created a new public repo.

**Check it in two minutes.** Open the repo on GitHub and read the visibility badge beside its name. Your account's security log, under Settings, shows who changed the visibility and when.

**If it is real.** Make the repo private under Settings, Danger Zone. Treat every key that was ever committed to it as copied, and replace those keys. If you did not make the change, someone else holds your account or a token for it. Sign out other sessions, revoke tokens you do not recognize and run `lockdown`.

**Silence it.** List repos that are meant to be public under `github.expected_public` in the config, written as `owner/name`. `ack <id>` for a one-off.
