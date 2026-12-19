# GitHub deploy keys and account keys

Advice: If you did not add this key yourself, delete it on GitHub now and then find out how it got there.

**What it means.** A new key can act on your code. An SSH key on the account can read and push to every repo you can. A GPG key lets commits show as verified under your name. A deploy key gives one machine access to one repo.

**Innocent causes.** You set up a new computer. You connected a hosting or build service and it added a deploy key. You started signing commits.

**Check it in two minutes.** The evidence gives the key's title, its fingerprint and the date it was added. Compare the fingerprint with `ssh-keygen -lf <your key>.pub` on your own machines. The title of a deploy key usually names the service that made it.

**If it is real.** Delete the key on GitHub, under Settings then SSH and GPG keys, or on the repo's Deploy keys page. Someone had enough access to add it, so change your GitHub password, revoke tokens and sessions you do not recognize, read the recent pushes and run `lockdown`.

**Limits.** Account keys need two read-only scopes. Until you run `gh auth refresh -s read:public_key,read:gpg_key` the check reports that part as blind and watches deploy keys only.

**Silence it.** `ack <id>` once you recognize the key.
