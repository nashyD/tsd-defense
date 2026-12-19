# Commit author email

Advice: If the commits are still local, fix the email in that repo's git config before you push.

**What it means.** Recent commits made on this Mac, in a repo that pushes to GitHub, carry an author email that is missing from your allowed list. A wrong email can publish a private address, and some hosts refuse to deploy commits from an author they do not know.

**Innocent causes.** A new repo picked up your global email. A git config meant for one client applied to another. You chose that address and have not added it to the list yet.

**Check it in two minutes.** The finding shows the repo, the masked email and the newest commit. Run `git config --show-origin user.email` in the repo to see which file sets the address.

**If it is real.** Set the right address with `git config user.email` in that repo. For commits that are not pushed, `git commit --amend --reset-author` fixes the last one and a rebase fixes several. Pushed commits keep the address unless you rewrite history.

**Silence it.** Add the address, or a pattern such as `*@users.noreply.github.com`, to `secrets.allowed_emails` in the config. An empty list turns the check off.
