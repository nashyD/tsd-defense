# Secrets in recent commits

Advice: Change the key first. Cleaning the repo comes second, because a pushed key has to be treated as already copied.

**What it means.** gitleaks found something shaped like a key or password in a commit from the last few days. Urgent means the commit is already on a remote branch. High means it is still only on this Mac.

**Innocent causes.** A test fixture or example value looks like a key. The key belongs to a local service that never leaves this Mac. A hash or an id happens to start with a familiar prefix.

**Check it in two minutes.** The finding names the repo, the file, the line, the rule and the commit. The value is never copied. Run `git show <commit> -- <file>` in that repo and read the line.

**If it is real.** Change the key at the service that issued it, then look at that service's logs for use you do not recognize. If the commit is local only, amend or rebase it out before you push. If it is pushed, the new key is what protects you, since other clones keep the old commit even after you rewrite history.

**Silence it.** `false-alarm <id>` for a wrong match. For values that keep matching, write a gitleaks config with an allowlist and put its path in `secrets.gitleaks_config`.
