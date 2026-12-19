# GitHub Dependabot alerts

Advice: Open the alert on GitHub and merge the update it offers, or upgrade the package yourself.

**What it means.** GitHub found a package with a known security hole, rated critical or high, in one of your repos. Each finding covers one package in one repo and stays open until the alerts for it are closed on GitHub.

**Innocent causes.** Most alerts are routine. A library you depend on published a fix. Often the hole sits in code your project never calls, or in a tool used only while building.

**Check it in two minutes.** The evidence names the advisory, the file that pulls the package in and the version that fixes it. Read the advisory summary and decide whether your project uses the affected part.

**If it is real.** Upgrade to the fixed version and deploy. If the hole could have been used against a live site, read that site's logs for the time it was exposed.

**Limits.** A repo with Dependabot alerts turned off reports nothing. Only the most recently pushed repos are asked, and `github.repo_limit` sets how many.

**Silence it.** Fixing or dismissing the alert on GitHub clears the finding on the next run. `snooze <id>` hides it for some days.
