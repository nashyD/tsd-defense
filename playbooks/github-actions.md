# GitHub Actions runners, workflows and secrets

Advice: Read the workflow file or the runner on GitHub before the next push sets it off.

**What it means.** Something changed in how a repo runs automated jobs. A workflow file is a script that GitHub runs with the repo's secrets in reach. A self-hosted runner is a machine those jobs run on. Someone who steals a token often adds or edits a workflow so that it sends them the secrets.

**Innocent causes.** You added or edited a workflow. A template or a tool such as Dependabot added one. You registered a runner or added a secret. An edit made in GitHub's web editor is reported as high, because no clone on this Mac has that version yet.

**Check it in two minutes.** A changed workflow is a note when a clone on this Mac holds the same version, and high when none does. Open the file's history on GitHub and read the change. Look for a step that sends data to an address you do not know, or one that runs a script fetched from the internet. For a runner, open the repo's Settings, then Actions, then Runners.

**If it is real.** Remove the workflow or the runner. Replace every secret the repo's jobs could read, because a workflow can print them. Then revoke tokens you do not recognize and run `lockdown`.

**Limits.** The commit author is never used as proof, since a stolen token pushes under your name. Only the most recently pushed repos are asked, and `github.repo_limit` sets how many. Local clones are looked for under `secrets.roots`.

**Silence it.** `ack <id>`.
