# Vercel team members and deployers

Advice: If you did not invite this person, remove them from the team now and then read the recent deployments.

**What it means.** Someone new can act on a Vercel team. The finding is a new member or a pending invite, a changed role, or a deployment by an account that has not deployed there before. A team member can read environment variables and ship code to your live sites.

**Innocent causes.** You invited a colleague or a client. A git integration or a bot account made its first deployment. A role was changed on purpose.

**Check it in two minutes.** Open the team's Members page and its Activity log in Vercel. The log shows who sent the invite and when. For a deployer, open the deployment named in the evidence and look at the commit behind it.

**If it is real.** Remove the member and roll back any deployment they made. Replace the environment variables they could read, starting with database and payment keys. `lockdown` prints the full list in order.

**Silence it.** `ack <id>`. List the accounts that are allowed to deploy under `vercel.expected_deployers`.
