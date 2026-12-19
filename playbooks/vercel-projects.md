# Vercel projects, domains and variable names

Advice: A domain you did not add is the one to act on. Open the project's Domains page and see where it points.

**What it means.** A project, a domain on a project, or an environment variable name is new since the last look. A domain added to your project can serve your site under another name, or send your visitors somewhere else through a redirect. The check reads variable names and never their values.

**Innocent causes.** You created a project, connected a domain or added a variable. An integration added its own variables when you installed it.

**Check it in two minutes.** Findings for one project are shown together, so read them as one story. Open the project in Vercel and compare its Domains and Environment Variables pages with the evidence. The team's Activity log names who made each change.

**If it is real.** Remove the domain or the variable. Whoever made the change had access to the team, so check its members and recent deployments. Replace the keys stored in that project.

**Silence it.** `ack <id>`. Each change is reported once.
