# TSD Defense

TSD Defense is a set of small scheduled watchers for one Mac and the accounts behind it. When something changes that could mean a break-in, you get one message with the evidence attached. It reports and never changes anything on its own.

It is built for one person who runs their own machine, code and sites with no security team behind them. It runs as your user, needs no administrator rights, and is plain standard-library Python that you can read in an afternoon. One check out of the whole set uses a model, and it runs inside a lock that is tested before the first read and again every week.

![The status page, rendered from demo data](docs/status.png)

The same demo page is live at https://nashyd.github.io/tsd-defense/.

## What it watches

<!-- checks:start -->
**This Mac.** On by default. Needs no accounts.

| Check | Runs | Watches |
| --- | --- | --- |
| `agent.files` | hourly | Agent instruction and skill files |
| `agent.mcp` | every 15 minutes | MCP servers for AI agents |
| `agent.settings` | every 15 minutes | Agent and editor settings that run commands |
| `bait.decoys` | every 15 minutes | Decoy credential files |
| `browser.extensions` | hourly | Browser extensions |
| `browser.policy` | every 15 minutes | Browser policies and sideloaded extensions |
| `mac.at_jobs` | every 15 minutes | One-time jobs in the at queue |
| `mac.crontab` | every 15 minutes | Cron jobs |
| `mac.dev_tools` | every 15 minutes | Developer tools |
| `mac.disk` | every 15 minutes | Disk space |
| `mac.dns_proxy` | hourly | DNS servers and system proxy |
| `mac.filevault` | every 15 minutes | FileVault disk encryption |
| `mac.firewall` | every 15 minutes | Firewall |
| `mac.gatekeeper` | every 15 minutes | Gatekeeper |
| `mac.git_config` | every 15 minutes | Git settings that run programs |
| `mac.launch_items` | every 15 minutes | Launch agents and daemons |
| `mac.listening_ports` | every 15 minutes | Listening network ports |
| `mac.login_hook` | every 15 minutes | Login and logout hooks |
| `mac.login_items` | hourly | Login items |
| `mac.memory` | every 15 minutes | Memory pressure |
| `mac.package_registries` | every 15 minutes | Package registry settings |
| `mac.panics` | every 15 minutes | Kernel panic reports |
| `mac.plugin_folders` | every 15 minutes | Plug-in folders |
| `mac.privileged_helpers` | every 15 minutes | Privileged helper tools |
| `mac.profiles` | hourly | Configuration profiles |
| `mac.remote_login` | every 15 minutes | Remote login (SSH) |
| `mac.reopen_apps` | hourly | Apps set to reopen at login |
| `mac.screen_lock` | every 15 minutes | Screen lock |
| `mac.sensitive_names` | hourly | Sensitive files left in Downloads and Desktop |
| `mac.session_env` | every 15 minutes | Session environment |
| `mac.sip` | every 15 minutes | System Integrity Protection |
| `mac.ssh_authorized_keys` | every 15 minutes | SSH keys that can log in |
| `mac.stealer` | every 15 minutes | Stealer traces |
| `mac.sudo_pam` | every 15 minutes | sudo sign-in rules |
| `mac.sudoers` | every 15 minutes | sudo rules |
| `mac.system_extensions` | hourly | System extensions |
| `mac.token_files` | every 15 minutes | Token file permissions |
| `mac.watched_files` | every 15 minutes | Watched files |
| `self.code` | every 15 minutes | The watcher's own code |

**Sites and domains.** Your own URLs and DNS names.

| Check | Runs | Watches |
| --- | --- | --- |
| `dns.expiry` | daily | Domain registration expiry |
| `dns.records` | daily | DNS records |
| `sites.certificates` | hourly | Site certificates |
| `sites.uptime` | hourly | Site uptime |

**Code and GitHub.** Local repositories and your GitHub account, through the `gh` tool.

| Check | Runs | Watches |
| --- | --- | --- |
| `github.actions` | daily | GitHub Actions runners, workflows and secrets |
| `github.dependabot` | daily | GitHub Dependabot alerts |
| `github.keys` | daily | GitHub deploy keys and account keys |
| `github.repos` | daily | GitHub repos turning public |
| `repos.autorun` | daily | Repos that carry auto-run config |
| `secrets.commits` | daily | Secrets in recent commits |
| `secrets.history` | daily | Keys in shell history |
| `secrets.identity` | daily | Commit author email |

**Cloud providers.** Read-only API tokens kept in the Keychain.

| Check | Runs | Watches |
| --- | --- | --- |
| `supabase.advisors` | daily | Supabase security advisor |
| `supabase.projects` | daily | Supabase projects |
| `vercel.projects` | daily | Vercel projects, domains and variable names |
| `vercel.team` | daily | Vercel team members and deployers |
| `vercel.variables` | daily | Vercel variables that look exposed |

**Account mail.** The one check that uses a model. Off by default.

| Check | Runs | Watches |
| --- | --- | --- |
| `mail.reader` | daily | Account-security mail |
<!-- checks:end -->

Run `tsd-defense checks` to see every check and whether it is on. A fresh install runs the Mac tier only. The other tiers switch on in the config once you give them something to watch.

## What a message looks like

This one is made by `tsd-defense demo` from invented data.

<!-- sample:start -->
```text
Subject: URGENT: New software: Sync Helper: 1 launch agent, 1 listening port, 1 login item

Urgent from tsd-defense. Nothing was changed on its own.

* New software: Sync Helper: 1 launch agent, 1 listening port, 1 login item
    - New launch agent: com.example.synchelper.agent  [#43]
    - New listening port: synchelperd on 47213  [#44]
    - New login item: Sync Helper  [#45]
    Program: ~/Library/Application Support/SyncHelper/synchelperd
    Signed by: Example Software Ltd (team TEAM000001), no notarization
    Downloaded from: hxxps://downloads[.]example[.]test/synchelper-2.4.pkg
    Advice: If you did not just install or update something, open the plist and see what it runs before you do anything else.

Details:      tsd-defense show <id>
False alarm:  tsd-defense false-alarm <id>
Seen it:      tsd-defense ack <id>
```
<!-- sample:end -->

An urgent message goes out the moment something urgent is found. A daily one goes out only on days with news, and the Monday one always goes out, so a week without it means the watcher itself is down.

## Why it stays quiet

The first version ran on one Mac for nine days and logged 392 findings. 331 of them arrived on the first day, 49 were marked urgent, and only a handful deserved a look. Each rule below exists because of one of those false alarms, and each has a regression test named after the incident.

**A check that cannot see says so.** Every check ends fine, with a finding, or blind. A command that times out, a folder macOS refuses to open, an API that answers 500 and output in a shape the parser does not know all count as blind. Blind never reads as "nothing there" and never as "it is switched off". The report lists blind checks until they can see again.

**The first run reports nothing.** Whatever is on the Mac at install is recorded as normal, and `tsd-defense inventory` prints that record. After that only changes are reported. An answer that comes back empty or half missing does not rewrite the record. When one source fails, its part of the baseline is left alone, and a removal counts only after two runs agree.

**Related changes arrive as one message.** Installing an app can add a launch agent, a login item and a listening port. Those arrive as one message under the app's signer. A macOS update that renames system services becomes a single note.

**A change is reported once.** After that it is closed. A standing condition, such as disk encryption being off, stays listed while it is true and clears by itself.

**Evidence comes with the alert.** For a new program you see who signed it, whether Apple notarized it, when it arrived and where it was downloaded from. Each check has a short playbook covering what the finding means, the innocent causes, how to check in two minutes and what to do if it is real. `tsd-defense show <id>` prints both.

**Alerts are budgeted.** The targets are one urgent message a week at most and five new items a day at most. The Monday email shows how each check did against that. `tsd-defense false-alarm <id>` counts against the check that raised it.

## Install

```bash
git clone https://github.com/nashyD/tsd-defense.git
```

```bash
cd tsd-defense && ./install.sh
```

It needs macOS and Python 3.9 or newer. The stock `/usr/bin/python3` works, and the installer picks the newest Python it finds. Python 3.9 is past its end of life, so a current one from python.org or Homebrew is the better choice.

The installer copies the code to `~/Library/Application Support/tsd-defense`, writes one launchd job for your user, and lets launchd make the first run. Doing the first run from inside launchd matters, because macOS privacy rules differ there and the install report shows exactly what the job can and cannot see. It ends by recording a hash of the installed files, which the watcher checks on every run.

The job runs every 15 minutes, at login, and within seconds of a change to a launch folder, a shell profile or your SSH files.

`tsd-defense uninstall` removes the job and the code. `tsd-defense uninstall purge` also removes the state and the config.

## Using it

| Command | What it does |
| --- | --- |
| `status` | Open findings and the state of every check |
| `show <id>` | One finding with its evidence and playbook |
| `ack <id>` | You have seen it |
| `false-alarm <id>` | It was wrong, and the check's noise score goes up |
| `snooze <id> <days>` | Hide it for a while |
| `ignore <id>` | Never report this one again |
| `ignore --title "text" --days 30` | Hide findings whose title contains a text, with an end date |
| `inventory` | Everything recorded as normal |
| `checks` | Every check and whether it is on |
| `run <check>` | Run one check now and print the result without saving it |
| `doctor` | Check the install, the schedule, the tools, the secrets and which checks are blind |
| `send-test` | Send a test message through every channel |
| `demo [folder]` | Render the status page and sample reports from invented data |

The same information sits in `status.html` in the state folder. It is one static file, rewritten after each run, with no server and no outside requests. Beside it, `status.json` holds the counts on one line for anything that wants to show a number.

## The Dock app

`mac-app/` holds a small Mac app that shows the status page in its own window and puts a count on its Dock icon. The count is open urgent findings plus alerts that were sent and have no answer yet. The icon shows `!` when the watcher has written no summary for two hours or its config has errors.

```bash
mac-app/build.sh
```

```bash
cp -R "mac-app/build/TSD Defense.app" ~/Applications/
```

Building it needs the Xcode command line tools. The app is one Swift file that reads the two status files in the state folder. It blocks every network load, so a link on the page cannot open a browser or send anything out. Closing the window leaves the app in the Dock, which keeps the count in view. The build is signed ad hoc, and that is enough for the Mac that built it.

## Config

The config lives at `~/Library/Application Support/tsd-defense/config.json`. A missing file is a valid config. Unknown keys are errors, so a typo cannot quietly switch a check off. `config.example.json` lists every option with its default.

Secrets never go in the config. It names Keychain items, and the watcher reads them at run time:

```bash
security add-generic-password -s tsd-defense-mail -a "$USER" -w
```

A small config that adds email, two sites and a domain:

```json
{
  "tiers": ["mac", "sites"],
  "deliver": {
    "email": {
      "enabled": true,
      "provider": "resend",
      "from": "watch@example.com",
      "to": "you@example.com",
      "keychain_service": "tsd-defense-mail"
    }
  },
  "sites": {"urls": ["https://example.com"]},
  "dns": {"domains": ["example.com"]}
}
```

Any check can be switched off or capped:

```json
{"checks": {"mac.listening_ports": {"max_severity": "note"}, "mac.memory": {"enabled": false}}}
```

## The mail reader

Providers announce most account takeovers by email, as a new sign-in, a new key or an app given access. Sorting that mail needs judgment, so this one check uses a model. Email is also hostile text written by strangers, so the code boxes the model in.

- It runs as a headless Claude Code session with two read-only Gmail tools. It has no shell, file tools or write tools.
- That lock is tested before the first read and again every week. The test asks the locked session to use a tool it was not given and passes only when the refusal is seen. If a forbidden tool ever runs, the reader switches itself off and says so.
- The code reads Gmail's raw search result from the session's output stream, so it knows every thread without relying on the model's account of it. A thread the model skips is reported.
- Mail from the provider senders you list always appears, at least as a note. A crafted email can talk another thread down to a note and can never hide it.
- The model picks a kind from a fixed list. The title, the advice and the service name come from the code.
- At most three mail findings can be urgent in one run.
- Mail the watcher sent itself is left out, because its alerts quote the very words the search looks for.
- The session keeps no transcript.

It is off until you add `"reader"` to `tiers`. It needs Claude Code with the Gmail connector. Use a strong model for it. The rules above hold with any model, while judgment on unusual mail gets worse with a weaker one.

## Bait

A stealer that copies your files and leaves creates nothing to notice afterwards. Reading a file does not even move its access time on a current Mac. Bait covers that gap. These are decoy credentials from a canary service, planted where stealers look, that email you the moment anyone uses one.

```bash
tsd-defense bait suggest
```

```bash
tsd-defense bait plant ~/.aws/credentials ./token-from-the-canary-service.txt
```

You create the tokens. `bait plant` refuses any path where a file already exists, so it can never overwrite a real credential. From then on the decoys are checked every run, the other checks skip them, and with the mail reader on, a canary alert is always urgent.

The alert arrives after the theft, and free cloud-key canaries can be recognized by their pattern, so plant more than one kind.

## Lockdown

```bash
tsd-defense lockdown
```

This prints the cut-off checklist for a suspected break-in. It lists what to sign out, revoke and rotate, in order of damage, with a direct link to each provider's security page. It looks at which login files exist on the Mac, by name only, so the list fits your machine, and it runs nothing.

## Quarantine

```bash
tsd-defense quarantine 12
```

For a finding about a launch agent, this unloads it and moves its plist into a quarantine folder after you type yes. Nothing is deleted, the action is logged, and `tsd-defense restore 12` puts it back. For a system-wide item it prints the `sudo` commands for you to run. The scheduled job never calls any of this.

## What it leaves to other tools

This is a tripwire that runs every few minutes as an ordinary user. Several good tools do jobs it does not attempt, and they work well beside it.

- [BlockBlock](https://objective-see.org/products/blockblock.html) asks you at the moment something installs persistence.
- [KnockKnock](https://objective-see.org/products/knockknock.html) lists everything persistent on demand, with VirusTotal results.
- [LuLu](https://objective-see.org/products/lulu.html) or Little Snitch filters outgoing connections.
- [Santa](https://github.com/northpolesec/santa) blocks unapproved programs from running.
- [osquery](https://osquery.io) answers arbitrary questions about a fleet.
- [agent-scan](https://github.com/snyk/agent-scan), formerly mcp-scan, inspects MCP servers and agent skills for poisoned tool descriptions. TSD Defense reads a new add-on once against a few plain rules, which is a first look and no replacement for that.

Two checks follow ideas from other projects. `mac.dev_tools` answers the attack that [Snapback](https://github.com/hsouf/Snapback) describes, where a script swaps a file inside a Homebrew package. The plain rules for new agent add-ons follow the kind of rule [NATION Guard](https://github.com/devnord23/nation-guard) applies to skills.

## Limits

- It sees a change at the next run, minutes later. It does not block anything.
- It runs as your user. Malware with administrator rights can hide from it or change it. The hash of its own files is a tripwire, since anyone able to rewrite the code can also rewrite the record.
- Some folders need Full Disk Access for the Python that launchd runs. Without it those checks report blind and say why.
- Bait tells you after files were taken.
- `mac.dev_tools` reads the programs at the top of each Homebrew package and nothing deeper. A swap made within ten minutes of an install becomes part of the record. It cannot tell an upgrade you ran from a version folder that something else made, so every version change is listed in a note.
- The rules for new agent add-ons go by wording and read an add-on once, when it first appears. Text written to dodge them passes. They pass over folders of built code and stop at a time limit, and the note says what was left unread.
- The mail reader depends on Claude Code and a Gmail connector, and both change over time. Its lock test exists for that reason.
- It will never touch a system you do not own. There is no scanning back and nothing hidden inside a decoy.

## Privacy

There is no telemetry. The Mac tier makes no network requests at all. The other tiers contact only what they watch: your own sites, your DNS names through the system resolver, GitHub through `gh`, and the Vercel and Supabase APIs with the tokens you gave. Three kinds of request go elsewhere. `dns.expiry` asks each domain's own registry when the registration ends, over RDAP, the public protocol that replaced WHOIS. To find the registry it fetches IANA's public list about once a week, and that request carries no domain name. One small request to captive.apple.com tells "offline" from "site down". Email goes out through the mail service you configure. State, config and reports stay in your Library folder with owner-only permissions. Text from outside, such as extension names and email subjects, has control characters stripped and links defanged before it is stored or sent.

## Tests

```bash
python3 -I -m unittest discover -s . -p "test_*.py" -t .
```

Commands, HTTP calls and clocks are injected, so no test touches the real machine. Every fixture is written by hand from invented data. The false alarms the regression tests are named after happened on a real Mac, and none of that Mac's data is in this repository.

## License

MIT. See `LICENSE`.
