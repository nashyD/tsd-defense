# Decoy credential files

Advice: If you did not move or edit the decoy yourself, treat it as someone going through your files and run `lockdown`.

**What it means.** A decoy file you planted is missing or different. A separate, louder signal comes by email from the canary service when a decoy is used.

**Innocent causes.** You deleted or edited it. A cleanup tool removed it. A real tool overwrote it because the decoy sits where that tool keeps its own file.

**Check it in two minutes.** Look at the path in the finding. Ask whether you or a tool you ran touched that folder today.

**If it is real.** Run `lockdown` and work down the list. Plant a fresh decoy afterwards, with a new token.

**Silence it.** Remove the path from `bait.paths` in the config if you no longer want that decoy.
