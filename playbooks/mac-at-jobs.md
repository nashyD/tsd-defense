# One-time jobs in the at queue

Advice: Run `at -c <job number>` to see what the job will do, and remove it with `atrm <job number>` if it is not yours.

**What it means.** `at` runs a command once at a set time. macOS ships with it switched off, so a waiting job is unusual. The finding stays open while the job sits in the queue.

**Innocent causes.** You scheduled a one-time command yourself. A script you ran used `at` to finish its work later.

**Check it in two minutes.** `atq` lists the jobs. `at -c <job number>` prints the whole script and the environment it will run in.

**If it is real.** Save a copy of the script, then remove the job with `atrm <job number>`. Run `lockdown` and work down the list.

**Silence it.** `ack <id>` keeps it listed quietly until the job runs or is removed.
