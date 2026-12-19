# The watcher's own code

Advice: If you did not just edit or upgrade it, compare the listed files with a fresh copy before trusting any other report.

**What it means.** A file of the installed watcher, or its launchd job, differs from what the installer recorded.

**Innocent causes.** You edited the code or the job. You upgraded by copying files and did not run the installer.

**Check it in two minutes.** The evidence lists the changed files. Compare them with the source you installed from.

**If it is real.** Something changed the watcher so it would miss things. Reinstall from a clean copy, then treat the Mac as compromised and run `lockdown`.

**Limits.** This is a tripwire. Someone able to rewrite these files can also rewrite the record they are compared with.

**Silence it.** Run the installer again. It records the current files.
