# Kernel panic reports

Advice: Open the report in Console and read its first lines. Most panics come from memory pressure, a driver or failing hardware.

**What it means.** macOS crashed hard enough to restart, and wrote a report about it.

**Innocent causes.** Running out of memory or disk, a buggy driver or kernel extension, a bad cable or dock, failing hardware.

**Check it in two minutes.** Open Console, Crash Reports, or open the file named in the evidence under `/Library/Logs/DiagnosticReports`. The panic line near the top names the part that failed. See whether a disk or memory finding was open at that time.

**If it is real.** One panic is rarely an attack. Repeated panics that name the same extension mean that software should be updated or removed. Panics with no pattern point at hardware.

**Silence it.** `ack <id>`. Each report is told once.
