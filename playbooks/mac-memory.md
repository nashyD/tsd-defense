# Memory pressure

Advice: Close the heaviest apps or stop parallel jobs now, before the Mac freezes.

**What it means.** Almost all memory is in use. macOS is about to start closing apps, and a Mac that stays in this state under load can freeze or panic.

**Innocent causes.** Many browser tabs, a video render, several virtual machines or agents running at once, an app that leaks memory.

**Check it in two minutes.** Open Activity Monitor, Memory, and sort by Memory. The graph at the bottom shows the pressure. `sysctl -n kern.memorystatus_level` prints the free percentage this check reads.

**If it is real.** Quit what you can. If one program keeps growing, restart it and remember its name for next time.

**Silence it.** Lower `mac.memory_low_percent` in the config. To keep the finding and lose the alert, set `"mac.memory": {"max_severity": "high"}` under `checks`.
