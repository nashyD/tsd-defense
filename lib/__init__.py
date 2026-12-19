"""Core library. The project name lives here so a rename is a one-line change."""
APP = "tsd-defense"
VERSION = "2.0.0"
UA = "%s/%s" % (APP, VERSION)
LABEL = "local.%s" % APP
SEVERITIES = ("urgent", "high", "note")
RANK = {"urgent": 0, "high": 1, "note": 2}
