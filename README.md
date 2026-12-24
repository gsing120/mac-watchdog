# Mac Watchdog

Read-only defensive auditor for macOS: who is connected, what persists, who has powerful privacy grants.

Inspired by the three-signs check: `lsof -i`, Activity Monitor PID verification, Login Items / Full Disk Access / Screen Recording. This tool automates the evidence gathering. It never kills, deletes, uploads, or changes settings. A clean report is not proof a Mac is clean.

## Run
```bash
PYTHONPATH=src python3 -m mac_watchdog.cli
PYTHONPATH=src python3 -m mac_watchdog.cli --json > baseline.json
PYTHONPATH=src python3 -m mac_watchdog.cli --baseline baseline.json
```

## Checks
- Established TCP connections (`lsof`) joined to process paths (`ps`)
- LaunchAgents/LaunchDaemons plists, unusual paths, KeepAlive
- TCC grants: Full Disk Access, Screen Recording, Accessibility, Mic, Camera (read-only, when readable)
- Cron entries, baseline diff for new persistence/privacy grants

## If multiple high findings
Disconnect from network, change passwords on a clean device, preserve evidence, get professional help. Do not delete first and investigate later.

MIT. Defensive use only.
