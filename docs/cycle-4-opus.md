# Cycle 4 (Opus): Mac watchdog, 2026-12-24

**Status:** review only; I changed no files. This session refused to run Python, copy files to scratch, search the web or read shared memory. The code findings come from reading the source, and the tests below have not been run. Items marked † are macOS behaviour from memory, so confirm them on a Mac.

## Why it wasn't built
v0.1 does exist (`core.py`, CLI, 6 Python tests, Rust kernels). The hardening is what's missing.

- **The prompt was a list of topics.** It had no action, target files, "done when", false positive limit or build-versus-advise instruction.
- **There was no permission to run anything.** That blocked this run. The cycle 1, 3 and 6 outputs and `.err` files are 0 bytes, so their cause is unknown.
- **The platform wasn't stated.** The host is Linux, so macOS checks need fixtures plus one real Mac run.
- **The Anneal cert isn't the only blocker.** `Spec.lean` sets `property := fun _ => True`, and `Proof.lean` still has an `exact ?_` hole. Fixing TLS alone would prove nothing useful.

## Rewritten prompt
```text
Harden mac-watchdog in ~/workspace/mac-watchdog. Edit the code; don't just advise.

Preflight: run `python3 -m pytest -q tests`. If it's refused, stop and say so first.

Context: read-only macOS auditor (lsof, launchd plists, TCC, cron). The host is
Linux, so test with fixtures and list what still needs a real Mac.

For each row of "Improvements" in docs/cycle-4-opus.md, in order: write a failing
test, make the smallest fix, rerun all tests.

Rules:
- The tool never kills, deletes, uploads or changes settings. No new dependencies.
- A check that couldn't run is reported as NOT CHECKED, never as clean.
- "High" needs evidence of location or signature, never a name alone.
- Every new rule gets one malicious and one benign fixture.
- Rust: test all 16 risk_score inputs and the severity boundaries. Don't claim
  formal verification. Don't bypass TLS.
- Don't commit or push.

Done when: all tests pass, benign fixtures give zero highs, and the README
matches actual behaviour.
Report: test output, files changed, what needs a Mac, open risks.
```
Launch it with permissions, for example: `--allowedTools "Edit" "Write" "Bash(python3 -m pytest:*)" "Bash(cargo test:*)"`

## Improvements, in order
Paths are under `src/mac_watchdog/`.

| # | Problem | Fix |
|---|---|---|
| 1 | Failed checks look clean: errors are swallowed (`core.py:21`, `:87`), then it prints "No findings" and exits 0 | Add a `coverage` list and print `NOT CHECKED: <check> (<reason>)` |
| 2 | `--baseline` shows nothing in the default output: `markdown()` ignores `diff` (`cli.py:8-9`) | Render the diff |
| 3 | `ProgramArguments[0]` is used over `Program` (`core.py:61`), but launchd runs `Program`†, so malware can show a harmless path | Prefer `Program` |
| 4 | `/bin/sh -c /tmp/x` is judged only as `/bin/sh` (`core.py:68-73`) | For interpreters, inspect the arguments too; rate as medium |
| 5 | A plist whose root is a list crashes the whole audit (`core.py:61` is outside the `try`) | Check types and report it as unreadable |
| 6 | The diff ignores changed arguments and cron (`core.py:109-111`) | Add both, plus a hash of the program file |
| 7 | All `com.apple.*` TCC clients are hidden (`core.py:91`), including Terminal, whose Full Disk Access extends to what runs in it† | Always report Terminal; verify other Apple claims by signature |
| 8 | `ps comm` can show a process-chosen name† (`core.py:46`) | Get the real path from `proc_pidpath` |
| 9 | Exit code 2 means both "high finding" and "bad flag" (`cli.py:10`) | Use a different code for findings |
| 10 | Labels go into the report raw, so a newline can forge a finding (`core.py:115`) | Escape newlines, backticks and control characters |

**Later:** listening ports, UDP, and Login Items/background tasks. The README cites Login Items as inspiration, but nothing checks them.

**Rust/Anneal:** Python never calls the kernels, so wire them in or drop them. The 16-case test fully covers `risk_score`. For the cert, find out who issued the one being presented, then retry on a network without TLS interception. Write a real `property` before retrying the proof.

## False positive risks
| Trigger | Innocent cause | Mitigation |
|---|---|---|
| Name such as `helperd` or `agentd` is high even with an unknown path | Vendor helpers | Medium at most without location or signature evidence |
| `/tmp/` anywhere in the path | `~/src/tmp/` dev builds | Match only real temp roots: `/tmp`, `/private/tmp`, `/var/tmp` |
| `/Users/Shared/` | Some game installs† | Medium if validly signed |
| Every non-Apple TCC grant is medium | Zoom, Slack, OBS | List as inventory; alert only on new grants |
| KeepAlive items | Most updaters | Alert only when new or changed |
| Fix 4 | `sh -c "job > /tmp/job.log"` | Keep at medium and show the full command |
| Fix 1 | `lsof` exits 1 on no matches; `crontab` errors when there is no crontab | Treat both as "checked, empty" |

## Tests
By reading, all of these should fail on the current code. Save as `tests/test_hardening.py`.

```python
import json, plistlib, sys
sys.path.insert(0, "src")
from mac_watchdog import cli, core

def load(tmp_path, data):
    d = tmp_path / "LaunchAgents"; d.mkdir()
    (d / "x.plist").write_bytes(plistlib.dumps(data))
    return core.launch_items(home=tmp_path)

def test_program_beats_arguments(tmp_path):
    items = load(tmp_path, {"Label": "x", "Program": "/tmp/x",
                            "ProgramArguments": ["/usr/libexec/ok"]})
    assert core.persistence_findings(items)

def test_interpreter_payload(tmp_path):
    items = load(tmp_path, {"Label": "x", "RunAtLoad": True,
                            "ProgramArguments": ["/bin/sh", "-c", "/tmp/x"]})
    assert core.persistence_findings(items)

def test_list_root_plist_does_not_crash(tmp_path):
    assert load(tmp_path, ["bad"])[0]["parse_error"]

def test_plist_listed_once(tmp_path):  # home= maps two dirs to one folder
    assert len(load(tmp_path, {"Label": "x", "ProgramArguments": ["/opt/x"]})) == 1

def test_diff_sees_changed_args():
    def rep(a):
        return {"launch_items": [{"label": "x", "program": "/bin/sh", "args": [a]}]}
    assert core.diff_baseline(rep("a"), rep("b"))["new_launch_items"]

def test_default_output_shows_diff(tmp_path, monkeypatch, capsys):
    new = {"baseline_id": "b", "findings": [], "tcc_grants": [], "cron": [],
           "launch_items": [{"label": "new.agent", "program": "/opt/x", "args": []}]}
    old = tmp_path / "old.json"
    old.write_text(json.dumps({"launch_items": [], "tcc_grants": []}))
    monkeypatch.setattr(cli, "audit", lambda: new)
    cli.main(["--baseline", str(old)])
    assert "new.agent" in capsys.readouterr().out

def test_missing_tool_is_not_clean(monkeypatch):
    def missing(*a, **k): raise FileNotFoundError("lsof")
    monkeypatch.setattr(core.subprocess, "run", missing)
    monkeypatch.setattr(core, "launch_items", lambda: [])
    monkeypatch.setattr(core, "tcc_grants", lambda: [])
    assert "NOT CHECKED" in core.markdown(core.audit())

def test_terminal_full_disk_access_reported():
    assert core.tcc_findings([{"service": "Full Disk Access",
                               "client": "com.apple.Terminal", "db": "x"}])

def test_dev_tmp_folder_not_flagged():
    row = {"command": "server", "pid": 9, "name": "x"}
    assert not core.network_findings([row], {9: "/Users/u/src/tmp/server"})
```

**Needs a real Mac:** TCC with and without Full Disk Access, `lsof` with and without root, and a false positive count on a known-clean machine.

**Next:** run the rewritten prompt with those permissions, starting with rows 1–3. They cause false "clean" results or hide changes.
