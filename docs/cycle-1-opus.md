# Cycle 1 (Opus): Mac Watchdog

**Status:** This is a review by reading only. Python, pytest, cargo, the shared-memory brief and the skills search were all blocked by approvals, so the tests below have not been run. No repo files were changed. I saw this cycle's message and `REPROMPT-CYCLES.md`, not the original build prompt.

## Why it looks "not built"

Most of v0.1 exists: `lsof`, launchd, TCC, cron, baseline diff and Rust kernels. **The Anneal cert is not what blocks the watchdog**, because Python never calls the Rust crate. The gaps trace back to what the prompt left out:

| Missing from prompt | Result |
|---|---|
| Target host | Built on Linux, with no captured macOS output as fixtures |
| What a failed check means | `run()` returns `""` on any error, so a failed check looks clean (`core.py:21`) |
| List of persistence surfaces | README mentions Login Items, but nothing collects them |
| Severity policy | Path substrings and a five-name list produce "high" |
| Role of Rust | Severity logic exists twice, unconnected |
| Property to prove | `Spec.lean` says `property := True` and `Proof.lean` has a hole, so a pass would prove nothing useful |

## Rewritten prompt

```text
Harden mac-watchdog, a read-only macOS auditor (Python 3.10+, stdlib only).

HOST: Development is on Linux; the target is macOS. Parsers are pure functions
tested on fixtures. Label macOS behaviour not confirmed on a real Mac UNVERIFIED.

NEVER: write outside stdout, kill, delete, change settings, use the network,
request sudo, or bypass TLS.

COLLECT: TCP established + listening, UDP; LaunchAgents/Daemons; cron; TCC;
Login Items/background items if readable without root, otherwise report skipped.

COVERAGE: Each collector returns {status: ok|partial|failed|unsupported, reason, rows}.
If any is not ok, the report starts with INCOMPLETE and names the blind spots.
Never print "no findings" for a check that did not run.

SEVERITY: high needs two independent signals (e.g. temp path + invalid
signature). A name match alone is never high. Each finding states its evidence,
a likely benign explanation, and one safe verification step.

INPUT IS HOSTILE: Plists, labels and process names may be attacker-controlled.
One bad file must not stop the audit. Escape control characters on output.

RUST/ANNEAL: Optional; must not block the Python tool. Claim "verified" only with
a non-trivial spec, no holes, and a passing run.

DONE: Each bug has a test that failed first. Paste real test output. List what
was not run. Ask before commit or push.
```

## Result: concrete improvements

**P0: wrong or missing results**
1. **Baseline diff is never shown.** `markdown()` ignores `report["diff"]`, so the README's `--baseline` command prints no diff without `--json`. Render it.
2. **Failed checks look clean.** Add coverage status. TCC errors are also swallowed (`core.py:87`).
3. **One plist can crash the audit.** A valid plist whose root is a list fails at `data.get` (`core.py:61`), outside the `try`. The TCC `exists()` call (`core.py:81`) is also unguarded and may raise if access is denied.
4. **The wrong executable is checked.** launchd prefers `Program`, but the code prefers `ProgramArguments[0]`. Payloads such as `/bin/bash -c /tmp/evil` are missed too. Check `Program` and all arguments.
5. **The diff misses payload swaps.** It compares only label and program. Add arguments, plist hash and cron.

**P1: coverage and trust**

6. `run_at_load` is collected but never used. Flag it when the program is in a hidden or user-writable path.
7. `immutable=1` makes SQLite ignore the WAL, so recent TCC grants can be missed. Try `mode=ro` first, and mark any immutable fallback as possibly stale.
8. Skipping every `com.apple.*` TCC client hides Terminal with Full Disk Access. Show it as low.
9. Add a local `codesign` check. It is the best single way to cut false positives.
10. Exit code 2 means both "high finding" and "bad arguments". Use 0 clean, 1 high, 2 usage, 3 incomplete.

**P2: hygiene**

11. Add `.gitignore` for `rust/target/` and `__pycache__/` before the first commit.
12. Keep Rust experimental. `risk_score` has only 16 inputs, so an exhaustive test covers it without Anneal.
13. For the cert, identify who issued the one being rejected. If it is a proxy CA, have its owner add it to the trust store. Do not bypass TLS.

## False positive risks

| Rule | Benign trigger | Fix |
|---|---|---|
| Name list + `lsof` 9-character truncation | The MacUpdater app becomes `macupdate`: **high** | Use `lsof +c 0`; name alone is at most low |
| Name match with unknown path | `ps` failed or the process exited: **high** | Report as partial coverage |
| `/tmp/` anywhere in path | `/Users/u/code/tmp/tool` | Match real temp roots only |
| `/.cache/`, `/Users/Shared/` | Developer tools, game launchers | Require a bad signature as well |
| Any non-Apple KeepAlive | Most updaters, VPN and backup agents | Group by signer; highlight only new items |
| Any third-party TCC grant | Zoom with camera access | Inventory first; flag new grants |
| Rust: KeepAlive + privacy + network = 50 | Remote support or backup app: **high** | Require an unusual path or bad signature |

The opposite risk matters too: malware with an ordinary name in `~/Library/` currently gets at most a low finding, and none without KeepAlive.

## Tests

I expect all of these Python tests to fail on the current code. Save as `tests/test_cycle1.py`:

```python
import json, plistlib
from mac_watchdog import cli, core

def items(tmp_path, obj):
    d = tmp_path / "LaunchAgents"; d.mkdir()
    (d / "x.plist").write_bytes(plistlib.dumps(obj))
    return core.launch_items(home=tmp_path)

def has_high(findings): return any(f.severity == "high" for f in findings)

def test_non_dict_plist_does_not_crash(tmp_path):
    assert items(tmp_path, ["a"])[0]["parse_error"]

def test_program_key_wins(tmp_path):
    assert has_high(core.persistence_findings(items(tmp_path,
        {"Label": "x", "Program": "/tmp/evil", "ProgramArguments": ["/usr/libexec/ok"]})))

def test_payload_behind_shell(tmp_path):
    assert has_high(core.persistence_findings(items(tmp_path,
        {"Label": "x", "ProgramArguments": ["/bin/bash", "-c", "/tmp/evil"]})))

def test_project_tmp_dir_not_high(tmp_path):
    assert not has_high(core.persistence_findings(items(tmp_path,
        {"Label": "x", "ProgramArguments": ["/Users/u/code/tmp/tool"]})))

def test_name_alone_not_high():
    row = {"command": "updaterd", "pid": 1, "user": "u", "name": "n"}
    path = "/Applications/Foo.app/Contents/MacOS/updaterd"
    assert not has_high(core.network_findings([row], {1: path}))

def test_diff_sees_changed_args():
    def rep(arg): return {"tcc_grants": [], "launch_items": [
        {"label": "x", "program": "/bin/bash", "args": ["/bin/bash", arg]}]}
    assert core.diff_baseline(rep("/ok"), rep("/tmp/evil"))["new_launch_items"]

def test_baseline_diff_is_printed(tmp_path, monkeypatch, capsys):
    base = tmp_path / "b.json"
    base.write_text(json.dumps({"launch_items": [], "tcc_grants": []}))
    monkeypatch.setattr(cli, "audit", lambda: {"baseline_id": "z", "findings": [],
        "tcc_grants": [], "launch_items": [{"label": "NEWITEM", "program": "/x"}]})
    cli.main(["--baseline", str(base)])
    assert "NEWITEM" in capsys.readouterr().out

def test_failed_collectors_say_incomplete(monkeypatch):
    def boom(*a, **k): raise FileNotFoundError
    monkeypatch.setattr(core.subprocess, "run", boom)
    assert "INCOMPLETE" in core.markdown(core.audit())
```

Add this inside the `tests` module in `rust/src/lib.rs`. It should pass now, and it records the 50-point false positive:

```rust
#[test] fn risk_score_exhaustive() {
    for b in 0u8..16 {
        let (p, k, g, n) = (b & 1 != 0, b & 2 != 0, b & 4 != 0, b & 8 != 0);
        let s = risk_score(p, k, g, n);
        assert_eq!(s, 50 * p as u32 + 10 * k as u32 + 25 * g as u32 + 15 * n as u32);
        assert_eq!(severity(s) == 2, p || (k && g && n));
    }
}
```

**Needs a real Mac:** `lsof` and `ps` fixtures, TCC access with and without Full Disk Access, whether `ps comm` can be spoofed, and Login Items access without root.

## Next

1. Run the Python tests and confirm they fail.
2. Fix P0 items 1–5, one at a time.
3. Capture sanitized fixtures on a Mac before tuning severity.

**Open decision:** keep the Rust crate as an experiment or remove it. I recommend keeping it outside the release path until it has a real spec.
