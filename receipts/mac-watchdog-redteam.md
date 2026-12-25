# Receipt: mac-watchdog-redteam

- **Lane**: `mac-watchdog-redteam`
- **Project**: `mac-watchdog`
- **Branch**: `side-mac-watchdog-redteam-dec24` (base: `ce719a7`)
- **Code Commit**: `f7f68e2` (`f7f68e2c8cd84ee70e33218844e9b87588b6af7a`) — `"Red-team harden mac-watchdog auditor and add regression tests"`
- **Working Dir**: `/home/hatch/workspace/parallel-lanes/mac-watchdog-redteam` (main repo `/home/hatch/workspace/mac-watchdog` untouched)
- **Date**: 2026-12-25 (UTC)

## Summary of Audit & Fixes

Adversarially audited `src/mac_watchdog/core.py`, `src/mac_watchdog/cli.py`, `rust/src/lib.rs`, `rust/proof/*.lean`, and `tests/test_core.py`. Note two factual corrections to earlier cycle docs (`docs/cycle-*.md`) verified directly against commit `ce719a7`:
- `core.py` at `ce719a7` already checked `if not isinstance(data, dict): raise ValueError(...)` inside `try`, and already put `data["Program"]` at `args[0]` when both `Program` and `ProgramArguments` were present.
- `core.py` at `ce719a7` already rendered `report["diff"]` in `markdown()`, though unescaped and even when all diff lists were empty.

### Proven & Fixed Issues (with regression tests in `tests/test_redteam.py`)

1. **Silent failure / false "clean" reports** (`core.py`, `cli.py`):
   - `run()` swallowed `FileNotFoundError`, `PermissionError`, `TimeoutExpired`, `UnicodeDecodeError`, and non-zero exits, returning `""`. `tcc_grants()` swallowed all exceptions and left `Path.exists()` unguarded. On Linux or broken macOS environments, `audit()` reported 0 findings and exited `0`.
   - Added `run_status()`, `process_paths_with_status()`, `launch_items_with_status()`, `tcc_grants_with_status()`, `cron_entries_with_status()`, `incomplete_checks()`, and `report["coverage"]`. Legitimate empty exits (`lsof` rc=1 with blank stdout/stderr; `crontab -l` rc=1 with `"no crontab"` in stderr) map to `ok`; real failures map to `unavailable`/`unreadable`/`timeout`/`failed`.
   - `markdown()` emits an `**INCOMPLETE**` banner with `NOT CHECKED:` lines and refuses to print `"No findings from enabled checks"`.
   - Backward-compatible wrapper signatures retained for `run()`, `process_paths()`, `launch_items()`, `tcc_grants()`, and `cron_entries()`.

2. **Unsafe subprocess handling / `$PATH` hijack / encoding wipe / `lsof` race** (`core.py`):
   - Probes now execute via absolute paths (`/usr/sbin/lsof`, `/bin/ps`, `/usr/bin/crontab`) with `env=SAFE_ENV` (`PATH=/usr/bin:/bin:/usr/sbin:/sbin`, `LC_ALL=C`), `stdin=subprocess.DEVNULL`, `encoding="utf-8"`, `errors="replace"`, and `shell=False`.
   - Previously, a single invalid UTF-8 byte in `ps`/`lsof`/`crontab` output caused `UnicodeDecodeError`, silently wiping the entire probe result.
   - Added `+c 0` to `lsof` (avoids 9-char truncation such as `MacUpdater` -> `macupdate`), decoded only `\x20` in `parse_lsof` (never control escapes), and reversed `audit()` order to run `lsof` before `ps` to reduce TOCTOU misses.

3. **Hostile plist crashes, FIFO/oversized DoS, downgrade bypass, and duplicate `home=` scan** (`core.py`):
   - Reproduced crashes on `ProgramArguments` as `str`, `dict`, `[123]`, `[b"..."]`, `Program` as `123`, and `Label` as `bytes` (`json.dumps` crash).
   - Replaced `f.read_bytes()` with `_read_regular_file_safe()`: `os.open(..., O_RDONLY | O_NONBLOCK)` + `os.fstat` verifying `S_ISREG` and `<= 1 MiB` (prevents FIFO hang, directory/device issues, and huge-file OOM), computing `plist_sha256`.
   - Distinguished `permission_denied` (`low`, `unreadable=True`) from malformed plists (`medium`, `parse_error=True`).
   - Fixed severity-downgrade bypass: plists with `invalid_field_type` (e.g. `["/tmp/evil", 123]`) emit the malformed finding AND continue evaluating loader env vars, paths, inline commands, and `KeepAlive`.
   - Deduplicated resolved persistence directories so `launch_items(home=tmp_path)` scans `LaunchAgents` once instead of twice, and matched `.plist` case-insensitively.

4. **Path normalization bypasses, persistence/network evasion, and false positives** (`core.py`):
   - Added `normalize_path()` (`posixpath.normpath`, collapse leading `//`, strip `/private` for `/tmp`/`/var`/`/etc`, `.casefold()`), `is_apple_path()`, and anchored `is_unusual_path()`.
   - Blocks `/System/../tmp/evil`, `/System/../Users/u/updaterd`, `/TMP/evil`, `//tmp//evil`, `/private/var/folders/.../T/evil`, `/usr/libexec/../../tmp/evil`, and `/USERS/SHARED/evil`.
   - Fixes `/Users/u/code/tmp/node` false-positive `high`.
   - Aggregates network connections per `(pid, command)` instead of emitting duplicate findings per socket.
   - Downgrades name-only `SUSPICIOUS_NAMES` match without unusual path from `high` to `medium`.
   - Flags shells (`sh`/`bash`/`zsh`/`dash`/`ksh`/`tcsh`/`csh`) holding established TCP sockets as `medium`.
   - Flags dangerous loader env vars (`DYLD_INSERT_LIBRARIES`, `DYLD_FRAMEWORK_PATH`, `DYLD_LIBRARY_PATH`, `LD_PRELOAD`) without recording unrelated env vars (no secret leakage).
   - Inspects inline interpreter commands (`-c`, `-e`, and combined flags like `-lc`) for `/dev/tcp/`/`/dev/udp/`, `curl|wget|fetch|base64 -d` piped to interpreters, unusual paths (after stripping benign shell output redirections like `> /tmp/tool.log 2>&1`), `osascript` `do shell script`, and plain network fetches.
   - Fixed `parse_lsof()` crash on Unicode digits (`"²".isdigit()` -> `ValueError`) using `isascii() and isdigit()`.

5. **SQLite TCC resource leak, URI injection, WAL blind spot, missing services, and prefix checks** (`core.py`):
   - Wrapped `sqlite3.connect` in `contextlib.closing(...)` so connections always close even when `execute()` raises (verified via mock test).
   - URL-encoded DB paths with `urllib.parse.quote(os.path.abspath(db_str), safe="/")` before `?mode=ro&immutable=1` to stop `?`/`#`/`%` URI manipulation.
   - Preserved `immutable=1` (read-only guarantee) while detecting non-empty `-wal` files and marking coverage `partial`.
   - Added `timeout=2.0`, legacy `allowed=1` schema fallback, guarded `os.stat`, `bytes`->`str` client coercion, and added `kTCCServiceListenEvent`, `kTCCServicePostEvent`, `kTCCServiceAppleEvents`, `kTCCServiceEndpointSecurityClient`, and Desktop/Documents/Downloads folder services.
   - Escalated path-like unusual clients (`/private/tmp/agent`) to `high`; flagged `com.apple.Terminal`/`com.apple.ScriptEditor2` and `com.apple.*` strings containing `/` or `..` as `medium` while preserving existing `test_tcc` for `com.apple.x`.

6. **Cron noise, inspection, and baseline diff / `baseline_id` hardening** (`core.py`):
   - Filtered indented comments and env assignments (`MAILTO=`, `PATH=`) in `cron_entries_with_status()`.
   - Added `cron_findings()` to inspect cron command bodies for unusual paths and inline payloads.
   - Hardened `diff_baseline()` to validate object inputs, tolerate non-list/non-dict items, include `args` in `launch_items` keys, add `removed_*`, `changed_launch_items` (via `plist_sha256` when present in both), `new_cron`/`removed_cron`, and skip diffing probes that failed/were incomplete in either report (`skipped_diff_probes`).
   - Hardened `baseline_id()` with `default=str` to prevent `TypeError` on non-JSON plist types.

7. **Markdown/terminal escape injection and empty-diff noise** (`core.py`):
   - Added `_md_safe()` escaping C0/C1 control chars, bidi/zero-width controls, and backticks in rendered markdown; suppressed empty `Diff vs baseline:` output.

8. **CLI baseline safety and exit-code collision** (`cli.py`):
   - Loaded and validated `--baseline` before calling `audit()` using `O_RDONLY | O_NONBLOCK`, `S_ISREG`, 16 MiB cap, binary read + UTF-8 decode, and `isinstance(data, dict)`. Errors print cleanly to stderr and exit `3` with no traceback.
   - Changed high-finding exit code from `2` (collided with `argparse` usage errors) to `1`; `0` = complete & no highs, `1` = high finding(s), `2` = CLI usage error, `3` = incomplete coverage (no highs) or baseline error.

## Files Changed

- `src/mac_watchdog/core.py` (modified)
- `src/mac_watchdog/cli.py` (modified)
- `tests/test_redteam.py` (created — 20 `unittest` tests, pytest-compatible)
- `receipts/mac-watchdog-redteam.md` (created — this file)
- `rust/src/lib.rs` (inspected; tentative edit reverted because `rustc` could not complete under ~44 load average on 4 cores — see Honest Gaps)
- `.lane.lock` (pre-existing untracked lock file; left untouched, not staged/committed)

## Test Receipts

- **Red-team regression suite (`tests/test_redteam.py`)**:
  - Command: `python3 -m unittest discover -s tests -v`
  - Result: `Ran 20 tests in 0.142s` — **20 passed, 0 failed** (`OK`).
  - (Initial run caught 2 test-expectation typos in `test_redteam.py` — `/usr/libexec/../tmp/evil` -> `/usr/libexec/../../tmp/evil`, and `c[0][0]` vs `c[0]` — fixed and re-run.)
- **Existing suite (`tests/test_core.py`)** (`pytest` is not installed in `/usr/bin/python3`, so invoked each `test_*` function directly via stdlib):
  - Command: `python3 -c "import sys, tempfile, pathlib; sys.path.insert(0,'src'); import tests.test_core as tc ..."`
  - Result: **6 passed, 0 failed** (`test_apple_not_flagged`, `test_diff`, `test_parse_lsof`, `test_persistence_tmp`, `test_suspicious_network`, `test_tcc`).
- **CLI smoke test (markdown, Linux)**:
  - Command: `PYTHONPATH=src python3 -m mac_watchdog.cli; echo "cli_exit=$?"`
  - Result: Printed `**INCOMPLETE**`, `NOT CHECKED: crontab`, `NOT CHECKED: lsof`, blind-spot notes, and `cli_exit=3` (previously silent 0 findings, exit 0).
- **CLI smoke test (JSON, Linux)**:
  - Command: `PYTHONPATH=src python3 -m mac_watchdog.cli --json` (redirected to temp file then deleted)
  - Result: `cli_json_exit=3`, `findings: 0`, keys include `coverage` and `notes` (`lsof`: unavailable, `ps`: ok, `crontab`: unavailable, `launchd:*`/`tcc:*`: skipped).
- **Rust kernel (`rust/src/lib.rs`)**:
  - Attempted: `~/.cargo/bin/rustc --edition 2021 --test rust/src/lib.rs -o ./.test_kernel`
  - Result: **NOT RUN / CANCELLED** — host load average spiked to `43.57, 45.00, 33.53` on 4 cores due to concurrent sibling Rust release builds (`freefall-gate`, `virality`). Cancelled after 60s+ with no progress to respect CPU/RAM limits; reverted `rust/src/lib.rs` cleanly via `git checkout -- rust/src/lib.rs`.
- **Anneal / Lean proofs (`rust/proof/*.lean`)**:
  - **NOT RUN** — blocked by `UnknownIssuer` TLS error per `docs/REPROMPT-CYCLES.md`; no TLS bypass attempted. No formal verification claimed.
- **Real macOS execution**:
  - **NOT RUN** — development host is Linux; macOS-specific behaviors remain unverified on a real Mac.

## Probes Re-Verified Pre-Fix

Baseline reproduction on `ce719a7` confirmed: `TypeError` on `ProgramArguments` as `str`/`dict`/`[123]`/`[bytes]`, `Program=123`, `Label=bytes`; `ValueError` on `lsof` Unicode digit `²`; `AttributeError` on `diff_baseline([], ...)`; duplicate `launch_items(home=...)` count `2`; `run()` returning `""` on invalid UTF-8 `\377`; `traversal persist: []`, `uppercase tmp network: []`, `var folders network: []`, `shell curl|sh persist: []`; project `/Users/u/code/tmp/node` false-positive `high`; `macupdate` name-only false-positive `high`; `audit()` returning `[]` findings with no coverage warning on Linux.

Also verified in Python 3.12 stdlib: `plistlib.loads` rejects XML entity declarations (`InvalidFileException`).

## Honest Gaps & Remaining Risks

- **No real macOS validation**: `lsof +c 0`, `lsof` rc=1 empty semantics, `ps -axo pid=,comm=` path spoofing vs `proc_pidpath`, `TCC.db` `stat()`/`open()` behavior without Full Disk Access, legacy `allowed=1` schema, `csreq` decoding, and clean-Mac false-positive rate are all **unverified on macOS**.
- **Unverified `com.apple.*` TCC prefix**: Arbitrary `com.apple.*` clients (other than `com.apple.Terminal`, `com.apple.ScriptEditor2`, and strings containing `/` or `..`) remain skipped to keep `tests/test_core.py::test_tcc` passing; real mitigation requires decoding `csreq` (`anchor apple`).
- **Missing collectors**: LISTEN and UDP sockets, Login Items (`sfltool dumpbtm`), in-bundle `Contents/Library/LaunchAgents`, shell rc files, `~/.ssh/authorized_keys`, configuration profiles, and system extensions are not collected (listed in `DEFAULT_BLIND_SPOTS`).
- **Rust kernel decoupled & untested here**: `rust/src/lib.rs` still has `keep_alive = 10` (making `risk_score(false, true, true, true) == 50`, `severity == 2` HIGH with no unusual path) and dead clamp `if s > 100 { 100 } else { s }`, and is never called from Python. `rust/proof/Spec.lean` is vacuous (`property := fun _ => True`) and `Proof.lean` contains `exact ?_`.
- **Unbounded subprocess stdout**: `run_status()` uses `subprocess.run(capture_output=True)` (chosen to stay compatible with `monkeypatch` of `core.subprocess.run`), relying on absolute-path trusted OS binaries + 15s timeout rather than streaming byte caps.
- **`pytest` unavailable**: `tests/test_redteam.py` uses stdlib `unittest` (pytest-compatible); `tests/test_core.py` was executed via Python harness loop, not `pytest`.
- **Shared-memory write skipped**: `shared_memory.py brief --project mac-watchdog` was read (0 entries); `add` was skipped to respect the strict lane write-scope boundary.
- **No `mac-watchdog` restart-loop mechanism exists**: This tool is a one-shot read-only auditor (it spawns no persistent services and never restarts processes).

LANE-COMPLETE
