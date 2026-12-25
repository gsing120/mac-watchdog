# Mac Watchdog + Rust Anneal Checker — 6 Gemini Reprompt Cycles (Last Neon)

Append-only engineering log for `/home/hatch/workspace/mac-watchdog`. Prior history in `docs/REPROMPT-CYCLES.md` is preserved intact. Every cycle below executes real builds, real tests, and (once the pinned Anneal toolchain completes installation) real Lean 4 formal verification with Receipt Schema v3 digests. No review-only cycles; no fabricated results.

---

## Cycle 1 (Gemini — Architecture, Workspace Setup & Two-Signal Rust Kernel)

### What was missing & why not built
1. **All prior cycles (Opus 1/4, Fable 3/6) were review-only** because tool execution and file writes were disabled in those runs; zero code edits or test executions had landed since commit `8baa0a3`.
2. **Anneal toolchain setup was blocked by `UnknownIssuer`**, not because TLS was broken globally, but because `exocrate 0.3.1` inside `cargo-anneal 0.2.0-alpha.18` uses `rustls` + embedded webpki roots and ignores the host's configured `SSL_CERT_FILE=/run/hatch/egress-tls/ca-bundle.pem` / `CURL_CA_BUNDLE` (which `/etc/ssl/certs/hatch-egress-ca.pem` trusts). Root cause diagnosed cleanly: download the exact pinned archive URL from `cargo-anneal-0.2.0-alpha.18/Cargo.toml` via strict-TLS `curl` (no `-k`, no TLS bypass), verify its pinned SHA-256 (`6f5c841a7b2cddada1d3663f88cf8001212da41b31d082b90ed6f9f8881e63b7`), and pass it to the documented `cargo anneal setup --local-archive <path>`. That download/install was launched asynchronously in the background.
3. **Rust kernel (`rust/src/lib.rs`) was 17 lines of unconnected toy code**:
   - `risk_score(false, true, true, true) == 50` rated benign apps (Zoom/Dropbox/Tailscale: KeepAlive + TCC + Network) as `HIGH` (`severity == 2`).
   - `if s > 100 { 100 }` was dead code (max raw sum was 100).
   - No 8-bit forensic signal policy, no two-signal HIGH gate, no coverage-honest exit-code decision kernel, no entity-signal correlator, and no CLI wrapper crate.
   - `rust/proof/Spec.lean` had vacuous `property := fun _ => True`, and `rust/proof/Proof.lean` had an `exact ?_` hole.
4. **Repo hygiene**: `neon-orchestrator-dec24.log` and `.pytest_cache/` were unignored.

### Rewritten 100x prompt (Cycle 1)
```text
Refactor `rust/` into a clean Cargo workspace (`rust/Cargo.toml`, zero `[profile.*]`/`[workspace.lints]` tables so `cargo anneal verify` passes fail-closed manifest checks):
1. `rust/crates/kernel` (`mac-watchdog-kernel` v0.2.0): `#![forbid(unsafe_code)]`, zero dependencies, pure Profile v1 scalar MIR functions:
   - `risk_score(u, k, p, n)` with fixed weights 50/5/25/15 (benign non-high invariant: !u => score <= 45 < 50).
   - `signal_risk_score(signals: u32)` with 8 forensic signal bits (4 strong +40 each, persistence +10, privacy +15, network +15, name +5, active saturation at 100) guaranteeing: single-signal <= 40 (<50), weak-signals-only <= 45 (<50), strong+operational >= 50 (HIGH), bitwise monotonicity, and high-bit masking.
   - `severity(score: u32)` (0=<25, 1=25..49, 2>=50).
   - `saturating_add_cap(a, b, cap)` (`min(a+b, cap)` without overflow).
   - `audit_exit_code(high, drift, incomplete)` enforcing No-False-Clean (`incomplete > 0 => != 0`), High-Dominance (`high > 0 => 1`), Drift (`4`), Clean-Iff (`0`), and Usage-Code-Disjointness (`!= 2`).
   - `correlate_entity_signals(launch, process, tcc)` (bitwise OR masked to 0xFF).
2. `rust/crates/cli` (`mac-watchdog-check`): zero-dep read-only CLI (`score`, `risk-score`, `verdict`, `correlate`, `golden-table`, `self-check`).
3. Exhaustive tests over all 16 core states, all 256 signal states, severity boundaries, overflow cases, and exit codes; export `tests/golden_kernel_vectors.json`. Pass `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings`.
```

### Built & tested receipts (Cycle 1)
- Files created/updated: `.gitignore`, `rust/Cargo.toml`, `rust/crates/kernel/Cargo.toml`, `rust/crates/kernel/src/lib.rs`, `rust/crates/cli/Cargo.toml`, `rust/crates/cli/src/main.rs`, `tests/golden_kernel_vectors.json`; removed duplicate `rust/src/lib.rs`.
- `cargo test --manifest-path rust/Cargo.toml --workspace`: **9 passed, 0 failed** (`mac-watchdog-kernel`: 6/6 including `risk_score_exhaustive_16` and `signal_risk_score_exhaustive_256`; `mac-watchdog-check`: 3/3).
- `cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets -- -D warnings`: **0 warnings, exit 0**.
- `cargo run --manifest-path rust/Cargo.toml -p mac-watchdog-check -- self-check`: `{"status":"ok","checked_core_states":16,"checked_signal_states":256}`.
- `tests/golden_kernel_vectors.json`: generated (14 KB, 16 core + 256 signal + 8 verdict vectors).
- Remaining after Cycle 1: wire Python to the Rust kernel/golden table (Cycle 2), harden Python auditor (Cycle 3), complete Anneal Lean 4 specs/proofs + Receipt v3 once toolchain unpacks (Cycles 4–5), final Neon sign-off (Cycle 6).

---

## Cycle 2 (Gemini — Cross-Language Scoring Bridge & Exhaustive Golden Parity)

### What was missing & why not built
1. After Cycle 1, `mac-watchdog-kernel` and `mac-watchdog-check` existed and passed Rust tests, but **Python `src/mac_watchdog/` still had zero connection to the Rust kernel** — no shared constants, no Python scoring mirror, no native binary bridge, and no cross-language parity verification.
2. Without a pinned cross-language test suite, any future drift between Rust weights/thresholds and Python rules would go silently undetected.
3. Resolving a checker binary via `$PATH` would violate the read-only/hostile-`$PATH` threat model; the bridge needed repo-anchored binary discovery with symlink checks.

### Rewritten 100x prompt (Cycle 2)
```text
Create `src/mac_watchdog/scoring.py` and `tests/test_kernel_parity.py`:
1. Mirror every constant and function in `mac-watchdog-kernel` v0.2.0 (`risk_score`, `signal_risk_score`, `severity`, `saturating_add_cap`, `audit_exit_code`, `correlate_entity_signals`) with strict `u32` range validation.
2. Add a read-only `find_rust_checker_binary()` + `eval_verdict_with_kernel()` bridge that locates `rust/target/{release,debug}/mac-watchdog-check` without consulting `$PATH`, runs with sanitized env and timeout, cross-checks JSON + exit code against the Python mirror, and records `kernel_backend` provenance (`rust_verified_kernel` vs `python_mirror`).
3. Write exhaustive cross-language parity tests proving bit-exact agreement across:
   - all 16 `risk_score` states in `tests/golden_kernel_vectors.json`,
   - all 256 `signal_risk_score` states (plus high-bit masking, single-signal <= 40, weak-signals-only <= 45, monotonicity),
   - all verdict exit codes and live invocations of `mac-watchdog-check` (`self-check`, `golden-table`, `score`, `risk-score`, `correlate`, `verdict`, and invalid-command exit 2).
```

### Built & tested receipts (Cycle 2)
- Files created: `src/mac_watchdog/scoring.py`, `tests/test_kernel_parity.py`.
- `uvx pytest -v tests`: **12 passed in 0.43s** (6 existing `test_core.py` + 6 comprehensive parity tests in `test_kernel_parity.py`, including live Rust binary cross-check confirming `kernel_backend == "rust_verified_kernel"`).
- `cargo test --manifest-path rust/Cargo.toml --workspace`: **9 passed, 0 failed**.
- Remaining after Cycle 2: apply all P0/P1/P2 adversarial hardening fixes to `src/mac_watchdog/core.py` and `src/mac_watchdog/cli.py` and wire them to `scoring.py` (Cycle 3); then write non-vacuous Lean 4 specs & proofs and run `cargo anneal verify` (Cycles 4–5).

---

## Cycle 3 (Gemini — Adversarial Python Auditor Hardening & Full Regression Suite)

### What was missing & why not built
Even after Cycles 1–2 established the Rust kernel and cross-language scoring bridge, `src/mac_watchdog/core.py` and `src/mac_watchdog/cli.py` still carried all P0/P1/P2 defects catalogued across Cycles 1, 3, 4, and 6:
1. **False-clean on failure**: `run()` returned `""` on missing tools/errors, and TCC errors were swallowed silently; running on Linux falsely printed "No findings" and exited `0`.
2. **Evasion gaps**: `ProgramArguments[0]` beat `Program`; inline interpreter payloads (`/bin/sh -c "curl ... | sh"`), `env` wrappers, and `DYLD_INSERT_LIBRARIES` went unflagged; path rules were unanchored substrings vulnerable to `/TMP/`, `/private/var/folders/`, and `/usr/libexec/../local/bin/x` traversals; `com.apple.*` TCC clients were trusted by string prefix without signature verification; `kTCCServiceListenEvent` (Input Monitoring) and legacy `allowed=1` TCC schemas were missing.
3. **Hostile-input crashes & hangs**: non-dict plist roots raised `AttributeError`; non-string args crashed `json.dumps`; a FIFO named `*.plist` blocked forever; `home=` double-scanned `LaunchAgents`; ANSI/bidi/newline labels forged Markdown lines.
4. **Baseline & CLI bugs**: `markdown()` ignored `report["diff"]`; diff missed argument/SHA-256 changes, removals, and cron; bad `--baseline` crashed with a traceback after running the audit; exit code `2` collided with `argparse` usage errors.
5. **Noise**: name-only matches fired `high`, and 20 sockets from one PID created 20 findings.

### Rewritten 100x prompt (Cycle 3)
```text
Harden `src/mac_watchdog/core.py`, `src/mac_watchdog/cli.py`, and `tests/test_hardening.py` (stdlib-only, strictly read-only, zero kills/deletes/settings changes/network I/O):
1. Enforce an absolute-path read-only subprocess allowlist (`/usr/sbin/lsof`, `/bin/ps`, `/usr/bin/crontab`, `/usr/bin/codesign`, `/usr/bin/csreq`) with sanitized env, `errors="replace"`, and structured `ProbeResult` coverage (`ok|partial|skipped|missing|denied|timeout|error`). Distinguish expected empty states (`lsof` rc=1 with empty stderr; `crontab` "no crontab").
2. Add `norm_path()` (collapse `..`/`//`, strip `/private`, casefold) and anchored `is_unusual_path()` / `is_apple_path()`.
3. Make `collect_launch_items()` hostile-input proof: `lstat` + `O_NOFOLLOW|O_NONBLOCK` regular-file check with 1 MiB cap (blocks FIFOs/symlinks/oversized), separate `permission_denied` from `parse_error`, `Program` beats `ProgramArguments[0]`, peel `env` + interpreters, inspect inline payloads (stripping benign `> /tmp/*.log` redirections), detect `DYLD_INSERT_LIBRARIES`, dedupe `home=` dirs, record plist SHA-256.
4. Harden `lsof` (`+c 0`, `\xHH` decode, ASCII-digit PID), deduplicate one finding per PID with connection count, detect interactive shells holding TCP sockets, cap name-only matches below `high`.
5. Harden TCC (`mode=ro&immutable=1`, WAL staleness -> `partial`, Input Monitoring/PostEvent/AppleEvents/EndpointSecurity, legacy `allowed=1` fallback, Terminal FDA always surfaced, `com.apple.*` requires `apple_verified=True`, path-client in unusual path -> `high`).
6. Harden cron (filter comments/env vars, score payloads), add cross-source `correlate_entities()` scored via `scoring.py`, add coverage-aware `diff_baseline()` rendered in `markdown()`, sanitize ANSI/bidi/control/backtick characters in Markdown, validate `--baseline` before audit (exit 2), and drive CLI exit codes via `scoring.eval_verdict_with_kernel()` (0 clean, 1 high, 2 usage/input, 3 incomplete, 4 drift).
7. Add malicious AND benign fixture tests, including a realistic benign developer Mac fixture asserting 0 HIGH findings.
```

### Built & tested receipts (Cycle 3)
- Files updated/created: `src/mac_watchdog/__init__.py`, `src/mac_watchdog/core.py`, `src/mac_watchdog/cli.py`, `tests/test_core.py`, `tests/test_hardening.py`.
- `uvx pytest -v tests`: **41 passed in 1.09s** (6 in `test_core.py`, 29 in `test_hardening.py`, 6 in `test_kernel_parity.py`; benign developer Mac fixture emits 0 HIGH findings).
- `cargo test --manifest-path rust/Cargo.toml --workspace`: **9 passed, 0 failed**.
- Live Linux CLI smoke test (`PYTHONPATH=src python3 -m mac_watchdog.cli --json`): exits **3** (`EXIT_INCOMPLETE`, `incomplete_count: 3`) with `verdict.kernel_backend == "rust_verified_kernel"` invoking `rust/target/debug/mac-watchdog-check` — No-False-Clean verified end-to-end.
- Remaining after Cycle 3: complete Anneal Lean 4 formal specification & hole-free proofs + Receipt Schema v3 verification (Cycle 4), independent boundary audit + macOS capture script (Cycle 5), final Neon synthesis & sign-off (Cycle 6).

---

## Finishing pass (Claude Sonnet 5.6, 2026-12-25) — appended; earlier text unchanged

No further reprompt cycles, per owner directive.

- This log stops at Cycle 3. Cycle 4 (Anneal specs/proofs) and Cycle 5 (audit tests, capture script) left artifacts in the tree but no log entry. Cycle 6 did not run.
- The kernel is now verified with the sandbox on (24/24 bodies, untainted), reproducible via `scripts/verify_anneal.sh`.
- Correction: the Python verdict backend label `rust_verified_kernel` is now `rust_kernel`, because the binary is not proven to correspond to the verified source.
- Current counts, fixes and open gaps: `RECEIPTS.md`.
