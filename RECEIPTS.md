# RECEIPTS — finishing pass, 2026-12-25

Host: Linux x86_64, Python 3.12.3, cargo/rustc 1.100.1. No macOS machine was available.

## Tests

| Suite | Before this pass | After |
|---|---|---|
| `pytest tests` | 68 passed | **139 passed**, 0 failed, 0 skipped |
| `cargo test --workspace` | 10 passed | **10 passed** (4 CLI, 6 kernel) |
| `cargo clippy --all-targets -- -D warnings` | not recorded | clean |
| `mac-watchdog-check self-check` | not recorded | ok (16 core states, 256 signal states) |
| `cargo fmt --check` | not run | **not run**: rustfmt is not installed here |

pytest by file: `test_core` 6, `test_cycle5_audit` 27, `test_finish_dec25` 71, `test_hardening` 29, `test_kernel_parity` 6.

The 139 also passed as an unprivileged user on a clean copy of the files being committed. Replay of the benign fixture exits 0 and of the compromised fixture exits 1. A live run on Linux exits 3 (platform gap), as intended.

## Formal verification

Command: `scripts/verify_anneal.sh --write` (exit 0).

- `CRATE VERIFIED (24/24 required crate bodies)`: 6 functions and 18 constants. **Stage 0 alpha, experimental.**
- Theorem `Proof.verify : Expected.claim`; axioms `Quot.sound`, `propext`; 6636 replayed kernel declarations; 0 `sorry`.
- Receipt `rust/proof/receipt.v3.json`: `status: crate_verified`, `taint_reasons: []`, kernel `con-ron`.
- Kernel source `rust/crates/kernel/src/lib.rs` sha256 `cd0440efa5a955a68abe9f4a87fed51d823b226a197b662931070c6fe521697e` (recorded in the receipt and matching the file).
- Specification manifest sha256 `eb55d73cb5eb66c31cce3a7299483ef341783c4ef194fa8be964ff37efbc1f95`.
- Sandbox: Landlock + seccomp (ExecSeal Tier 2), which shares host mount and PID namespaces.

Negative control: changing the persistence weight from 10 to 60 in a throwaway copy made verification fail (`proof_failed` at `Proof.lean:1040`). It is rejected at the symbolic-execution check, not at a named policy invariant.

The specs are non-vacuous: six total-correctness behaviours against independent `Nat` models, plus 13 policy invariants.

**Not proven:** Python code, CLI, probes, parsers, or source-to-binary correspondence.

## Defects fixed in this pass

Regression tests are in `tests/test_finish_dec25.py`.

| Defect | Observed before the fix |
|---|---|
| Unreadable launch directory reported as fully covered | `ok`, 0 items (false clean) |
| Regex backtracking on hostile inline commands | a 133-character command took 44 s |
| Process paths containing spaces broke correlation | no correlated entity |
| Replay bundle with missing or empty coverage | missing probes not counted; `KeyError` on empty coverage |
| Null or hostile values in input (args, deep JSON, lone surrogates) | crashes |
| Partial or truncated probe output | discarded, or treated as complete |
| One unreadable location switched off drift detection broadly | now skipped per directory and per TCC database |
| Verdict label claimed `rust_verified_kernel` | now `rust_kernel`: the binary is not proven to match the source |
| Capture script: unreadable directories, 172.16/12 addresses, labels, error text | missed coverage gaps and unredacted values |
| Capture dry run announced `codesign` and `csreq` | the script runs neither |

Two existing tests (`test_cycle5_audit.py`, `test_kernel_parity.py`) were edited only for the label rename.

## Open gaps and blockers

1. **macOS-only:** live probes, `lsof`/`ps`/TCC parsing and the capture script are unvalidated on a real Mac. Needs a human with a Mac.
2. **Code signatures:** `codesign` is not wired into live mode or capture. Wiring it in needs real-Mac validation to avoid false HIGHs on ad-hoc and script binaries.
3. **Captured TCC rows** carry no `csreq` check, so they all count as unverified on replay.
4. **Capture does not redact secrets** in launch arguments or cron lines.
5. **Coverage:** UDP, Login Items, configuration profiles and system extensions are not enumerated.
6. **Toolchain download:** `cargo anneal setup` fails with `invalid peer certificate: UnknownIssuer` behind this host's TLS-intercepting proxy. An earlier cycle worked around it with a verified `curl` download and `--local-archive` (see README). TLS was not bypassed. This pass reused that installed toolchain and did not repeat the download.
7. **`verify_anneal.sh`** was exercised only as root; its non-root branch is untested.
8. **CI is not on GitHub.** `.github/workflows/ci.yml` exists only in the local working tree: the push was rejected because the token lacks the `workflow` scope. CI has therefore never run. To enable it: `gh auth refresh -h github.com -s workflow`, then `git add .github && git commit && git push`. The workflow does not run the Anneal verification.
