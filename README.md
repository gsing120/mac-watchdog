# Mac Watchdog

Read-only defensive auditor for macOS: who is connected, what persists, who has powerful privacy grants.

Inspired by the three-signs check: `lsof -i`, Activity Monitor PID verification, Login Items / Full Disk Access / Screen Recording. This tool gathers that evidence. It never kills, deletes, uploads, or changes settings. **A clean report is not proof a Mac is clean.**

> **Status:** developed and tested on Linux with synthetic fixtures. The live probes, the `lsof`/`ps`/TCC parsers and the capture script have **not been run on a real Mac yet**.

Python 3.10+ (tested on 3.12), standard library only.

## Run

```bash
PYTHONPATH=src python3 -m mac_watchdog.cli                      # Markdown report
PYTHONPATH=src python3 -m mac_watchdog.cli --json > baseline.json
PYTHONPATH=src python3 -m mac_watchdog.cli --baseline baseline.json
```

`sudo` widens what `lsof` can see, but may change which home directory (`~/Library/...`) is inspected. Check the paths listed in the coverage section. Compare against a baseline taken the same way: a location that only one of the two reports covers makes the result incomplete (exit 3).

### Offline replay

```bash
bash scripts/capture_macos_fixture.sh --out ~/mw-bundle --dry-run   # show what it would run
bash scripts/capture_macos_fixture.sh --out ~/mw-bundle             # capture (on the Mac)
PYTHONPATH=src python3 -m mac_watchdog.cli --replay ~/mw-bundle
```

By default the capture script redacts account names, `MAILTO` and private IPv4 addresses. It keeps `root`, `/Users/Shared` and public remote addresses, because they are evidence. It does **not** redact secrets that appear in launch arguments or cron lines. Read the bundle before sharing it.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | No HIGH finding, full coverage, no drift |
| 1 | At least one HIGH finding |
| 2 | Usage or input error |
| 3 | Incomplete coverage (a probe or file could not be read, or part of the baseline could not be compared) |
| 4 | Drift against the baseline |

When several apply: 1, then 3, then 4. On a non-macOS host a live run cannot return 0.

## What it checks

- Listening and established TCP connections (`lsof`) joined to process paths (`ps`)
- LaunchAgents/LaunchDaemons: unusual paths, inline shell payloads, `DYLD_*` injection, KeepAlive/RunAtLoad
- TCC grants (Full Disk Access, Screen Recording, Accessibility, Input Monitoring, Automation, camera, microphone and others), when readable
- Cron entries
- Baseline drift in launch items, TCC grants and cron (not connections)

HIGH needs two signals: a strong one (unusual path, bad signature, dangerous inline command, `DYLD_*` injection, or a shell that itself holds a TCP connection) plus persistence, a privacy grant, network activity, or a second strong signal. One signal alone is never HIGH, and neither is any combination without a strong one.

## Known gaps

- **Executable code signatures are not checked in live mode**, and the capture script records none. The "bad signature" signal only appears if a replay bundle supplies `probes/signatures.json`. `codesign` support exists in `core.py` but is not wired in, pending validation on a real Mac (ad-hoc and script binaries risk false HIGHs).
- Live mode checks TCC `csreq` blobs; captured bundles do not, so every captured TCC client counts as unverified.
- Only the current user's crontab is read, not other users' crontabs, `/etc/crontab` or `periodic` scripts.
- Without `sudo`, `lsof` may show only your own processes. The report lists this as a blind spot, but it does not change the exit code.
- UDP sockets, Login Items (`sfltool dumpbtm`), configuration profiles and system extensions are not enumerated.
- Inline-command detection is pattern matching. Obfuscation can get past it.
- Baseline files are unsigned. Keep trusted ones offline or read-only.

## Tests

```bash
cargo run --manifest-path rust/Cargo.toml -p mac-watchdog-check -- self-check   # build first
cargo test --manifest-path rust/Cargo.toml --workspace
cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets -- -D warnings
python3 -m pytest tests     # one parity test needs the built binary above
```

Current counts and the verification record are in [RECEIPTS.md](RECEIPTS.md).

## Rust kernel

`rust/crates/kernel` holds the scoring and exit-code policy as small pointer-free functions; `rust/crates/cli` wraps it as `mac-watchdog-check`. `src/mac_watchdog/scoring.py` mirrors it in Python. Parity is **tested**, not proven: exhaustively for the 16 core and 256 signal states, by sample for the other functions. If a binary exists under `rust/target/`, the Python CLI cross-checks its verdict against it and reports `kernel_backend: rust_kernel`.

## Formal verification

The kernel is verified with [Anneal](https://github.com/google/anneal) `0.2.0-alpha.18` (Lean 4).

**Proven:** the 6 kernel functions match independent models over their whole input domains and do not diverge, and 13 policy invariants hold for those models, including "no single signal is HIGH" and "incomplete coverage never exits 0". Specs: `rust/proof/Spec.lean`; proofs: `rust/proof/Proof.lean`; record: `rust/proof/receipt.v3.json`.

**Not proven:** the Python code, the CLI, the probes or parsers, or that any compiled binary corresponds to the verified source. Anneal is Stage-0 experimental software; its compiler capture and MIR semantics are trusted assumptions. `cargo anneal inspect` rates this receipt `crate_verified [QUALIFIED]`: it relies on three unstable Anneal features, which Anneal's default policy does not admit, and Anneal's correspondence certificate covers Profile v1 only, so it does not apply here.

Reproduce (Linux x86_64, about 4 GB free disk and 2 GB free RAM; 6 minutes on a quiet machine, 24 on a busy one):

```bash
cargo install cargo-anneal@0.2.0-alpha.18
cargo anneal setup                      # downloads the pinned toolchain
scripts/verify_anneal.sh                # add --write to refresh the receipt
```

The script keeps Anneal's OS sandbox on. As root it verifies a staged copy as an unprivileged user (uid 65534).

### If `cargo anneal setup` fails with `UnknownIssuer`

Behind a TLS-intercepting proxy, setup can fail this way because its downloader uses built-in root certificates and ignores the system trust store. **Do not disable TLS verification.** Download the archive with `curl` (which uses the system store), check it against the pinned SHA-256, and install from the file:

```bash
curl -fLO https://github.com/google/anneal/releases/download/anneal-toolchain-f0489d845663-6f5c841a7b2cddad/anneal-toolchain-linux-x86_64.tar.zst
echo "6f5c841a7b2cddada1d3663f88cf8001212da41b31d082b90ed6f9f8881e63b7  anneal-toolchain-linux-x86_64.tar.zst" | sha256sum -c -
cargo anneal setup --local-archive anneal-toolchain-linux-x86_64.tar.zst
```

## If you see multiple high findings

Disconnect from the network, change passwords on a clean device, preserve evidence, and get professional help. Do not delete first and investigate later.

MIT. Defensive use only.
