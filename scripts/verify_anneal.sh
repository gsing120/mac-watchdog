#!/usr/bin/env bash
# Reproduce the Anneal (Lean 4) verification of mac-watchdog-kernel with the
# OS elaborator sandbox ON. Never passes --allow-unsandboxed-elaboration or any
# other flag that taints the receipt, and never touches TLS settings.
#
# Usage:
#   scripts/verify_anneal.sh            # verify, check the result, discard the stage
#   scripts/verify_anneal.sh --write    # also write rust/proof/receipt.v3.json
#   scripts/verify_anneal.sh --source DIR   # verify DIR/rust instead (mutation tests)
#
# Requirements: Linux x86_64, cargo-anneal 0.2.0-alpha.18, and an already
# installed toolchain (see README "Formal verification").
#
# When run as root, Anneal refuses its Landlock sandbox tier and also refuses
# group/world-writable cache paths, so the toolchain, kernel and proofs are
# staged in a fresh root-created directory and verified as an unprivileged uid.
# The stage needs about 4 GB free under /var/cache and is removed on exit.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
SOURCE=$ROOT
WRITE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --write) WRITE=1 ;;
    --source) SOURCE=$(cd "${2:?--source needs a directory}" && pwd); shift ;;
    *) echo "unknown argument: $1" >&2; exit 64 ;;
  esac
  shift
done
if [ "$WRITE" = 1 ] && [ "$SOURCE" != "$ROOT" ]; then
  echo "--write is only allowed for this repository's own sources" >&2
  exit 64
fi

CARGO_ANNEAL=$(command -v cargo-anneal || echo "$HOME/.cargo/bin/cargo-anneal")
if [ ! -x "$CARGO_ANNEAL" ]; then
  echo "cargo-anneal not found (cargo install cargo-anneal@0.2.0-alpha.18)" >&2
  exit 3
fi

TOOLCHAINS=${XDG_CACHE_HOME:-$HOME/.cache}/anneal/toolchain
TC=
for d in "$TOOLCHAINS"/*/; do
  if [ -x "${d}lean/bin/lean" ]; then TC=${d%/}; break; fi
done
if [ -z "$TC" ]; then
  echo "no installed Anneal toolchain under $TOOLCHAINS; see README 'Formal verification'" >&2
  exit 3
fi
HASH=$(basename "$TC")

RECEIPT=
run_verify() { # $1 = work dir holding rust/, $2 = out dir, $3 = toolchain dir; rest = launcher
  local work=$1 out=$2 tc=$3
  shift 3
  RECEIPT=$out/receipt.v3.json
  (
    cd "$work"
    "$@" anneal verify \
      --manifest-path rust/crates/kernel/Cargo.toml \
      --proof-dir rust/proof \
      --prebuilt-dir "$tc/share/anneal/prebuilt" \
      --olean-cache-dir "$out/olean" \
      --child-timeout-secs "${MW_ANNEAL_TIMEOUT:-1200}" \
      --receipt-out "$RECEIPT"
  )
}

STAGE=$(mktemp -d /var/cache/mw-anneal.XXXXXX 2>/dev/null || mktemp -d)
trap 'rm -rf -- "$STAGE"' EXIT
chmod 0700 "$STAGE"
mkdir -p "$STAGE/work/rust" "$STAGE/out" "$STAGE/tmp"
cp "$SOURCE/rust/Cargo.toml" "$SOURCE/rust/Cargo.lock" "$STAGE/work/rust/"
cp -r "$SOURCE/rust/crates" "$SOURCE/rust/proof" "$STAGE/work/rust/"
rm -f -- "$STAGE/work/rust/proof/receipt.v3.json"

status=0
if [ "$(id -u)" = 0 ]; then
  RUN_UID=${MW_ANNEAL_UID:-65534}
  mkdir -p "$STAGE/home/.cache/anneal/toolchain" "$STAGE/bin"
  cp -r --preserve=mode "$TC" "$STAGE/home/.cache/anneal/toolchain/$HASH"
  cp "$TOOLCHAINS/$HASH.lock" "$TOOLCHAINS/$HASH.reinstall.lock" "$STAGE/home/.cache/anneal/toolchain/"
  cp "$CARGO_ANNEAL" "$STAGE/bin/cargo-anneal"
  chown -R "$RUN_UID:$RUN_UID" "$STAGE"
  chmod -R go-w "$STAGE"
  STC=$STAGE/home/.cache/anneal/toolchain/$HASH
  run_verify "$STAGE/work" "$STAGE/out" "$STC" \
    setpriv --reuid="$RUN_UID" --regid="$RUN_UID" --clear-groups \
    env -i HOME="$STAGE/home" CARGO_HOME="$STAGE/home/.cargo" TMPDIR="$STAGE/tmp" \
    PATH="$STAGE/bin:$STC/rust/bin:/usr/bin:/bin" "$STAGE/bin/cargo-anneal" || status=$?
else
  mkdir -p "$STAGE/prebuilt-src"
  cp -r "$TC/share/anneal/prebuilt" "$STAGE/prebuilt-src/prebuilt"
  mkdir -p "$STAGE/tc/share/anneal"
  mv "$STAGE/prebuilt-src/prebuilt" "$STAGE/tc/share/anneal/prebuilt"
  chmod -R go-w "$STAGE"
  run_verify "$STAGE/work" "$STAGE/out" "$STAGE/tc" \
    env TMPDIR="$STAGE/tmp" "$CARGO_ANNEAL" || status=$?
fi

if [ "$status" != 0 ]; then
  echo "verification FAILED (exit $status)" >&2
  exit "$status"
fi

# Exit status alone is not enough: require a verified, untainted, sorry-free receipt.
python3 -I - "$RECEIPT" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
problems = []
if r.get("status") != "crate_verified":
    problems.append(f"status={r.get('status')!r}")
if r.get("taint_reasons") != []:
    problems.append(f"taint_reasons={r.get('taint_reasons')!r}")
if r.get("audit", {}).get("sorryDeclarations") != []:
    problems.append("sorry declarations present")
if problems:
    sys.exit("receipt rejected: " + "; ".join(problems))
print("receipt ok: crate_verified, untainted, 0 sorry, axioms=%s" % r["audit"]["axioms"])
PY

if [ "$WRITE" = 1 ]; then
  cp "$RECEIPT" "$ROOT/rust/proof/receipt.v3.json"
  chmod 0644 "$ROOT/rust/proof/receipt.v3.json"
  echo "wrote rust/proof/receipt.v3.json"
fi
