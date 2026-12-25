"""Single-source-of-truth scoring, two-signal policy, and Rust kernel bridge.

Mirrors `rust/crates/kernel/src/lib.rs` (`mac-watchdog-kernel` v0.2.0) bit-for-bit
and optionally cross-checks verdicts against the compiled `mac-watchdog-check`
Rust binary when present inside the workspace `rust/target/{release,debug}` tree.
"""
from __future__ import annotations

import json
import os
import stat
import subprocess
from pathlib import Path
from typing import Any

# Bitmask constants mirrored from `mac_watchdog_kernel`
SIG_UNUSUAL_PATH = 1 << 0
SIG_BAD_SIGNATURE = 1 << 1
SIG_INLINE_DANGER = 1 << 2
SIG_DYLD_INSERT = 1 << 3
SIG_PERSISTENCE = 1 << 4
SIG_PRIVACY_GRANT = 1 << 5
SIG_NETWORK = 1 << 6
SIG_NAME_SUSPICIOUS = 1 << 7

STRONG_SIGNAL_MASK = (
    SIG_UNUSUAL_PATH | SIG_BAD_SIGNATURE | SIG_INLINE_DANGER | SIG_DYLD_INSERT
)
ALL_SIGNAL_MASK = 0xFF

SEVERITY_MEDIUM_THRESHOLD = 25
SEVERITY_HIGH_THRESHOLD = 50
MAX_RISK_SCORE = 100

EXIT_CLEAN = 0
EXIT_HIGH_FINDING = 1
EXIT_USAGE_OR_INPUT_ERROR = 2
EXIT_INCOMPLETE = 3
EXIT_BASELINE_DRIFT = 4

U32_MAX = 0xFFFFFFFF

SIGNAL_NAMES: dict[int, str] = {
    SIG_UNUSUAL_PATH: "unusual_path",
    SIG_BAD_SIGNATURE: "bad_signature",
    SIG_INLINE_DANGER: "inline_danger",
    SIG_DYLD_INSERT: "dyld_insert",
    SIG_PERSISTENCE: "persistence",
    SIG_PRIVACY_GRANT: "privacy_grant",
    SIG_NETWORK: "network",
    SIG_NAME_SUSPICIOUS: "name_suspicious",
}


def _to_u32(val: int) -> int:
    if not isinstance(val, int) or isinstance(val, bool) or val < 0 or val > U32_MAX:
        raise ValueError(f"expected u32 integer in [0, {U32_MAX}], got {val!r}")
    return val


def risk_score(
    unusual_path: bool, keep_alive: bool, privacy_grant: bool, network: bool
) -> int:
    """Core 4-flag risk score matching `mac_watchdog_kernel::risk_score`."""
    s = 0
    if unusual_path:
        s += 50
    if keep_alive:
        s += 5
    if privacy_grant:
        s += 25
    if network:
        s += 15
    return s


def signal_risk_score(signals: int) -> int:
    """8-bit forensic signal risk score matching `mac_watchdog_kernel::signal_risk_score`."""
    masked = _to_u32(signals) & ALL_SIGNAL_MASK
    s = 0
    if masked & SIG_UNUSUAL_PATH:
        s += 40
    if masked & SIG_BAD_SIGNATURE:
        s += 40
    if masked & SIG_INLINE_DANGER:
        s += 40
    if masked & SIG_DYLD_INSERT:
        s += 40
    if masked & SIG_PERSISTENCE:
        s += 10
    if masked & SIG_PRIVACY_GRANT:
        s += 15
    if masked & SIG_NETWORK:
        s += 15
    if masked & SIG_NAME_SUSPICIOUS:
        s += 5
    return MAX_RISK_SCORE if s > MAX_RISK_SCORE else s


def severity(score: int) -> int:
    """Numeric severity tier (`0`=low, `1`=medium, `2`=high)."""
    sc = _to_u32(score)
    if sc >= SEVERITY_HIGH_THRESHOLD:
        return 2
    if sc >= SEVERITY_MEDIUM_THRESHOLD:
        return 1
    return 0


def severity_name(sev_code: int) -> str:
    if sev_code == 2:
        return "high"
    if sev_code == 1:
        return "medium"
    return "low"


def score_to_severity_name(score: int) -> str:
    return severity_name(severity(score))


def signals_to_names(signals: int) -> list[str]:
    masked = _to_u32(signals) & ALL_SIGNAL_MASK
    return [name for bit, name in SIGNAL_NAMES.items() if masked & bit]


def saturating_add_cap(a: int, b: int, cap: int) -> int:
    """Overflow-safe `min(a + b, cap)` matching `mac_watchdog_kernel::saturating_add_cap`."""
    av, bv, cv = _to_u32(a), _to_u32(b), _to_u32(cap)
    s = min(av + bv, U32_MAX)
    return cv if s > cv else s


def audit_exit_code(high_count: int, drift_count: int, incomplete_count: int) -> int:
    """Coverage-honest deterministic exit code matching `mac_watchdog_kernel::audit_exit_code`."""
    h = _to_u32(high_count)
    d = _to_u32(drift_count)
    inc = _to_u32(incomplete_count)
    if h > 0:
        return EXIT_HIGH_FINDING
    if inc > 0:
        return EXIT_INCOMPLETE
    if d > 0:
        return EXIT_BASELINE_DRIFT
    return EXIT_CLEAN


def correlate_entity_signals(
    launch_signals: int, process_signals: int, tcc_signals: int
) -> int:
    """Combines launchd, live-process, and TCC signal masks into a masked 8-bit mask."""
    return (
        _to_u32(launch_signals) | _to_u32(process_signals) | _to_u32(tcc_signals)
    ) & ALL_SIGNAL_MASK


def verdict_name(exit_code: int) -> str:
    return {
        EXIT_CLEAN: "clean",
        EXIT_HIGH_FINDING: "high_finding",
        EXIT_INCOMPLETE: "incomplete",
        EXIT_BASELINE_DRIFT: "baseline_drift",
    }.get(exit_code, "error")


def _is_safe_executable_file(path: Path) -> bool:
    """Verify `path` is a non-symlink regular executable file with non-zero size."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return (
        stat.S_ISREG(st.st_mode)
        and not stat.S_ISLNK(st.st_mode)
        and st.st_size > 0
        and os.access(path, os.X_OK)
    )


def find_rust_checker_binary(repo_root: Path | None = None) -> Path | None:
    """Locate a compiled `mac-watchdog-check` binary inside the local repo tree.

    Never resolves through `$PATH` so an attacker-controlled PATH cannot hijack
    policy evaluation.
    """
    base = repo_root or Path(__file__).resolve().parents[2]
    candidates = [
        base / "rust" / "target" / "release" / "mac-watchdog-check",
        base / "rust" / "target" / "debug" / "mac-watchdog-check",
    ]
    for path in candidates:
        if _is_safe_executable_file(path):
            return path
    return None


def eval_verdict_with_kernel(
    high_count: int,
    drift_count: int,
    incomplete_count: int,
    checker_bin: Path | None = None,
) -> dict[str, Any]:
    """Compute the audit verdict using the compiled Rust kernel when available,
    always cross-checking against the Python mirror.

    `kernel_backend == "rust_kernel"` means a locally built checker agreed. The
    kernel *source* is what `cargo anneal verify` proves; nothing here shows the
    binary on disk was built from it, so the label does not say "verified".
    """
    py_code = audit_exit_code(high_count, drift_count, incomplete_count)
    result: dict[str, Any] = {
        "high": high_count,
        "drift": drift_count,
        "incomplete": incomplete_count,
        "exit_code": py_code,
        "verdict": verdict_name(py_code),
        "kernel_backend": "python_mirror",
    }
    if checker_bin is not None:
        if not _is_safe_executable_file(checker_bin):
            result["kernel_error"] = "unsafe_or_missing_checker_binary"
            return result
        binary: Path | None = checker_bin
    else:
        binary = find_rust_checker_binary()
    if binary is None:
        return result
    try:
        proc = subprocess.run(
            [
                str(binary),
                "verdict",
                "--high",
                str(high_count),
                "--drift",
                str(drift_count),
                "--incomplete",
                str(incomplete_count),
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=5,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        )
        data = json.loads(proc.stdout)
        if (
            proc.returncode == py_code
            and data.get("exit_code") == py_code
            and data.get("verdict") == verdict_name(py_code)
        ):
            result["kernel_backend"] = "rust_kernel"
            result["kernel_binary"] = str(binary)
        else:
            result["kernel_backend"] = "mismatch_fallback_python"
            result["kernel_error"] = f"rc={proc.returncode} mismatch"
    except Exception as exc:
        result["kernel_backend"] = "python_mirror"
        result["kernel_error"] = f"{type(exc).__name__}: {str(exc)[:120]}"
    return result
