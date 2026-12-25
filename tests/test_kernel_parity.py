"""Cross-language parity tests pinning Python `scoring.py`, `tests/golden_kernel_vectors.json`,
and the compiled Rust `mac-watchdog-check` binary to identical outputs across the full
16-state core domain, 256-state signal bitmask domain, and verdict domain.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, "src")

from mac_watchdog import scoring

REPO_ROOT = Path(__file__).resolve().parents[1]
GOLDEN_PATH = REPO_ROOT / "tests" / "golden_kernel_vectors.json"


def _load_golden() -> dict:
    return json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))


def test_python_matches_golden_risk_score_16():
    golden = _load_golden()
    rows = golden["risk_score_16"]
    assert len(rows) == 16
    for row in rows:
        score = scoring.risk_score(row["u"], row["k"], row["p"], row["n"])
        sev = scoring.severity(score)
        assert score == row["score"]
        assert sev == row["severity"]
        # Benign-app non-high invariant
        if not row["u"]:
            assert score <= 45
            assert sev < 2
        else:
            assert sev == 2


def test_python_matches_golden_signal_risk_256():
    golden = _load_golden()
    rows = golden["signal_risk_256"]
    assert len(rows) == 256
    for row in rows:
        sig = row["signals"]
        score = scoring.signal_risk_score(sig)
        sev = scoring.severity(score)
        assert score == row["score"]
        assert sev == row["severity"]
        assert 0 <= score <= 100
        # High bits masked out
        assert scoring.signal_risk_score(sig | 0xABCD_EF00) == score
        # Single signal never high
        if sig.bit_count() <= 1:
            assert score <= 40 and sev < 2
        # No strong signal never high
        if (sig & scoring.STRONG_SIGNAL_MASK) == 0:
            assert score <= 45 and sev < 2
        # Bitwise monotonicity
        for bit in range(8):
            assert scoring.signal_risk_score(sig | (1 << bit)) >= score


def test_python_matches_golden_verdicts():
    golden = _load_golden()
    for row in golden["verdict_cases"]:
        code = scoring.audit_exit_code(row["high"], row["drift"], row["incomplete"])
        assert code == row["exit_code"]
        assert scoring.verdict_name(code) == row["verdict"]
        assert code != scoring.EXIT_USAGE_OR_INPUT_ERROR


def test_saturating_add_cap_and_correlate():
    assert scoring.saturating_add_cap(90, 90, 100) == 100
    assert scoring.saturating_add_cap(scoring.U32_MAX, scoring.U32_MAX, 100) == 100
    assert scoring.saturating_add_cap(scoring.U32_MAX, 1, scoring.U32_MAX) == scoring.U32_MAX
    assert scoring.saturating_add_cap(12, 34, 50) == 46
    assert scoring.saturating_add_cap(12, 34, 50) == scoring.saturating_add_cap(34, 12, 50)

    benign = scoring.correlate_entity_signals(
        scoring.SIG_PERSISTENCE, scoring.SIG_NETWORK, scoring.SIG_PRIVACY_GRANT
    )
    assert scoring.signal_risk_score(benign) == 40
    assert scoring.severity(scoring.signal_risk_score(benign)) == 1

    evil = scoring.correlate_entity_signals(
        scoring.SIG_UNUSUAL_PATH | scoring.SIG_PERSISTENCE,
        scoring.SIG_NETWORK,
        scoring.SIG_PRIVACY_GRANT,
    )
    assert scoring.signal_risk_score(evil) == 80
    assert scoring.severity(scoring.signal_risk_score(evil)) == 2


def test_u32_domain_validation():
    with pytest.raises(ValueError):
        scoring.signal_risk_score(-1)
    with pytest.raises(ValueError):
        scoring.signal_risk_score(scoring.U32_MAX + 1)
    with pytest.raises(ValueError):
        scoring.severity(True)  # type: ignore[arg-type]


def test_live_rust_binary_parity():
    binary = scoring.find_rust_checker_binary(REPO_ROOT)
    assert binary is not None, "compiled mac-watchdog-check binary must exist after cargo build"

    # 1. Self-check
    sc = subprocess.run([str(binary), "self-check"], capture_output=True, text=True, check=True)
    assert json.loads(sc.stdout)["status"] == "ok"

    # 2. Live golden-table equals committed golden file byte-for-byte
    gt = subprocess.run([str(binary), "golden-table"], capture_output=True, text=True, check=True)
    assert json.loads(gt.stdout) == _load_golden()

    # 3. Live CLI `score`, `risk-score`, `correlate`, `verdict`, and usage exit code 2
    s_out = subprocess.run(
        [str(binary), "score", "--signals", "0x11"], capture_output=True, text=True, check=True
    )
    assert json.loads(s_out.stdout) == {
        "signals": 0x11,
        "masked_signals": 0x11,
        "score": 50,
        "severity_code": 2,
        "severity": "high",
    }

    r_out = subprocess.run(
        [str(binary), "risk-score", "0", "1", "1", "1"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(r_out.stdout)["score"] == 45
    assert json.loads(r_out.stdout)["severity"] == "medium"

    c_out = subprocess.run(
        [str(binary), "correlate", "--launch", "0x10", "--process", "0x40", "--tcc", "0x20"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(c_out.stdout)["severity"] == "medium"

    # 4. Bridge integration
    for h, d, inc, want in [(0, 0, 0, 0), (1, 0, 0, 1), (0, 0, 1, 3), (0, 2, 0, 4)]:
        v = scoring.eval_verdict_with_kernel(h, d, inc, checker_bin=binary)
        assert v["exit_code"] == want
        assert v["kernel_backend"] == "rust_kernel"

    # 5. Usage error exits with reserved code 2
    bad = subprocess.run([str(binary), "nonexistent"], capture_output=True, text=True)
    assert bad.returncode == scoring.EXIT_USAGE_OR_INPUT_ERROR
