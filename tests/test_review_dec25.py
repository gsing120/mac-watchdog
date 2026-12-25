"""Regression tests for the Dec 25 2026 supervisor review.

Each test pins a false-clean, evidence-loss or denial-of-service defect that was
reproduced before it was fixed: on 1694ad2 for the first pass, on 079f1b8 for the second.
"""
from __future__ import annotations

import copy
import json
import plistlib
import subprocess
from pathlib import Path

import pytest

from mac_watchdog import cli, core, scoring
from test_finish_dec25 import _deny_scandir, _full_coverage, _run_capture_python, _seed_agent


def _live_report(coverage=None, grants=(), cron=()):
    return core._build_report(coverage or _full_coverage(), [], {}, [], list(grants), list(cron))


def _run_with_baseline(tmp_path, monkeypatch, capsys, old, new):
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps(old), encoding="utf-8")
    monkeypatch.setattr(cli, "audit", lambda: copy.deepcopy(new))
    code = cli.main(["--json", "--baseline", str(baseline)])
    return code, json.loads(capsys.readouterr().out)


def _automation(target):
    return {
        "service": "Automation (AppleEvents)",
        "client": "com.example.tool",
        "client_type": 0,
        "db": "/u/TCC.db",
        "indirect_object_identifier": target,
    }


# --- No-False-Clean ---------------------------------------------------------


def test_unreadable_directory_is_denied_when_path_exists_swallows_errors(tmp_path, monkeypatch):
    """Python 3.14 documents `Path.exists()` as returning False on any OSError."""
    daemons = tmp_path / "LaunchDaemons"
    daemons.mkdir()
    _deny_scandir(monkeypatch, daemons)
    monkeypatch.setattr(Path, "exists", lambda self, **kwargs: False)

    _, coverage = core.collect_launch_items(home=tmp_path)

    status = {Path(c["target"]).name: c["status"] for c in coverage}
    assert status == {"LaunchAgents": "skipped", "LaunchDaemons": "denied"}


def test_baseline_that_never_read_a_location_is_not_a_clean_comparison(tmp_path, monkeypatch, capsys):
    old = _live_report(
        _full_coverage(
            tcc=[{"target": "/u/TCC.db", "status": "denied"}], cron={"status": "denied"}
        )
    )
    new = _live_report(grants=[_automation("com.apple.finder")], cron=["0 1 * * * /opt/x"])

    code, report = _run_with_baseline(tmp_path, monkeypatch, capsys, old, new)

    assert code == scoring.EXIT_INCOMPLETE
    assert report["verdict"]["verdict"] == "incomplete"
    assert report["incomplete_count"] == len(report["incomplete_gaps"]) == 2
    assert all("baseline" in gap for gap in report["incomplete_gaps"])


def test_complete_matching_baseline_is_still_clean(tmp_path, monkeypatch, capsys):
    report = _live_report(grants=[_automation("com.apple.finder")])
    code, out = _run_with_baseline(tmp_path, monkeypatch, capsys, report, report)
    assert (code, out["incomplete_count"]) == (scoring.EXIT_CLEAN, 0)


def test_new_automation_target_for_a_known_client_is_drift(tmp_path, monkeypatch, capsys):
    old = _live_report(grants=[_automation("com.apple.finder")])
    new = _live_report(grants=[_automation("com.apple.finder"), _automation("com.apple.systemevents")])

    code, report = _run_with_baseline(tmp_path, monkeypatch, capsys, old, new)

    assert code == scoring.EXIT_BASELINE_DRIFT
    assert report["diff"]["new_tcc_grants"] == [
        ["Automation (AppleEvents)", "com.example.tool", "com.apple.systemevents"]
    ]


# --- macOS capture script ---------------------------------------------------


@pytest.mark.parametrize("shared", ["/Users/Shared/evil", "/users/shared/evil"])
def test_capture_keeps_users_shared_so_replay_still_flags_it(tmp_path, shared):
    _seed_agent(tmp_path, "com.evil", [shared, "/Users/alice/x"])
    out = _run_capture_python(tmp_path)

    text = (out / "probes" / "launch_items.json").read_text("utf-8")
    assert shared in text and "alice" not in text
    findings = core.audit_from_capture(out)["findings"]
    assert any(f["severity"] == "high" and "com.evil" in f["title"] for f in findings)


def _stub_lsof(stdout: str, returncode: int) -> str:
    return (
        "import subprocess\n_real_run = subprocess.run\n"
        "def _fake(cmd, *a, **k):\n"
        "    if cmd[0] == '/usr/sbin/lsof':\n"
        f"        return subprocess.CompletedProcess(cmd, {returncode}, {stdout!r}, '')\n"
        "    return _real_run(cmd, *a, **k)\n"
        "subprocess.run = _fake\n"
    )


def test_capture_keeps_lsof_rows_when_it_exits_one(tmp_path):
    row = "sh 77 bob 3u IPv4 0x1 0t0 TCP 1.2.3.4:5->6.7.8.9:443 (ESTABLISHED)\n"
    out = _run_capture_python(tmp_path, _stub_lsof(row, 1))
    assert len(core.audit_from_capture(out)["connections"]) == 1


def test_capture_under_sudo_redacts_the_real_user_and_keeps_root(tmp_path):
    rows = (
        "nc 77 zzrealuser 3u IPv4 0x1 0t0 TCP *:4444 (LISTEN)\n"
        "sshd 78 root 3u IPv4 0x1 0t0 TCP *:22 (LISTEN)\n"
    )
    prelude = "import os\nos.environ.update(USER='root', SUDO_USER='zzrealuser')\n" + _stub_lsof(rows, 0)
    out = _run_capture_python(tmp_path, prelude)
    text = (out / "probes" / "lsof_tcp.txt").read_text("utf-8")
    assert "zzrealuser" not in text
    assert "sshd 78 root" in text


# --- Second review pass -----------------------------------------------------


@pytest.mark.parametrize("probe", ["launch_items", "tcc"])
def test_baseline_of_a_different_location_is_not_a_clean_comparison(tmp_path, monkeypatch, capsys, probe):
    """`sudo -H` changes the home directory: neither report saw what the other checked."""
    def _at(target):
        return _live_report(_full_coverage(**{probe: [{"target": target, "status": "ok"}]}))

    code, report = _run_with_baseline(
        tmp_path, monkeypatch, capsys, _at("/Users/x/Library/T"), _at("/var/root/Library/T")
    )

    assert code == scoring.EXIT_INCOMPLETE
    assert report["diff"]["skipped_comparisons"] == [
        f"{probe} [/Users/x/Library/T]",
        f"{probe} [/var/root/Library/T]",
    ]


def _expanding_plist() -> bytes:
    """About 5 KB on disk, 2 MB once the shared string reference is expanded."""
    return plistlib.dumps(
        {"Label": "com.bomb", "ProgramArguments": ["A" * 1000] * 2000}, fmt=plistlib.FMT_BINARY
    )


def test_plist_that_expands_past_the_size_cap_is_reported_not_expanded(tmp_path):
    agents = tmp_path / "LaunchAgents"
    agents.mkdir()
    (agents / "com.bomb.plist").write_bytes(_expanding_plist())

    items, coverage = core.collect_launch_items(home=tmp_path)

    assert (items[0]["parse_error"], items[0]["args"]) == (True, [])
    assert coverage[0]["status"] == "partial"
    assert core.persistence_findings(items)[0].severity == "medium"


def test_capture_does_not_expand_a_plist_past_the_size_cap(tmp_path):
    agents = _seed_agent(tmp_path, "com.bomb", ["/bin/true"])
    (agents / "a.plist").write_bytes(_expanding_plist())

    probe = _run_capture_python(tmp_path) / "probes" / "launch_items.json"

    assert probe.stat().st_size < 10_000
    assert json.loads(probe.read_text("utf-8"))[0]["parse_error"] is True


@pytest.mark.parametrize("returncode", [0, 1])
def test_truncated_probe_output_is_partial_whatever_the_exit_code(monkeypatch, returncode):
    monkeypatch.setattr(core, "MAX_PROBE_OUTPUT_BYTES", 10)
    monkeypatch.setattr(
        core.subprocess, "run", lambda cmd, **k: subprocess.CompletedProcess(cmd, returncode, "x" * 50, "")
    )
    result = core.run_status(["/usr/sbin/lsof"], allow_empty_rc1=True)
    assert (result.status, result.stdout) == ("partial", "x" * 10)


@pytest.mark.parametrize("probe", ["launch_items", "tcc"])
def test_partially_read_location_makes_the_audit_incomplete(probe):
    report = _live_report(_full_coverage(**{probe: [{"target": "/u/T", "status": "partial"}]}))
    assert report["incomplete_count"] == 1
    assert report["verdict"]["exit_code"] == scoring.EXIT_INCOMPLETE


@pytest.mark.parametrize("arguments", [["/opt/x", 123], "/opt/x"])
def test_capture_marks_malformed_arguments_so_replay_reports_them(tmp_path, arguments):
    _seed_agent(tmp_path, "com.x", arguments)
    findings = core.audit_from_capture(_run_capture_python(tmp_path))["findings"]
    assert [f["severity"] for f in findings] == ["medium"]
