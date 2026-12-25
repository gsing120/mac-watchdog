import plistlib
import sys

sys.path.insert(0, "src")
from mac_watchdog.core import (
    diff_baseline,
    launch_items,
    network_findings,
    parse_lsof,
    persistence_findings,
    tcc_findings,
)


def test_parse_lsof():
    rows = parse_lsof(
        "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n"
        "updaterd 7316 u 3u IPv4 0 0 TCP 1.2.3.4:8443 (ESTABLISHED)\n"
    )
    assert rows[0]["pid"] == 7316


def test_suspicious_network():
    f = network_findings(
        [{"command": "updaterd", "pid": 7316, "user": "u", "name": "x:8443"}],
        {7316: "/Users/u/.cache/updaterd"},
    )
    assert f and f[0].severity == "high"


def test_apple_not_flagged():
    assert not network_findings(
        [{"command": "updaterd", "pid": 1, "user": "root", "name": "x"}],
        {1: "/System/Library/updaterd"},
    )


def test_persistence_tmp(tmp_path):
    d = tmp_path / "LaunchAgents"
    d.mkdir()
    (d / "x.plist").write_bytes(
        plistlib.dumps({"Label": "x", "ProgramArguments": ["/tmp/x"], "RunAtLoad": True})
    )
    items = launch_items(home=tmp_path)
    assert persistence_findings(items)[0].severity == "high"


def test_tcc():
    assert tcc_findings([{"service": "Screen Recording", "client": "com.evil", "db": "x"}])
    # Verified Apple system binary is suppressed; unverified self-declared com.apple.* is surfaced.
    assert not tcc_findings(
        [{"service": "Screen Recording", "client": "com.apple.x", "apple_verified": True, "db": "x"}]
    )
    assert tcc_findings(
        [{"service": "Screen Recording", "client": "com.apple.spoof", "apple_verified": False, "db": "x"}]
    )


def test_diff():
    old = {"launch_items": [], "tcc_grants": [], "cron": []}
    new = {"launch_items": [{"label": "x", "path": "/a", "program": "/tmp/x", "args": ["/tmp/x"]}], "tcc_grants": [], "cron": []}
    assert diff_baseline(old, new)["new_launch_items"]
