#!/usr/bin/env bash
# Read-only, privacy-redacting macOS evidence capture script for `mac-watchdog --replay`.
#
# Safety guarantees:
# - Strictly read-only on the host: NEVER kills processes, deletes files, modifies
#   settings, opens network sockets, or copies raw TCC.db files or non-DYLD env vars.
# - Writes ONLY inside the explicit `--out <dir>` directory (mode 0700).
# - Redacts local username paths (`/Users/<name>/` -> `/Users/user-redacted/`),
#   `MAILTO=` addresses, and private RFC1918 host IPs by default (`--no-redact` opts out).
# - Emits `manifest.json` (schema_version=1) with per-probe coverage and SHA-256 digests
#   for integrity-checked offline replay via `mac-watchdog --replay <dir>`.

set -euo pipefail

OUT_DIR=""
REDACT=1
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: capture_macos_fixture.sh --out <dir> [--no-redact] [--dry-run]

Collect a strictly read-only, privacy-redacted macOS evidence bundle for
offline analysis via `mac-watchdog --replay <dir>`.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out)
      [[ $# -ge 2 ]] || { echo "error: --out requires a directory path" >&2; exit 2; }
      OUT_DIR="$2"
      shift 2
      ;;
    --no-redact)
      REDACT=0
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "$OUT_DIR" ]]; then
  echo "error: --out <dir> is required" >&2
  usage >&2
  exit 2
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[dry-run] Would create capture bundle at: $OUT_DIR (redact=$REDACT)"
  echo "[dry-run] Read-only commands: /usr/sbin/lsof -nP +c 0 -iTCP -sTCP:ESTABLISHED,LISTEN, /bin/ps -axo pid=,comm=, /usr/bin/crontab -l"
  echo "[dry-run] Metadata-only extraction of LaunchAgents/LaunchDaemons plists and TCC access rows (no raw TCC.db copy, no non-DYLD env values)."
  exit 0
fi

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "error: capture_macos_fixture.sh must be run on macOS (Darwin); current OS is $(uname -s)" >&2
  exit 1
fi

umask 077
mkdir -p "$OUT_DIR/probes"

export PATH="/usr/bin:/bin:/usr/sbin:/sbin"
export LC_ALL="C"

# Delegate structured capture + redaction + manifest SHA-256 hashing to Python 3 stdlib
# so JSON escaping, plist parsing, SQLite URI quoting, and redaction are exact.
/usr/bin/python3 - "$OUT_DIR" "$REDACT" <<'PYEOF'
import datetime
import hashlib
import json
import os
import platform
import plistlib
import re
import sqlite3
import stat
import subprocess
import sys
import urllib.parse
from pathlib import Path

out_dir = Path(sys.argv[1])
redact = sys.argv[2] == "1"
probes_dir = out_dir / "probes"

def account_names():
    """Names to redact. Under sudo USER is root, so SUDO_USER and /Users are needed too."""
    names = {os.environ.get(k, "") for k in ("USER", "LOGNAME", "SUDO_USER")} | {Path.home().name}
    try:
        names.update(e.name for e in os.scandir("/Users") if not e.name.startswith("."))
    except OSError:
        pass
    # root and Shared identify nobody, and hiding them would hide evidence.
    return sorted((n for n in names if n and n.lower() not in ("root", "shared")), key=len, reverse=True)

user_names = account_names()

DYLD_KEYS = {
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "DYLD_FORCE_FLAT_NAMESPACE",
}
TCC_SERVICES = {
    "kTCCServiceSystemPolicyAllFiles": "Full Disk Access",
    "kTCCServiceScreenCapture": "Screen Recording",
    "kTCCServiceAccessibility": "Accessibility",
    "kTCCServiceListenEvent": "Input Monitoring",
    "kTCCServicePostEvent": "Synthetic Input (PostEvent)",
    "kTCCServiceAppleEvents": "Automation (AppleEvents)",
    "kTCCServiceEndpointSecurityClient": "Endpoint Security",
    "kTCCServiceMicrophone": "Microphone",
    "kTCCServiceCamera": "Camera",
}

def redact_text(text: str) -> str:
    if not redact or not text:
        return text
    out = text
    for name in user_names:
        out = re.sub(rf"(?<!\w){re.escape(name)}(?!\w)", "user-redacted", out)
    # /Users/Shared is world-writable, not a person: replay flags programs that run from it.
    out = re.sub(r"(?i)(/Users/)(?!Shared(?![^/\s\"']))[^/\s\"']+", r"\1user-redacted", out)
    out = re.sub(r"(?im)^(MAILTO\s*=\s*).*$", r"\1redacted@example.invalid", out)
    out = re.sub(r"\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", "10.0.0.2", out)
    out = re.sub(r"\b192\.168\.\d{1,3}\.\d{1,3}\b", "192.0.2.2", out)
    out = re.sub(r"\b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b", "198.51.100.2", out)
    return out

def run_cmd(cmd, allow_empty_rc1=False, empty_markers=()):
    try:
        p = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=15,
            env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"},
        )
    except FileNotFoundError:
        return "", {"tool": os.path.basename(cmd[0]), "status": "missing", "returncode": None, "reason": "not found"}
    except subprocess.TimeoutExpired:
        return "", {"tool": os.path.basename(cmd[0]), "status": "timeout", "returncode": None, "reason": "timeout"}
    except Exception as exc:
        return "", {"tool": os.path.basename(cmd[0]), "status": "error", "returncode": None, "reason": redact_text(str(exc))[:160]}
    if p.returncode == 0:
        return p.stdout, {"tool": os.path.basename(cmd[0]), "status": "ok", "returncode": 0, "reason": ""}
    if allow_empty_rc1 and p.returncode == 1 and not p.stderr.strip():
        # lsof can exit 1 and still print rows, so keep them.
        reason = "exit 1 with output" if p.stdout.strip() else "checked, empty"
        return p.stdout, {"tool": os.path.basename(cmd[0]), "status": "ok", "returncode": 1, "reason": reason}
    if any(m in p.stderr.lower() for m in empty_markers):
        return "", {"tool": os.path.basename(cmd[0]), "status": "ok", "returncode": p.returncode, "reason": "checked, empty"}
    return p.stdout, {"tool": os.path.basename(cmd[0]), "status": "error", "returncode": p.returncode, "reason": redact_text(p.stderr.strip())[:160]}

lsof_out, lsof_cov = run_cmd(
    ["/usr/sbin/lsof", "-nP", "+c", "0", "-iTCP", "-sTCP:ESTABLISHED,LISTEN"],
    allow_empty_rc1=True,
)
ps_out, ps_cov = run_cmd(["/bin/ps", "-axo", "pid=,comm="])
cron_out, cron_cov = run_cmd(["/usr/bin/crontab", "-l"], empty_markers=("no crontab for",))

(probes_dir / "lsof_tcp.txt").write_text(redact_text(lsof_out), encoding="utf-8")
(probes_dir / "ps.txt").write_text(redact_text(ps_out), encoding="utf-8")
(probes_dir / "crontab.txt").write_text(redact_text(cron_out), encoding="utf-8")

# Launch items (safe metadata only: never non-DYLD env values)
launch_items = []
launch_cov = []
for raw_dir in ["~/Library/LaunchAgents", "/Library/LaunchAgents", "/Library/LaunchDaemons"]:
    d = Path(os.path.expanduser(raw_dir))
    # os.scandir raises on an unreadable directory; Path.glob would report it as empty.
    try:
        with os.scandir(d) as listing:
            entries = sorted(d / e.name for e in listing if e.name.endswith(".plist"))
    except FileNotFoundError:
        launch_cov.append({"target": redact_text(str(d)), "status": "skipped", "reason": "directory absent"})
        continue
    except PermissionError:
        launch_cov.append({"target": redact_text(str(d)), "status": "denied", "reason": "directory unreadable"})
        continue
    except OSError as exc:
        launch_cov.append({"target": redact_text(str(d)), "status": "error", "reason": exc.strerror or "unreadable"})
        continue
    errs = 0
    for f in entries:
        try:
            st = os.lstat(f)
            if stat.S_ISLNK(st.st_mode):
                errs += 1
                launch_items.append({
                    "path": redact_text(str(f)),
                    "label": redact_text(f.stem),
                    "program": "",
                    "args": [],
                    "working_directory": "",
                    "run_at_load": False,
                    "keep_alive": False,
                    "env_vars": {},
                    "sha256": "",
                    "is_symlink": True,
                    "symlink_target": redact_text(os.readlink(f)[:512]),
                    "parse_error": True,
                    "permission_denied": False,
                    "error_reason": "symlink_refused",
                })
                continue
            if not stat.S_ISREG(st.st_mode) or st.st_size > 1048576:
                errs += 1
                continue
            raw = f.read_bytes()
            sha = hashlib.sha256(raw).hexdigest()
            data = plistlib.loads(raw)
            if not isinstance(data, dict):
                raise ValueError("non-dict root")
            prog_key = data.get("Program") if isinstance(data.get("Program"), str) else ""
            raw_args = data.get("ProgramArguments")
            # A small binary plist can reference one long string many times.
            if isinstance(raw_args, list) and sum(len(a) for a in raw_args if isinstance(a, str)) > 1048576:
                raise ValueError("plist strings expand past the size cap")
            args = [redact_text(a) for a in raw_args if isinstance(a, str)] if isinstance(raw_args, list) else []
            prog = redact_text(prog_key) or (args[0] if args else "")
            if prog_key and (not args or args[0] != redact_text(prog_key)):
                args = [redact_text(prog_key)] + args
            env_vars = {}
            if isinstance(data.get("EnvironmentVariables"), dict):
                for ek, ev in data["EnvironmentVariables"].items():
                    if ek in DYLD_KEYS and isinstance(ev, str):
                        env_vars[ek] = redact_text(ev)
            launch_items.append({
                "path": redact_text(str(f)),
                "label": redact_text(str(data.get("Label") or f.stem)),
                "program": prog,
                "args": args,
                "working_directory": redact_text(data.get("WorkingDirectory", "")) if isinstance(data.get("WorkingDirectory"), str) else "",
                "run_at_load": bool(data.get("RunAtLoad")),
                "keep_alive": bool(data.get("KeepAlive")),
                "env_vars": env_vars,
                "sha256": sha,
                "is_symlink": False,
                "symlink_target": "",
                "parse_error": False,
                "malformed_fields": raw_args is not None
                and not (isinstance(raw_args, list) and all(isinstance(a, str) for a in raw_args)),
                "permission_denied": False,
            })
        except PermissionError:
            errs += 1
            launch_items.append({"path": redact_text(str(f)), "label": redact_text(f.stem), "permission_denied": True, "parse_error": False})
        except Exception as exc:
            errs += 1
            launch_items.append({"path": redact_text(str(f)), "label": redact_text(f.stem), "permission_denied": False, "parse_error": True, "error_reason": redact_text(str(exc))[:120]})
    launch_cov.append({"target": redact_text(str(d)), "status": "partial" if errs else "ok", "count": len(entries), "reason": f"{errs} error(s)" if errs else ""})

(probes_dir / "launch_items.json").write_text(json.dumps(launch_items, indent=2), encoding="utf-8")

# TCC grants (structured rows only — NEVER copies raw TCC.db)
tcc_grants = []
tcc_cov = []
for raw_db in ["~/Library/Application Support/com.apple.TCC/TCC.db", "/Library/Application Support/com.apple.TCC/TCC.db"]:
    db = os.path.expanduser(raw_db)
    try:
        st = os.lstat(db)
    except FileNotFoundError:
        tcc_cov.append({"target": redact_text(db), "status": "skipped", "reason": "TCC.db absent"})
        continue
    except PermissionError:
        tcc_cov.append({"target": redact_text(db), "status": "denied", "reason": "Full Disk Access required"})
        continue
    if not stat.S_ISREG(st.st_mode):
        tcc_cov.append({"target": redact_text(db), "status": "error", "reason": "not_regular_file"})
        continue
    wal_nonempty = Path(f"{db}-wal").exists() and Path(f"{db}-wal").stat().st_size > 0
    try:
        quoted = urllib.parse.quote(os.path.abspath(db), safe="/")
        con = sqlite3.connect(f"file:{quoted}?mode=ro&immutable=1", uri=True)
        cols = {r[1] for r in con.execute("PRAGMA table_info(access)").fetchall() if len(r) > 1}
        where = "auth_value = 2" if "auth_value" in cols else "allowed = 1"
        ct_col = "client_type" if "client_type" in cols else "0"
        target_col = "indirect_object_identifier" if "indirect_object_identifier" in cols else "''"
        for svc, client, ct, target in con.execute(
            f"SELECT service, client, {ct_col}, {target_col} FROM access WHERE {where}"
        ):
            if svc in TCC_SERVICES:
                extra = {"indirect_object_identifier": redact_text(str(target))} if target and target != "UNUSED" else {}
                tcc_grants.append({
                    **extra,
                    "service": TCC_SERVICES[svc],
                    "raw_service": svc,
                    "client": redact_text(str(client)),
                    "client_type": int(ct) if isinstance(ct, int) else 0,
                    "apple_verified": False,
                    "db": redact_text(db),
                })
        con.close()
        tcc_cov.append({"target": redact_text(db), "status": "partial" if wal_nonempty else "ok", "reason": "non-empty WAL" if wal_nonempty else ""})
    except Exception as exc:
        tcc_cov.append({"target": redact_text(db), "status": "denied", "reason": redact_text(str(exc))[:160]})

(probes_dir / "tcc_grants.json").write_text(json.dumps(tcc_grants, indent=2), encoding="utf-8")

probe_files = [
    "probes/lsof_tcp.txt",
    "probes/ps.txt",
    "probes/crontab.txt",
    "probes/launch_items.json",
    "probes/tcc_grants.json",
]
file_manifest = []
for rel in probe_files:
    raw = (out_dir / rel).read_bytes()
    file_manifest.append({
        "path": rel,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
    })

manifest = {
    "schema_version": 1,
    "captured_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "macos_version": platform.mac_ver()[0],
    "arch": platform.machine(),
    "euid": os.geteuid(),
    "redacted": redact,
    "coverage": {
        "platform": {"status": "ok", "system": "Darwin", "euid": os.geteuid(), "reason": ""},
        "lsof": lsof_cov,
        "ps": ps_cov,
        "launch_items": launch_cov,
        "tcc": tcc_cov,
        "cron": cron_cov,
    },
    "files": file_manifest,
}
(out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
print(f"Capture bundle written to {out_dir} ({len(file_manifest)} files, redact={redact})")
PYEOF
