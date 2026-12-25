"""Read-only defensive macOS persistence, privacy, and network auditor.

Never kills processes, deletes files, modifies settings, or performs network I/O.
All risk scoring, two-signal High gating, entity correlation, and coverage-honest
exit codes are governed by `mac_watchdog.scoring` (mirrored bit-for-bit with the
Anneal-verified `mac-watchdog-kernel` Rust crate).
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import plistlib
import posixpath
import re
import shlex
import sqlite3
import stat
import subprocess
import unicodedata
import urllib.parse
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from . import scoring

# Strict absolute-path allowlist for read-only system probes (never resolves via $PATH).
ALLOWED_READONLY_TOOLS: dict[str, str] = {
    "lsof": "/usr/sbin/lsof",
    "ps": "/bin/ps",
    "crontab": "/usr/bin/crontab",
    "codesign": "/usr/bin/codesign",
    "csreq": "/usr/bin/csreq",
}

SANITIZED_ENV: dict[str, str] = {
    "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
    "LC_ALL": "C",
    "LANG": "C",
}

MAX_PROBE_OUTPUT_BYTES = 16 * 1024 * 1024  # 16 MiB cap on subprocess output

# Normalized lowercase prefixes considered Apple system locations (checked AFTER norm_path).
APPLE_PREFIXES: tuple[str, ...] = (
    "/system/",
    "/usr/libexec/",
    "/usr/sbin/",
    "/sbin/",
    "/library/apple/",
)

# Real macOS symlinks under /private (only these are stripped during normalization,
# preventing crafted `/private/System/...` paths from masquerading as Apple roots).
MACOS_PRIVATE_SYMLINKS: tuple[str, ...] = ("/private/tmp", "/private/var", "/private/etc")

# Anchored unusual execution roots (checked AFTER norm_path).
UNUSUAL_ROOT_PREFIXES: tuple[str, ...] = (
    "/tmp/",
    "/var/tmp/",
    "/var/folders/",
    "/users/shared/",
)
UNUSUAL_EXACT_ROOTS: frozenset[str] = frozenset(
    {"/tmp", "/var/tmp", "/var/folders", "/users/shared"}
)

UNUSUAL_USER_SUBDIR_RE = re.compile(r"^/users/[^/]+/(?:downloads|\.cache)(?:/|$)")
UNUSUAL_TILDE_SUBDIR_RE = re.compile(r"^(?:~|\$home|\$\{home\})/(?:downloads|\.cache)(?:/|$)")
UNUSUAL_CACHE_SEGMENT_RE = re.compile(r"/(?:\.cache)(?:/|$)")

SUSPICIOUS_NAMES: set[str] = {
    "updaterd",
    "helperd",
    "agentd",
    "syshelper",
    "macupdate",
}

INTERACTIVE_SHELLS: set[str] = {
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "csh",
    "tcsh",
    "fish",
}

INTERPRETERS: set[str] = INTERACTIVE_SHELLS | {
    "python",
    "python3",
    "osascript",
    "perl",
    "ruby",
    "node",
    "php",
    "awk",
    "swift",
    "deno",
    "bun",
    "lua",
    "tclsh",
    "expect",
}

_VERSIONED_PYTHON_RE = re.compile(r"^python[0-9]+(?:\.[0-9]+)*$")

COMMAND_WRAPPERS: set[str] = {
    "nohup",
    "nice",
    "caffeinate",
    "arch",
}

DYLD_INJECTION_VARS: set[str] = {
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "DYLD_FORCE_FLAT_NAMESPACE",
}

PERSIST_DIRS: list[str] = [
    "~/Library/LaunchAgents",
    "/Library/LaunchAgents",
    "/Library/LaunchDaemons",
]

MAX_PLIST_BYTES = 1024 * 1024  # 1 MiB safety cap against DoS / huge hostile plists
MAX_CAPTURE_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB per file in offline capture bundle
MAX_CAPTURE_TOTAL_BYTES = 16 * 1024 * 1024  # 16 MiB total per offline capture bundle
MAX_CAPTURE_FILES = 64

TCC_SERVICES: dict[str, str] = {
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

HIGH_IMPACT_TCC_SERVICES: frozenset[str] = frozenset(
    {
        "Full Disk Access",
        "Screen Recording",
        "Accessibility",
        "Input Monitoring",
        "Endpoint Security",
    }
)

TERMINAL_FDA_CLIENTS: set[str] = {
    "com.apple.Terminal",
    "com.googlecode.iterm2",
    "dev.warp.Warp-Stable",
    "com.mitchellh.ghostty",
    "net.kovidgoyal.kitty",
}

KNOWN_BLIND_SPOTS: list[str] = [
    "Without root privileges, lsof may only show processes owned by the current user.",
    "TCC bundle IDs without local csreq/codesign verification are self-declared strings.",
    "Code signatures of executables are not checked in live mode; signature signals only appear when a replay bundle supplies them.",
    "UDP sockets, Login Items (sfltool dumpbtm), configuration profiles, and system extensions are not yet fully enumerated.",
    "Baseline JSON files are unkeyed and stored on the same disk; keep trusted baselines offline or read-only.",
]

# Regexes for inline payload inspection & output sanitization
_REDIR_RE = re.compile(r"(?:>>?|<&|>&)\s*[^\s;&|()]+")
# The patterns below are matched with the linear helpers `_pipes_download_into_shell`
# and `_line_has_pair`. A single `a.*b` or repeated-group regex backtracks
# quadratically or exponentially on attacker-written plists and crontabs.
_DOWNLOADER_RE = re.compile(r"\b(?:curl|wget|fetch)\b", re.IGNORECASE)
_SUBSTITUTED_DOWNLOAD_RE = re.compile(r"(?:\$\(|`|<\()\s*(?:curl|wget|fetch)\b", re.IGNORECASE)
_SHELL_STAGE_RE = re.compile(
    r"\s*(?:(?:/\S*/)?sudo\s+(?:-\S+\s+)*)?(?:/\S*/)?(?:env\s+)?"
    r"(?:sh|bash|zsh|dash|ksh|osascript|node|python[0-9.]*|perl|ruby)\b",
    re.IGNORECASE,
)
_DEV_TCP_RE = re.compile(r"/dev/(?:tcp|udp)/", re.IGNORECASE)
_BASE64_WORD_RE = re.compile(r"\bbase64\b", re.IGNORECASE)
_BASE64_FLAG_RE = re.compile(r"\s-d\b|\s--decode\b", re.IGNORECASE)
_NETCAT_RE = re.compile(r"\bnc(?:at)?\b", re.IGNORECASE)
_NETCAT_EXEC_FLAG_RE = re.compile(r"\s-[ec]\b", re.IGNORECASE)
_PY_SOCKET_RE = re.compile(r"\bsocket\.socket\b", re.IGNORECASE)
_CONNECT_RE = re.compile(r"\bconnect\b", re.IGNORECASE)
_MKFIFO_RE = re.compile(r"\bmkfifo\b", re.IGNORECASE)
_INLINE_DYLD_RE = re.compile(
    r"\b(?:DYLD_INSERT_LIBRARIES|DYLD_LIBRARY_PATH|DYLD_FRAMEWORK_PATH|DYLD_FORCE_FLAT_NAMESPACE)\s*=",
)
_DOWNLOAD_CMD_RE = re.compile(r"\b(?:curl|wget)\b", re.IGNORECASE)
_INLINE_PATH_TOKEN_RE = re.compile(
    r"(?:(?:/[A-Za-z0-9._@+\-]+){1,}|(?:~|\$HOME|\$\{HOME\})(?:/[A-Za-z0-9._@+\-]+)+)"
)
_COMBINED_INLINE_FLAG_RE = re.compile(r"^-[a-zA-Z]*[ceE]$")
_ATTACHED_INLINE_FLAG_RE = re.compile(r"^-(?:c|e|E)(.+)$")
_QUOTE_SPLIT_RE = re.compile(r"""(?<=[/A-Za-z0-9._@+\-])(?:'([^']*)'|"([^"]*)")(?=[/A-Za-z0-9._@+\-])""")

# Strip DCS/SOS/PM/APC (ESC P/X/^/_ ... ST), OSC (ESC ] ... BEL/ST), CSI, and 2-byte ESC.
_ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:"
    r"[PX^_][^\x1b]*(?:\x1b\\|$)"
    r"|\[[0-?]*[ -/]*[@-~]"
    r"|\][^\x07\x1b]*(?:\x07|\x1b\\|$)"
    r"|[@-Z\\-_]"
    r")"
)
_BIDI_CHARS = frozenset(
    "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
)
_LSOF_HEX_RUN_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2})+")
_CRON_ENV_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\s*=")
_APP_BUNDLE_RE = re.compile(r"^(.+?\.app)(?:/|$)", re.IGNORECASE)
_ANCHOR_APPLE_STRICT_RE = re.compile(r"\banchor\s+apple\b(?!\s+generic\b)", re.IGNORECASE)
_CSREQ_TEAM_OU_RE = re.compile(r'subject\.OU\]\s*=\s*"?([A-Z0-9]{10})"?')
_HEX16_RE = re.compile(r"^[0-9a-f]{16}$")


@dataclass
class ProbeResult:
    tool: str
    status: str  # "ok" | "partial" | "skipped" | "missing" | "denied" | "timeout" | "error"
    stdout: str = ""
    stderr: str = ""
    returncode: int | None = None
    reason: str = ""

    def dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "status": self.status,
            "returncode": self.returncode,
            "reason": self.reason,
        }


@dataclass
class Finding:
    severity: str
    category: str
    title: str
    evidence: str
    advice: str
    score: int = 0
    signal_mask: int = 0
    signals: list[str] = field(default_factory=list)
    benign_explanation: str = ""

    def dict(self) -> dict[str, Any]:
        return asdict(self)


def _is_interpreter_name(exe_base: str) -> bool:
    return exe_base in INTERPRETERS or bool(_VERSIONED_PYTHON_RE.match(exe_base))


def norm_path(path: str) -> str:
    """Normalize a POSIX path for APFS/macOS security comparisons.

    Applies Unicode NFC normalization + casefolding (APFS), collapses `..` and
    redundant slashes, and strips `/private` ONLY for the real macOS `/private/tmp`,
    `/private/var`, and `/private/etc` symlink roots.
    """
    if not path or not isinstance(path, str):
        return ""
    stripped = path.strip()
    if not stripped:
        return ""
    nfc = unicodedata.normalize("NFC", stripped)
    # Preserve ~/$HOME prefixes before normpath so callers can recognize them
    if nfc.startswith(("~/", "$HOME/", "${HOME}/")):
        return posixpath.normpath(nfc).casefold()
    collapsed = re.sub(r"^/+", "/", nfc)
    norm = posixpath.normpath(collapsed).casefold()
    for priv_root in MACOS_PRIVATE_SYMLINKS:
        if norm == priv_root or norm.startswith(f"{priv_root}/"):
            norm = norm[len("/private") :]
            break
    return norm


def is_apple_path(path: str) -> bool:
    n = norm_path(path)
    return bool(n) and n.startswith(APPLE_PREFIXES)


def is_unusual_path(path: str) -> bool:
    """Check whether a normalized path resides in an anchored high-risk root."""
    n = norm_path(path)
    if not n:
        return False
    if n in UNUSUAL_EXACT_ROOTS or n.startswith(UNUSUAL_ROOT_PREFIXES):
        return True
    if UNUSUAL_USER_SUBDIR_RE.match(n):
        return True
    if UNUSUAL_TILDE_SUBDIR_RE.match(n):
        return True
    if UNUSUAL_CACHE_SEGMENT_RE.search(n):
        return True
    return False


def sanitize_markdown(text: str) -> str:
    """Escape ANSI/DCS/OSC sequences, control chars, Unicode bidi overrides,
    line/paragraph separators, newlines, and backticks.

    Prevents attacker-controlled labels, paths, or process names from forging
    Markdown finding lines or injecting terminal escape sequences.
    """
    if not isinstance(text, str):
        text = str(text)
    cleaned = _ANSI_ESCAPE_RE.sub("", text)
    out: list[str] = []
    for ch in cleaned:
        if ch in _BIDI_CHARS:
            continue
        code = ord(ch)
        if ch in ("\n", "\r", "\t", "\u2028", "\u2029"):
            out.append(" ")
        elif code < 0x20 or (0x7F <= code <= 0x9F):
            continue
        elif 0xD800 <= code <= 0xDFFF:
            out.append("?")  # lone surrogate: not encodable, would crash print()
        elif ch == "`":
            out.append("'")
        else:
            out.append(ch)
    return "".join(out)


def _decode_lsof_escapes(text: str) -> str:
    """Decode contiguous `\\xHH` lsof escapes as UTF-8 and strip raw control characters."""
    def _repl(match: re.Match[str]) -> str:
        raw = bytes.fromhex(match.group(0).replace("\\x", ""))
        decoded = raw.decode("utf-8", errors="replace")
        return "".join(ch if ord(ch) >= 0x20 and ch != "\x7f" else "?" for ch in decoded)

    return _LSOF_HEX_RUN_RE.sub(_repl, text)


def run_status(
    cmd: list[str],
    timeout: float = 15.0,
    allow_empty_rc1: bool = False,
    empty_stderr_markers: tuple[str, ...] = (),
    input_bytes: bytes | None = None,
) -> ProbeResult:
    """Run an allowlisted read-only system binary by absolute path with explicit status."""
    if not cmd or not isinstance(cmd[0], str):
        return ProbeResult("unknown", "error", reason="empty command")
    exe = cmd[0]
    tool_name = posixpath.basename(exe)
    if not exe.startswith("/") or exe not in ALLOWED_READONLY_TOOLS.values():
        return ProbeResult(
            tool_name,
            "missing",
            reason=f"command not in absolute read-only allowlist: {exe}",
        )
    try:
        if input_bytes is not None:
            proc = subprocess.run(
                cmd,
                input=input_bytes,
                capture_output=True,
                timeout=timeout,
                env=SANITIZED_ENV,
            )
            raw_out = (proc.stdout or b"")[:MAX_PROBE_OUTPUT_BYTES]
            raw_err = (proc.stderr or b"")[:MAX_PROBE_OUTPUT_BYTES]
            stdout = raw_out.decode("utf-8", errors="replace")
            stderr = raw_err.decode("utf-8", errors="replace")
        else:
            proc = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=timeout,
                env=SANITIZED_ENV,
            )
            stdout = (proc.stdout or "")[:MAX_PROBE_OUTPUT_BYTES]
            stderr = (proc.stderr or "")[:MAX_PROBE_OUTPUT_BYTES]
    except FileNotFoundError:
        return ProbeResult(tool_name, "missing", reason=f"executable not found: {exe}")
    except PermissionError as exc:
        return ProbeResult(tool_name, "denied", reason=f"permission denied: {exc}")
    except subprocess.TimeoutExpired:
        return ProbeResult(tool_name, "timeout", reason=f"timed out after {timeout}s")
    except Exception as exc:
        return ProbeResult(tool_name, "error", reason=f"probe error: {exc}")

    rc = proc.returncode
    empty_rc1 = allow_empty_rc1 and rc == 1 and not stderr.strip()
    if (rc == 0 or empty_rc1) and len(proc.stdout or "") > MAX_PROBE_OUTPUT_BYTES:
        return ProbeResult(
            tool_name, "partial", stdout=stdout, stderr=stderr, returncode=rc, reason="output truncated"
        )
    if rc == 0:
        return ProbeResult(tool_name, "ok", stdout=stdout, stderr=stderr, returncode=rc)
    if empty_rc1:
        return ProbeResult(
            tool_name,
            "ok",
            stdout=stdout,
            stderr=stderr,
            returncode=rc,
            reason="checked, no matching entries",
        )
    lowered_err = stderr.casefold()
    if any(marker in lowered_err for marker in empty_stderr_markers):
        return ProbeResult(
            tool_name,
            "ok",
            stdout="",
            stderr=stderr,
            returncode=rc,
            reason="checked, no entries configured",
        )
    if "permission denied" in lowered_err or "operation not permitted" in lowered_err:
        return ProbeResult(
            tool_name,
            "denied",
            stdout=stdout,
            stderr=stderr,
            returncode=rc,
            reason=stderr.strip()[:200] or f"exit {rc}",
        )
    return ProbeResult(
        tool_name,
        "error",
        stdout=stdout,
        stderr=stderr,
        returncode=rc,
        reason=stderr.strip()[:200] or f"non-zero exit code {rc}",
    )


def run(cmd: list[str], timeout: float = 15.0) -> str:
    """Backwards-compatible wrapper returning stdout from `run_status`."""
    return run_status(cmd, timeout=timeout).stdout


def parse_csreq_output(text: str) -> tuple[bool, str]:
    """Parse `/usr/bin/csreq -r- -t` text output.

    Returns `(apple_verified, team_id)`:
    - `apple_verified` is True ONLY for genuine Apple anchor (`anchor apple` NOT
      followed by `generic`, since `anchor apple generic` matches any third-party
      Developer ID certificate).
    - `team_id` extracts `subject.OU` when present.
    """
    if not text or not isinstance(text, str):
        return False, ""
    apple_verified = bool(_ANCHOR_APPLE_STRICT_RE.search(text))
    m_ou = _CSREQ_TEAM_OU_RE.search(text)
    team_id = m_ou.group(1) if m_ou else ""
    return apple_verified, team_id


def verify_tcc_csreq(csreq_blob: bytes | None) -> tuple[bool, str, str]:
    """Decode a TCC `csreq` binary blob via allowlisted `/usr/bin/csreq -r- -t`.

    Returns `(apple_verified, team_id, decoded_text)`.
    """
    if not csreq_blob or not isinstance(csreq_blob, (bytes, bytearray)):
        return False, "", ""
    res = run_status(
        [ALLOWED_READONLY_TOOLS["csreq"], "-r-", "-t"],
        timeout=5.0,
        input_bytes=bytes(csreq_blob),
    )
    if res.status != "ok":
        return False, "", ""
    apple_verified, team_id = parse_csreq_output(res.stdout)
    return apple_verified, team_id, res.stdout.strip()[:240]


def parse_codesign_output(text: str, returncode: int = 0) -> dict[str, Any]:
    """Parse `codesign -dv --verbose=4` stderr output into a normalized signature record."""
    identifier = ""
    team_id = ""
    authorities: list[str] = []
    flags_line = ""
    cdhash = ""
    adhoc = False
    unsigned = False
    lowered = text.casefold()
    if "code object is not signed at all" in lowered:
        unsigned = True
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("Identifier="):
            identifier = line.split("=", 1)[1].strip()
        elif line.startswith("TeamIdentifier="):
            team_id = line.split("=", 1)[1].strip()
        elif line.startswith("Authority="):
            authorities.append(line.split("=", 1)[1].strip())
        elif line.startswith("CodeDirectory "):
            flags_line = line
            if "adhoc" in line.casefold():
                adhoc = True
        elif line.startswith("CDHash="):
            cdhash = line.split("=", 1)[1].strip()
        elif line.startswith("Signature=") and "adhoc" in line.casefold():
            adhoc = True

    if unsigned:
        status = "unsigned"
    elif returncode != 0:
        status = "invalid"
    elif adhoc or (team_id == "not set" and not authorities):
        status = "adhoc"
    elif any("Apple Root CA" in a or a.startswith("Software Signing") for a in authorities) and team_id in ("", "not set"):
        status = "apple"
    elif authorities or (team_id and team_id != "not set"):
        status = "valid"
    else:
        status = "unknown"

    return {
        "status": status,
        "identifier": identifier,
        "team_id": "" if team_id == "not set" else team_id,
        "authorities": authorities,
        "cdhash": cdhash,
        "flags": flags_line,
        "bad_signature": status in ("unsigned", "invalid", "adhoc"),
    }


def inspect_codesign(path: str) -> dict[str, Any]:
    """Run read-only `/usr/bin/codesign -dv --verbose=4 -- <path>` safely."""
    if not path or not isinstance(path, str) or not path.startswith("/"):
        return {"status": "skipped", "bad_signature": False, "reason": "non-absolute path"}
    res = run_status(
        [ALLOWED_READONLY_TOOLS["codesign"], "-dv", "--verbose=4", "--", path],
        timeout=5.0,
    )
    if res.status in ("missing", "denied", "timeout"):
        return {"status": res.status, "bad_signature": False, "reason": res.reason}
    combined = f"{res.stdout}\n{res.stderr}"
    parsed = parse_codesign_output(combined, returncode=res.returncode or 0)
    return parsed


def _extract_tcp_state(name: str) -> str:
    if "(ESTABLISHED)" in name:
        return "ESTABLISHED"
    if "(LISTEN)" in name:
        return "LISTEN"
    return "OTHER"


def parse_lsof(text: str) -> list[dict[str, Any]]:
    """Parse `lsof -nP +c 0 -iTCP` output, handling headers, escaped bytes, shifted columns, and invalid PIDs."""
    rows: list[dict[str, Any]] = []
    for idx, line in enumerate(text.splitlines()):
        parts = line.split()
        if len(parts) < 8:
            continue
        if idx == 0 and parts[1].upper() == "PID":
            continue
        pid_raw = parts[1]
        if not (pid_raw.isascii() and pid_raw.isdigit()):
            continue
        command = _decode_lsof_escapes(parts[0])
        # Locate NODE column (TCP/UDP) dynamically in case SIZE/OFF is omitted
        name_start = 8
        for col_idx in (7, 6, 8):
            if col_idx < len(parts) and parts[col_idx] in ("TCP", "UDP"):
                name_start = col_idx + 1
                break
        if name_start >= len(parts):
            continue
        name = _decode_lsof_escapes(" ".join(parts[name_start:]))
        rows.append(
            {
                "command": command,
                "pid": int(pid_raw),
                "user": parts[2],
                "name": name,
                "state": _extract_tcp_state(name),
            }
        )
    return rows


def parse_lsof_field_mode(text: str) -> list[dict[str, Any]]:
    """Parse unambiguous `lsof -F pcuTn` field-mode output into the same row schema as `parse_lsof`."""
    rows: list[dict[str, Any]] = []
    cur_pid: int | None = None
    cur_cmd = ""
    cur_user = ""
    cur_name: str | None = None
    cur_state = "OTHER"

    def _flush() -> None:
        nonlocal cur_name, cur_state
        if cur_pid is not None and cur_name is not None:
            rows.append(
                {
                    "command": cur_cmd,
                    "pid": cur_pid,
                    "user": cur_user,
                    "name": cur_name,
                    "state": cur_state,
                }
            )
        cur_name = None
        cur_state = "OTHER"

    for raw in text.splitlines():
        if not raw:
            continue
        tag, val = raw[0], raw[1:]
        if tag == "p":
            _flush()
            cur_pid = int(val) if (val.isascii() and val.isdigit()) else None
            cur_cmd = ""
            cur_user = ""
        elif tag == "c":
            cur_cmd = _decode_lsof_escapes(val)
        elif tag == "u":
            cur_user = val
        elif tag == "f":
            _flush()
        elif tag == "n":
            cur_name = _decode_lsof_escapes(val)
        elif tag == "T" and val.startswith("ST="):
            st = val[3:].upper()
            cur_state = st if st in ("ESTABLISHED", "LISTEN") else "OTHER"
    _flush()
    return rows


def parse_ps_lines(text: str) -> dict[int, str]:
    """Parse `ps -axo pid=,comm=` (or `pid=,args=`) lines into `{pid: executable_or_cmd}`."""
    out: dict[int, str] = {}
    for line in text.splitlines():
        m = re.match(r"\s*(\d+)\s+(.+)", line)
        if m and m.group(1).isascii():
            out[int(m.group(1))] = m.group(2).strip()
    return out


def collect_process_paths() -> tuple[dict[int, str], ProbeResult]:
    res = run_status([ALLOWED_READONLY_TOOLS["ps"], "-axo", "pid=,comm="])
    # Keep whatever was printed; a non-ok status is still recorded as a coverage gap.
    return parse_ps_lines(res.stdout), res


def process_paths() -> dict[int, str]:
    paths, _ = collect_process_paths()
    return paths


def _make_scored_finding(
    category: str,
    title: str,
    evidence: str,
    advice: str,
    signal_mask: int,
    benign_explanation: str = "",
    min_severity: str | None = None,
    max_severity: str | None = None,
) -> Finding:
    score = scoring.signal_risk_score(signal_mask)
    sev_code = scoring.severity(score)
    rank = {"low": 0, "medium": 1, "high": 2}
    if min_severity is not None:
        sev_code = max(sev_code, rank[min_severity])
    if max_severity is not None:
        sev_code = min(sev_code, rank[max_severity])
    return Finding(
        severity=scoring.severity_name(sev_code),
        category=category,
        title=title,
        evidence=evidence,
        advice=advice,
        score=score,
        signal_mask=signal_mask & scoring.ALL_SIGNAL_MASK,
        signals=scoring.signals_to_names(signal_mask),
        benign_explanation=benign_explanation,
    )


def _lookup_signature(
    path: str, signatures: dict[str, dict[str, Any]] | None
) -> dict[str, Any] | None:
    if not signatures or not path:
        return None
    if path in signatures:
        return signatures[path]
    n = norm_path(path)
    for k, v in signatures.items():
        if norm_path(k) == n:
            return v
    return None


def _split_process_path(raw_path: str) -> tuple[str, int]:
    """Return `(executable_path, script_signal_mask)` for one `ps` value.

    `ps comm=` prints a bare path that may contain spaces, so it is only split
    when the first token is an interpreter (the `ps args=` shape).
    """
    tokens = raw_path.split()
    if len(tokens) >= 2 and _is_interpreter_name(posixpath.basename(norm_path(tokens[0]))):
        mask, _, _ = _analyze_launch_command(tokens[0], tokens)
        return tokens[0], mask
    return raw_path, 0


def network_findings(
    rows: list[dict[str, Any]],
    process_paths: dict[int, str] | None = None,
    signatures: dict[str, dict[str, Any]] | None = None,
) -> list[Finding]:
    """Produce deduplicated (one per PID) two-signal network findings."""
    proc_paths = process_paths or {}
    grouped: dict[int, dict[str, Any]] = {}
    for r in rows:
        pid = r.get("pid")
        if not isinstance(pid, int):
            continue
        entry = grouped.setdefault(
            pid,
            {
                "command": str(r.get("command", "")),
                "user": str(r.get("user", "")),
                "endpoints": [],
                "seen_endpoints": set(),
            },
        )
        ep = str(r.get("name", ""))
        if ep not in entry["seen_endpoints"]:
            entry["seen_endpoints"].add(ep)
            entry["endpoints"].append(ep)

    out: list[Finding] = []
    for pid, info in grouped.items():
        cmd = info["command"]
        raw_path = proc_paths.get(pid, "")
        path, extra_script_mask = _split_process_path(raw_path)

        endpoints = info["endpoints"]
        conn_count = len(endpoints)
        sample_ep = endpoints[0] if endpoints else "unknown"
        count_suffix = f" (+{conn_count - 1} more)" if conn_count > 1 else ""
        cmd_lower = cmd.casefold()
        exe_base = posixpath.basename(norm_path(path)) if path else cmd_lower

        mask = scoring.SIG_NETWORK | extra_script_mask
        reasons: list[str] = []

        if extra_script_mask:
            reasons.append("script_payload")

        if path and is_unusual_path(path):
            mask |= scoring.SIG_UNUSUAL_PATH
            reasons.append("unusual_path")

        sig_info = _lookup_signature(path, signatures)
        if sig_info and sig_info.get("bad_signature"):
            mask |= scoring.SIG_BAD_SIGNATURE
            reasons.append(f"bad_signature:{sig_info.get('status', 'invalid')}")

        # Interactive shell directly holding an established/listening TCP socket
        if exe_base in INTERACTIVE_SHELLS or cmd_lower in INTERACTIVE_SHELLS:
            mask |= scoring.SIG_INLINE_DANGER
            reasons.append("shell_tcp")

        if (cmd_lower in SUSPICIOUS_NAMES or exe_base in SUSPICIOUS_NAMES) and not (
            path and is_apple_path(path)
        ):
            mask |= scoring.SIG_NAME_SUSPICIOUS
            reasons.append("suspicious_name")

        if not reasons:
            continue

        evidence = (
            f"PID {pid} cmd={cmd} path={raw_path or 'unknown'} "
            f"connections={conn_count} endpoint={sample_ep}{count_suffix}"
        )
        if "shell_tcp" in reasons:
            out.append(
                _make_scored_finding(
                    category="network",
                    title=f"Interactive shell holding network connection: {cmd}",
                    evidence=evidence,
                    advice="Verify whether this is an expected SSH/terminal session; if unexpected, isolate the host and inspect parent PID.",
                    signal_mask=mask,
                    benign_explanation="Can happen rarely with custom shell network redirects or developer debugging.",
                )
            )
        elif "unusual_path" in reasons or "script_payload" in reasons:
            out.append(
                _make_scored_finding(
                    category="network",
                    title=f"Network process running from unusual path or dangerous script: {cmd}",
                    evidence=evidence,
                    advice="Inspect code signature (`codesign -dv --verbose=4`) and origin before trusting.",
                    signal_mask=mask,
                    benign_explanation="Can occur briefly during software updates or developer tools in ~/.cache.",
                )
            )
        elif any(r.startswith("bad_signature:") for r in reasons):
            out.append(
                _make_scored_finding(
                    category="network",
                    title=f"Network process with invalid/unsigned code signature: {cmd}",
                    evidence=evidence,
                    advice="Run `codesign -dv --verbose=4` and verify the binary origin before trusting.",
                    signal_mask=mask,
                    benign_explanation="Local self-compiled developer binaries are often ad-hoc signed.",
                )
            )
        elif "suspicious_name" in reasons:
            # Two-signal invariant: name alone is NEVER high (medium if path unknown, low/medium if path known).
            out.append(
                _make_scored_finding(
                    category="network",
                    title=f"Network process with generic daemon name: {cmd}",
                    evidence=evidence,
                    advice="Confirm the binary path and code signature in Activity Monitor or with `codesign -dv`.",
                    signal_mask=mask,
                    benign_explanation="Vendor updaters and helper agents commonly use names like updaterd or helperd.",
                    min_severity="medium" if not path else None,
                    max_severity="medium",
                )
            )
    return out


def _read_regular_file_bounded(
    path: Path, max_bytes: int = MAX_PLIST_BYTES
) -> tuple[bytes | None, str]:
    """Read a regular non-symlink file safely without blocking on FIFOs or OOMing."""
    try:
        st = os.lstat(path)
    except PermissionError:
        return None, "permission_denied"
    except OSError as exc:
        return None, f"stat_error:{exc}"

    if stat.S_ISLNK(st.st_mode):
        return None, "symlink_refused"
    if not stat.S_ISREG(st.st_mode):
        return None, "not_regular_file"
    if st.st_size > max_bytes:
        return None, f"oversized:{st.st_size}"

    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except PermissionError:
        return None, "permission_denied"
    except OSError as exc:
        return None, f"open_error:{exc}"

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            return None, "not_regular_file"
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None, f"oversized:>{max_bytes}"
            chunks.append(chunk)
        return b"".join(chunks), "ok"
    except PermissionError:
        return None, "permission_denied"
    except OSError as exc:
        return None, f"read_error:{exc}"
    finally:
        os.close(fd)


def _list_plists(directory: Path) -> list[Path]:
    """List `*.plist` entries. Unlike `Path.glob`, which swallows PermissionError,
    this raises it, so an unreadable directory is never reported as empty.
    """
    with os.scandir(directory) as entries:
        names = sorted(e.name for e in entries if e.name.endswith(".plist"))
    return [directory / name for name in names]


def _kept_text_size(data: dict[str, Any]) -> int:
    """Characters of argument and environment text that a report would hold."""
    args = data.get("ProgramArguments")
    env = data.get("EnvironmentVariables")
    values = [
        *(args if isinstance(args, list) else []),
        *(env.values() if isinstance(env, dict) else []),
    ]
    return sum(len(v) for v in values if isinstance(v, str))


def collect_launch_items(
    home: str | Path | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Collect LaunchAgent/LaunchDaemon plists with hostile-input safety and coverage."""
    items: list[dict[str, Any]] = []
    coverage: list[dict[str, Any]] = []
    seen_dirs: set[str] = set()

    if home is None:
        raw_dirs = [Path(os.path.expanduser(d)) for d in PERSIST_DIRS]
    else:
        base = Path(home)
        raw_dirs = [base / "LaunchAgents", base / "LaunchDaemons"]

    for d in raw_dirs:
        key = os.path.normpath(str(d))
        if key in seen_dirs:
            continue
        seen_dirs.add(key)

        # List directly: from Python 3.14 `Path.exists()` returns False on any OSError,
        # which would report an unreadable directory as absent.
        try:
            entries = _list_plists(d)
        except FileNotFoundError:
            coverage.append({"target": str(d), "status": "skipped", "reason": "directory absent"})
            continue
        except PermissionError:
            coverage.append({"target": str(d), "status": "denied", "reason": "directory unreadable"})
            continue
        except OSError as exc:
            coverage.append({"target": str(d), "status": "error", "reason": str(exc)})
            continue

        dir_errors = 0
        for f in entries:
            raw_bytes, read_state = _read_regular_file_bounded(f)
            if read_state == "permission_denied":
                dir_errors += 1
                items.append(
                    {
                        "path": str(f),
                        "label": f.stem,
                        "program": "",
                        "args": [],
                        "working_directory": "",
                        "run_at_load": False,
                        "keep_alive": False,
                        "env_vars": {},
                        "sha256": "",
                        "permission_denied": True,
                        "parse_error": False,
                        "is_symlink": False,
                        "symlink_target": "",
                        "error_reason": "permission_denied",
                    }
                )
                continue
            if read_state != "ok" or raw_bytes is None:
                dir_errors += 1
                symlink_target = ""
                is_sym = read_state == "symlink_refused"
                if is_sym:
                    try:
                        symlink_target = os.readlink(f)[:512]
                    except OSError:
                        symlink_target = ""
                items.append(
                    {
                        "path": str(f),
                        "label": f.stem,
                        "program": "",
                        "args": [],
                        "working_directory": "",
                        "run_at_load": False,
                        "keep_alive": False,
                        "env_vars": {},
                        "sha256": "",
                        "permission_denied": False,
                        "parse_error": True,
                        "is_symlink": is_sym,
                        "symlink_target": symlink_target,
                        "error_reason": read_state,
                    }
                )
                continue

            digest = hashlib.sha256(raw_bytes).hexdigest()
            try:
                data = plistlib.loads(raw_bytes)
                if not isinstance(data, dict):
                    raise ValueError("plist root is not a dictionary")
                # A binary plist can reference one string many times, so a small
                # file can expand to gigabytes of report.
                if _kept_text_size(data) > MAX_PLIST_BYTES:
                    raise ValueError("plist strings expand past the size cap")
            except Exception as exc:
                dir_errors += 1
                items.append(
                    {
                        "path": str(f),
                        "label": f.stem,
                        "program": "",
                        "args": [],
                        "working_directory": "",
                        "run_at_load": False,
                        "keep_alive": False,
                        "env_vars": {},
                        "sha256": digest,
                        "permission_denied": False,
                        "parse_error": True,
                        "is_symlink": False,
                        "symlink_target": "",
                        "error_reason": str(exc)[:160],
                    }
                )
                continue

            raw_label = data.get("Label")
            label = raw_label if isinstance(raw_label, str) and raw_label else f.stem

            raw_program = data.get("Program")
            prog_key = raw_program if isinstance(raw_program, str) and raw_program else ""

            raw_wd = data.get("WorkingDirectory")
            working_dir = raw_wd if isinstance(raw_wd, str) else ""

            raw_prog_args = data.get("ProgramArguments")
            malformed_args = False
            arg_list: list[str] = []
            if raw_prog_args is not None:
                if isinstance(raw_prog_args, list):
                    for a in raw_prog_args:
                        if isinstance(a, str):
                            arg_list.append(a)
                        else:
                            malformed_args = True
                else:
                    malformed_args = True

            # Launchd semantics: `Program` wins over `ProgramArguments[0]` when both exist.
            program = prog_key or (arg_list[0] if arg_list else "")
            if prog_key and (not arg_list or arg_list[0] != prog_key):
                full_args = [prog_key] + arg_list
            else:
                full_args = arg_list if arg_list else ([prog_key] if prog_key else [])

            raw_env = data.get("EnvironmentVariables")
            env_vars: dict[str, str] = {}
            if isinstance(raw_env, dict):
                for ek, ev in raw_env.items():
                    if isinstance(ek, str) and isinstance(ev, str):
                        env_vars[ek] = ev

            items.append(
                {
                    "path": str(f),
                    "label": label,
                    "program": program,
                    "args": full_args,
                    "working_directory": working_dir,
                    "run_at_load": bool(data.get("RunAtLoad")),
                    "keep_alive": bool(data.get("KeepAlive")),
                    "env_vars": env_vars,
                    "sha256": digest,
                    "permission_denied": False,
                    "parse_error": malformed_args and not program,
                    "malformed_fields": malformed_args,
                    "is_symlink": False,
                    "symlink_target": "",
                }
            )

        coverage.append(
            {
                "target": str(d),
                "status": "partial" if dir_errors else "ok",
                "count": len(entries),
                "reason": f"{dir_errors} unreadable/malformed plist(s)" if dir_errors else "",
            }
        )
    return items, coverage


def launch_items(home: str | Path | None = None) -> list[dict[str, Any]]:
    items, _ = collect_launch_items(home=home)
    return items


def _peel_env_and_wrappers(args: list[str]) -> tuple[list[str], dict[str, str]]:
    """Peel `/usr/bin/env` (including `-S`, `-u`, `-C`, `-P`, `--`, and `KEY=VAL`),
    plus benign execution wrappers (`nohup`, `nice`, `caffeinate`, `arch`), returning
    `(effective_args, extracted_env_vars)`.
    """
    if not args:
        return [], {}
    extracted_env: dict[str, str] = {}
    cur = list(args)
    for _ in range(8):  # Bounded peel depth against adversarial loops
        if not cur:
            break
        base = posixpath.basename(norm_path(cur[0]))
        if base == "env":
            idx = 1
            split_tokens: list[str] | None = None
            while idx < len(cur):
                tok = cur[idx]
                if tok == "--":
                    idx += 1
                    break
                if tok in ("-i", "-0", "--ignore-environment", "--null"):
                    idx += 1
                elif tok in ("-S", "--split-string") and idx + 1 < len(cur):
                    raw_s = cur[idx + 1]
                    try:
                        split_tokens = shlex.split(raw_s)
                    except ValueError:
                        split_tokens = raw_s.split()
                    idx += 2
                    break
                elif tok.startswith("--split-string="):
                    raw_s = tok.split("=", 1)[1]
                    try:
                        split_tokens = shlex.split(raw_s)
                    except ValueError:
                        split_tokens = raw_s.split()
                    idx += 1
                    break
                elif tok in ("-u", "-C", "-P", "--unset", "--chdir") and idx + 1 < len(cur):
                    idx += 2
                elif tok.startswith(("--unset=", "--chdir=")):
                    idx += 1
                elif tok.startswith("-") and len(tok) <= 3:
                    idx += 1
                elif "=" in tok and not tok.startswith("/"):
                    ek, ev = tok.split("=", 1)
                    if ek:
                        extracted_env[ek] = ev
                    idx += 1
                else:
                    break
            tail = cur[idx:]
            if split_tokens is not None:
                cur = split_tokens + tail
            else:
                cur = tail
            continue
        if base in COMMAND_WRAPPERS:
            idx = 1
            while idx < len(cur) and cur[idx].startswith("-"):
                tok = cur[idx]
                if tok in ("-n", "-t", "-w", "-e") and idx + 1 < len(cur):
                    idx += 2
                else:
                    idx += 1
            cur = cur[idx:]
            continue
        break
    return cur, extracted_env


def _peel_env_prefix(args: list[str]) -> list[str]:
    """Backwards-compatible helper returning only the peeled argv list."""
    peeled, _ = _peel_env_and_wrappers(args)
    return peeled


def _dequote_inline_command(cmd_str: str) -> str:
    """Collapse simple shell quote-splitting evasions like `/tm'p'/evil` -> `/tmp/evil`."""
    prev = cmd_str
    for _ in range(4):
        nxt = _QUOTE_SPLIT_RE.sub(lambda m: m.group(1) if m.group(1) is not None else (m.group(2) or ""), prev)
        if nxt == prev:
            break
        prev = nxt
    return prev


def _pipes_download_into_shell(text: str) -> bool:
    """True when a download is piped into a shell or interpreter, in linear time.

    A pipe "carries" the download when the downloader is earlier on the same line,
    or when the pipeline continues from a carrying pipe without a newline or `;`.
    """
    on_line = False
    carrying = False
    for stage in text.split("|"):
        if carrying and _SHELL_STAGE_RE.match(stage):
            return True
        body = stage.lstrip()
        continues = carrying and "\n" not in body and ";" not in body
        if "\n" in stage:
            on_line = False
        on_line = on_line or bool(_DOWNLOADER_RE.search(stage.rsplit("\n", 1)[-1]))
        carrying = on_line or continues
    return False


def _line_has_pair(text: str, head: re.Pattern[str], tail: re.Pattern[str]) -> bool:
    """True when `tail` follows `head` on one line. Searching after the first
    `head` only is equivalent to `head.*tail` without its quadratic backtracking.
    """
    for line in text.split("\n"):
        first = head.search(line)
        if first and tail.search(line, first.end()):
            return True
    return False


def _analyze_inline_command(cmd_str: str) -> tuple[str, str]:
    """Classify an inline command string (e.g. `sh -c <cmd>` or cron command).

    Returns `(level, reason)` where `level` is `"high" | "medium" | "low" | "none"`.
    Benign stdout/stderr redirections (`> /tmp/x.log`) are stripped safely up to the
    next command separator (`;`, `&`, `|`, `(`, `)`) before checking temp-path targets.
    """
    if not cmd_str or not isinstance(cmd_str, str):
        return "none", ""
    # A backslash-newline is a shell line continuation, not a command boundary.
    dequoted = _dequote_inline_command(cmd_str.replace("\\\n", " "))
    if _INLINE_DYLD_RE.search(dequoted):
        return "high", "dynamic linker injection (DYLD_*) in inline command"
    if _SUBSTITUTED_DOWNLOAD_RE.search(dequoted) or _pipes_download_into_shell(dequoted):
        return "high", "download piped or substituted directly into shell/interpreter"
    if _DEV_TCP_RE.search(dequoted):
        return "high", "raw /dev/tcp or /dev/udp socket in inline command"
    if _line_has_pair(dequoted, _BASE64_WORD_RE, _BASE64_FLAG_RE):
        return "high", "base64-decoded payload in inline command"
    if (
        _MKFIFO_RE.search(dequoted)
        or _line_has_pair(dequoted, _NETCAT_RE, _NETCAT_EXEC_FLAG_RE)
        or _line_has_pair(dequoted, _PY_SOCKET_RE, _CONNECT_RE)
    ):
        return "high", "reverse-shell primitive in inline command"

    stripped = _REDIR_RE.sub(" ", dequoted)
    # Also scan quoted path strings with spaces (e.g. `"/Users/My Name/Downloads/evil"`)
    for quoted_match in re.findall(r'"([^"]+)"|\'([^\']+)\'', stripped):
        candidate = quoted_match[0] or quoted_match[1]
        if candidate and is_unusual_path(candidate):
            return "high", f"executes target from unusual path: {candidate}"
    for token in _INLINE_PATH_TOKEN_RE.findall(stripped):
        if is_unusual_path(token):
            return "high", f"executes target from unusual path: {token}"
    if _DOWNLOAD_CMD_RE.search(stripped):
        return "medium", "network downloader invoked in inline command"
    return "low", "inline interpreter command"


def _analyze_launch_command(
    program: str, args: list[str], working_directory: str = ""
) -> tuple[int, str, str]:
    """Inspect a launchd program + argv list (+ WorkingDirectory) for unusual paths,
    `env` DYLD injection, and interpreter payloads.

    Returns `(extra_signal_mask, level_hint, detail)`.
    """
    clean_args = [a for a in args if isinstance(a, str)]
    effective, inline_env = _peel_env_and_wrappers(clean_args)

    # 0. DYLD injection smuggled via `/usr/bin/env DYLD_INSERT_LIBRARIES=...`
    dyld_inline = [k for k in inline_env if k in DYLD_INJECTION_VARS and inline_env[k]]
    if dyld_inline:
        return (
            scoring.SIG_DYLD_INSERT,
            "high",
            f"env sets dynamic linker injection ({', '.join(sorted(dyld_inline))})",
        )

    if program and (not effective or effective[0] != program):
        check_targets = [program] + effective
    else:
        check_targets = effective

    # 1. Direct execution of program in an unusual path
    if program and is_unusual_path(program):
        return scoring.SIG_UNUSUAL_PATH, "high", f"program in unusual path ({program})"

    # 1b. Relative program executed with WorkingDirectory inside an unusual root
    if working_directory and is_unusual_path(working_directory):
        target_exe = effective[0] if effective else program
        if target_exe and not target_exe.startswith("/"):
            return (
                scoring.SIG_UNUSUAL_PATH,
                "high",
                f"relative executable `{target_exe}` with WorkingDirectory in unusual path ({working_directory})",
            )

    if not effective:
        return 0, "none", ""

    exe_base = posixpath.basename(norm_path(effective[0]))
    rest = effective[1:]

    # 2. Peeled interpreter / script / inline payload inspection
    if _is_interpreter_name(exe_base):
        best_level = "none"
        best_reason = ""
        level_rank = {"none": 0, "low": 1, "medium": 2, "high": 3}

        def _consider_inline(payload: str) -> tuple[int, str, str] | None:
            nonlocal best_level, best_reason
            inline_level, inline_reason = _analyze_inline_command(payload)
            if inline_level == "high":
                sig_bit = (
                    scoring.SIG_DYLD_INSERT
                    if "DYLD_*" in inline_reason
                    else scoring.SIG_INLINE_DANGER
                )
                return sig_bit, "high", inline_reason
            if level_rank[inline_level] > level_rank[best_level]:
                best_level = inline_level
                best_reason = inline_reason
            return None

        i = 0
        while i < len(rest):
            tok = rest[i]
            if (tok in ("-c", "-e", "-E", "--eval") or _COMBINED_INLINE_FLAG_RE.match(tok)) and i + 1 < len(rest):
                hit = _consider_inline(rest[i + 1])
                if hit is not None:
                    return hit
                i += 2
                continue
            if tok.startswith("--eval="):
                hit = _consider_inline(tok.split("=", 1)[1])
                if hit is not None:
                    return hit
                i += 1
                continue
            m_att = _ATTACHED_INLINE_FLAG_RE.match(tok)
            if m_att and not tok.startswith("--"):
                hit = _consider_inline(m_att.group(1))
                if hit is not None:
                    return hit
                i += 1
                continue
            if not tok.startswith("-"):
                if is_unusual_path(tok):
                    return (
                        scoring.SIG_UNUSUAL_PATH,
                        "high",
                        f"interpreter executes script from unusual path ({tok})",
                    )
                if working_directory and is_unusual_path(working_directory) and not tok.startswith("/"):
                    return (
                        scoring.SIG_UNUSUAL_PATH,
                        "high",
                        f"interpreter executes relative script `{tok}` in unusual WorkingDirectory ({working_directory})",
                    )
            i += 1

        # Fallback: check remaining args for unusual paths
        for arg in rest:
            if is_unusual_path(arg):
                return (
                    scoring.SIG_UNUSUAL_PATH,
                    "high",
                    f"interpreter references unusual path ({arg})",
                )
        if best_level != "none":
            return 0, best_level, best_reason
        return 0, "none", ""

    # 3. Non-interpreter: check peeled executable and direct path arguments
    if is_unusual_path(effective[0]):
        return scoring.SIG_UNUSUAL_PATH, "high", f"executable in unusual path ({effective[0]})"
    for arg in check_targets[1:]:
        if is_unusual_path(arg):
            return scoring.SIG_UNUSUAL_PATH, "high", f"argument points to unusual path ({arg})"
    return 0, "none", ""


def persistence_findings(
    items: list[dict[str, Any]],
    signatures: dict[str, dict[str, Any]] | None = None,
) -> list[Finding]:
    """Generate two-signal persistence findings from collected launchd items."""
    out: list[Finding] = []
    for item in items:
        path = str(item.get("path", ""))
        label = str(item.get("label", ""))
        prog = str(item.get("program", ""))
        working_dir = str(item.get("working_directory", ""))
        raw_args = item.get("args")
        args = (
            [a for a in raw_args if isinstance(a, str)]
            if isinstance(raw_args, list)
            else ([prog] if prog else [])
        )
        env_vars = item.get("env_vars") if isinstance(item.get("env_vars"), dict) else {}

        if item.get("permission_denied"):
            out.append(
                _make_scored_finding(
                    category="persistence",
                    title=f"Permission denied reading launch plist: {label}",
                    evidence=path,
                    advice="Inspect with appropriate permissions if unexpected; do not assume clean.",
                    signal_mask=scoring.SIG_PERSISTENCE,
                    benign_explanation="Root-owned system or enterprise plists with mode 0600 are unreadable to standard users.",
                )
            )
            continue

        if item.get("is_symlink"):
            target = str(item.get("symlink_target", ""))
            mask = scoring.SIG_PERSISTENCE
            if target and is_unusual_path(target):
                mask |= scoring.SIG_UNUSUAL_PATH
            out.append(
                _make_scored_finding(
                    category="persistence",
                    title=f"Symlink launch plist not followed: {label}",
                    evidence=f"{path} -> {target or 'unknown'} (symlink_refused)",
                    advice="Verify the symlink target; Homebrew services commonly symlink from /opt/homebrew/opt/.",
                    signal_mask=mask,
                    min_severity="low" if not (target and is_unusual_path(target)) else None,
                    max_severity="high" if (target and is_unusual_path(target)) else "low",
                    benign_explanation="Homebrew (`brew services`) routinely places LaunchAgent symlinks pointing into /opt/homebrew/opt/.",
                )
            )
            continue

        if item.get("parse_error"):
            reason = item.get("error_reason", "unreadable or non-dict plist")
            out.append(
                _make_scored_finding(
                    category="persistence",
                    title=f"Unreadable or malformed launch plist: {label}",
                    evidence=f"{path} ({reason})",
                    advice="Inspect manually; malformed or hostile persistence files must be explained.",
                    signal_mask=scoring.SIG_PERSISTENCE,
                    min_severity="medium",
                    max_severity="medium",
                    benign_explanation="Rarely caused by interrupted software updates or broken uninstallers.",
                )
            )
            continue

        # DYLD injection environment variables -> strong signal + persistence => HIGH
        dyld_hits = [k for k in env_vars if k in DYLD_INJECTION_VARS and env_vars[k]]
        if dyld_hits:
            mask = scoring.SIG_DYLD_INSERT | scoring.SIG_PERSISTENCE
            out.append(
                _make_scored_finding(
                    category="persistence",
                    title=f"Launch item sets dynamic linker injection ({', '.join(sorted(dyld_hits))}): {label}",
                    evidence=f"{path} -> {prog} env={sorted(dyld_hits)}",
                    advice="Verify immediately; DYLD injection in launchd persistence is a classic macOS hijacking technique.",
                    signal_mask=mask,
                    benign_explanation="Almost never used by legitimate production software; occasionally seen in local developer test harnesses.",
                )
            )
            continue

        extra_mask, level_hint, detail = _analyze_launch_command(
            prog, args, working_directory=working_dir
        )
        sig_info = _lookup_signature(prog, signatures)
        if sig_info and sig_info.get("bad_signature"):
            extra_mask |= scoring.SIG_BAD_SIGNATURE
            detail = f"{detail}; bad_signature={sig_info.get('status')}" if detail else f"bad_signature={sig_info.get('status')}"

        if extra_mask:
            mask = extra_mask | scoring.SIG_PERSISTENCE
            out.append(
                _make_scored_finding(
                    category="persistence",
                    title=f"Launch item runs suspicious/unusual payload: {label}",
                    evidence=f"{path} -> {prog} ({detail})",
                    advice="Verify you installed this item, inspect the full script/binary, and check its code signature.",
                    signal_mask=mask,
                    benign_explanation="Transient updaters or developer scripts occasionally run from temporary or cache paths.",
                )
            )
            continue

        if item.get("malformed_fields"):
            out.append(
                _make_scored_finding(
                    category="persistence",
                    title=f"Launch item contains non-string ProgramArguments fields: {label}",
                    evidence=f"{path} -> {prog}",
                    advice="Inspect the plist manually; mixed non-string ProgramArguments can indicate tampering.",
                    signal_mask=scoring.SIG_PERSISTENCE,
                    min_severity="medium",
                    max_severity="medium",
                    benign_explanation="Occasionally produced by buggy plist generators.",
                )
            )
            continue

        if level_hint == "medium":
            out.append(
                _make_scored_finding(
                    category="persistence",
                    title=f"Launch item runs inline network/script command: {label}",
                    evidence=f"{path} -> {' '.join(args)} ({detail})",
                    advice="Inspect the inline command to verify it belongs to trusted software.",
                    signal_mask=scoring.SIG_PERSISTENCE,
                    min_severity="medium",
                    max_severity="medium",
                    benign_explanation="Some health-check or updater agents run inline curl commands.",
                )
            )
            continue

        if level_hint == "low" and (item.get("run_at_load") or item.get("keep_alive")):
            out.append(
                _make_scored_finding(
                    category="persistence",
                    title=f"Launch item runs inline interpreter command: {label}",
                    evidence=f"{path} -> {' '.join(args)}",
                    advice="Confirm this scheduled inline command belongs to software you recognize.",
                    signal_mask=scoring.SIG_PERSISTENCE,
                    benign_explanation="Wrapper scripts commonly launch apps or log rotation via /bin/sh -c.",
                )
            )
            continue

        if item.get("keep_alive") and prog and not is_apple_path(prog):
            out.append(
                _make_scored_finding(
                    category="persistence",
                    title=f"KeepAlive launch item: {label}",
                    evidence=f"{path} -> {prog}",
                    advice="Confirm this background agent belongs to software you recognize.",
                    signal_mask=scoring.SIG_PERSISTENCE,
                    benign_explanation="Expected for VPNs, cloud sync, Docker, 1Password, and vendor updaters.",
                )
            )
    return out


def collect_tcc_grants(
    db_paths: list[str] | None = None,
    verify_csreq: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Read TCC.db strictly read-only (`mode=ro&immutable=1`) with URI encoding,
    symlink/regular-file guards, WAL staleness detection, and schema coverage.
    """
    grants: list[dict[str, Any]] = []
    coverage: list[dict[str, Any]] = []
    paths = db_paths or [
        os.path.expanduser("~/Library/Application Support/com.apple.TCC/TCC.db"),
        "/Library/Application Support/com.apple.TCC/TCC.db",
    ]
    for db in paths:
        try:
            st = os.lstat(db)
        except FileNotFoundError:
            coverage.append({"target": db, "status": "skipped", "reason": "TCC.db absent"})
            continue
        except PermissionError:
            coverage.append(
                {"target": db, "status": "denied", "reason": "Full Disk Access required to inspect TCC.db"}
            )
            continue
        except OSError as exc:
            coverage.append({"target": db, "status": "error", "reason": str(exc)})
            continue

        if stat.S_ISLNK(st.st_mode):
            coverage.append({"target": db, "status": "error", "reason": "symlink_refused"})
            continue
        if not stat.S_ISREG(st.st_mode):
            coverage.append({"target": db, "status": "error", "reason": "not_regular_file"})
            continue

        wal_nonempty = False
        try:
            wal_st = os.lstat(f"{db}-wal")
            if stat.S_ISREG(wal_st.st_mode) and wal_st.st_size > 0:
                wal_nonempty = True
        except OSError:
            pass

        con: sqlite3.Connection | None = None
        try:
            # Percent-encode absolute path so `#` or `?` cannot truncate or override `?mode=ro&immutable=1`.
            quoted_db = urllib.parse.quote(os.path.abspath(db), safe="/")
            con = sqlite3.connect(f"file:{quoted_db}?mode=ro&immutable=1", uri=True)
            cols = {
                row[1]
                for row in con.execute("PRAGMA table_info(access)").fetchall()
                if len(row) > 1
            }
            if not cols:
                coverage.append({"target": db, "status": "error", "reason": "missing access table"})
                continue

            has_client_type = "client_type" in cols
            has_last_mod = "last_modified" in cols
            has_csreq = "csreq" in cols
            has_indirect = "indirect_object_identifier" in cols
            if "auth_value" in cols:
                where_clause = "auth_value = 2"
                auth_col = "auth_value"
            elif "allowed" in cols:
                where_clause = "allowed = 1"
                auth_col = "allowed"
            else:
                coverage.append({"target": db, "status": "error", "reason": "unrecognized TCC schema"})
                continue

            select_cols = [
                "service",
                "client",
                auth_col,
                "client_type" if has_client_type else "0",
                "last_modified" if has_last_mod else "NULL",
                "indirect_object_identifier" if has_indirect else "''",
                "csreq" if has_csreq else "NULL",
            ]
            query = f"SELECT {', '.join(select_cols)} FROM access WHERE {where_clause}"

            seen_rows: set[tuple[str, str, int, str]] = set()
            for service, client, _auth, client_type, last_modified, indirect_obj, csreq_blob in con.execute(query):
                if service not in TCC_SERVICES:
                    continue
                svc_label = TCC_SERVICES[service]
                client_str = str(client)
                ct_int = int(client_type) if isinstance(client_type, int) else 0
                indirect_str = str(indirect_obj or "")
                dedup_key = (svc_label, client_str, ct_int, indirect_str)
                if dedup_key in seen_rows:
                    continue
                seen_rows.add(dedup_key)

                apple_verified = False
                team_id = ""
                if verify_csreq and isinstance(csreq_blob, (bytes, bytearray)) and csreq_blob:
                    apple_verified, team_id, _ = verify_tcc_csreq(bytes(csreq_blob))

                grant_row: dict[str, Any] = {
                    "service": svc_label,
                    "raw_service": service,
                    "client": client_str,
                    "client_type": ct_int,
                    "last_modified": last_modified,
                    "apple_verified": apple_verified,
                    "db": db,
                }
                if indirect_str and indirect_str != "UNUSED":
                    grant_row["indirect_object_identifier"] = indirect_str
                if team_id:
                    grant_row["team_id"] = team_id
                grants.append(grant_row)
            coverage.append(
                {
                    "target": db,
                    "status": "partial" if wal_nonempty else "ok",
                    "reason": (
                        "non-empty TCC.db-wal detected; immutable read may omit recent grants"
                        if wal_nonempty
                        else ""
                    ),
                }
            )
        except sqlite3.OperationalError as exc:
            msg = str(exc)
            status = "denied" if ("denied" in msg.casefold() or "unable to open" in msg.casefold()) else "error"
            coverage.append({"target": db, "status": status, "reason": msg[:160]})
        except Exception as exc:
            coverage.append({"target": db, "status": "error", "reason": str(exc)[:160]})
        finally:
            if con is not None:
                con.close()
    return grants, coverage


def tcc_grants(db_paths: list[str] | None = None) -> list[dict[str, Any]]:
    grants, _ = collect_tcc_grants(db_paths=db_paths)
    return grants


def tcc_findings(
    grants: list[dict[str, Any]],
    signatures: dict[str, dict[str, Any]] | None = None,
) -> list[Finding]:
    """Generate privacy findings from TCC grants without blindly trusting `com.apple.` prefixes."""
    out: list[Finding] = []
    for g in grants:
        service = str(g.get("service", ""))
        client = str(g.get("client", ""))
        db = str(g.get("db", ""))
        client_type = g.get("client_type", 0)
        apple_verified = bool(g.get("apple_verified", False))
        high_impact = service in HIGH_IMPACT_TCC_SERVICES

        # Path-type client in unusual location -> UNUSUAL_PATH + PRIVACY_GRANT => HIGH
        if (client_type == 1 or client.startswith("/")) and is_unusual_path(client):
            out.append(
                _make_scored_finding(
                    category="privacy",
                    title=f"{service} granted to binary in unusual path: {client}",
                    evidence=f"{db} client={client}",
                    advice="Revoke in System Settings > Privacy & Security unless you explicitly recognize and verified this binary.",
                    signal_mask=scoring.SIG_UNUSUAL_PATH | scoring.SIG_PRIVACY_GRANT,
                    benign_explanation="Rarely seen for local developer binaries run from temporary paths.",
                )
            )
            continue

        # Path-type client with known bad/unsigned signature -> BAD_SIGNATURE + PRIVACY_GRANT => HIGH
        sig_info = _lookup_signature(client, signatures) if (client_type == 1 or client.startswith("/")) else None
        if sig_info and sig_info.get("bad_signature"):
            out.append(
                _make_scored_finding(
                    category="privacy",
                    title=f"{service} granted to unsigned/invalidly signed binary: {client}",
                    evidence=f"{db} client={client} signature={sig_info.get('status')}",
                    advice="Verify code signature and revoke in System Settings > Privacy & Security if unexpected.",
                    signal_mask=scoring.SIG_BAD_SIGNATURE | scoring.SIG_PRIVACY_GRANT,
                    benign_explanation="Can happen for locally built developer tools granted temporary privacy access.",
                )
            )
            continue

        # Terminal Full Disk Access extends to everything run in the terminal: always surface at medium.
        if service == "Full Disk Access" and client in TERMINAL_FDA_CLIENTS:
            out.append(
                _make_scored_finding(
                    category="privacy",
                    title=f"Terminal emulator has Full Disk Access: {client}",
                    evidence=db,
                    advice="Remember any script or subprocess run from this terminal inherits Full Disk Access.",
                    signal_mask=scoring.SIG_PRIVACY_GRANT,
                    min_severity="medium",
                    max_severity="medium",
                    benign_explanation="Common on developer Macs, but increases blast radius of untrusted shell commands.",
                )
            )
            continue

        # Only suppress com.apple.* when explicitly verified via csreq `anchor apple` (not `anchor apple generic`).
        if client.startswith("com.apple."):
            if apple_verified:
                continue
            out.append(
                _make_scored_finding(
                    category="privacy",
                    title=f"Unverified com.apple.* {service} grant: {client}",
                    evidence=f"{db} (bundle ID self-declared; signature not verified)",
                    advice="Confirm this is a genuine Apple component; bundle IDs starting with com.apple. can be self-declared.",
                    signal_mask=scoring.SIG_PRIVACY_GRANT,
                    min_severity="medium" if high_impact else "low",
                    max_severity="medium" if high_impact else "low",
                    benign_explanation="Built-in Apple services appear here until csreq/codesign verification is run on macOS.",
                )
            )
            continue

        out.append(
            _make_scored_finding(
                category="privacy",
                title=f"{service} granted to {client}",
                evidence=db,
                advice="Confirm you granted this in System Settings > Privacy & Security.",
                signal_mask=scoring.SIG_PRIVACY_GRANT,
                min_severity="medium" if high_impact else "low",
                max_severity="medium" if high_impact else "low",
                benign_explanation="Normal for meeting apps (Zoom/Teams/OBS), accessibility utilities, or backup tools.",
            )
        )
    return out


def parse_cron_lines(text: str) -> list[str]:
    """Extract executable crontab schedule entries, filtering comments and env assignments."""
    entries: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if _CRON_ENV_RE.match(line):
            continue
        entries.append(line)
    return entries


def collect_cron_entries() -> tuple[list[str], ProbeResult]:
    res = run_status(
        [ALLOWED_READONLY_TOOLS["crontab"], "-l"],
        empty_stderr_markers=("no crontab for",),
    )
    if res.status != "ok":
        return [], res
    return parse_cron_lines(res.stdout), res


def cron_entries() -> list[str]:
    entries, _ = collect_cron_entries()
    return entries


def cron_findings(entries: list[str]) -> list[Finding]:
    """Score each cron entry's command payload plus an inventory summary when present."""
    if not entries:
        return []
    out: list[Finding] = []
    for entry in entries:
        # Strip leading schedule fields (`@reboot cmd` or `m h dom mon dow cmd`)
        if entry.startswith("@"):
            parts = entry.split(None, 1)
            cmd = parts[1] if len(parts) == 2 else ""
        else:
            parts = entry.split(None, 5)
            cmd = parts[5] if len(parts) == 6 else entry
        level, reason = _analyze_inline_command(cmd)
        if level == "high":
            sig_bit = (
                scoring.SIG_DYLD_INSERT
                if "DYLD_*" in reason
                else scoring.SIG_INLINE_DANGER
            )
            out.append(
                _make_scored_finding(
                    category="persistence",
                    title="High-risk cron entry detected",
                    evidence=f"{entry} ({reason})",
                    advice="Inspect your crontab (`crontab -l`) and verify the command origin immediately.",
                    signal_mask=sig_bit | scoring.SIG_PERSISTENCE,
                    benign_explanation="Legitimate cron jobs rarely pipe curl/wget into a shell or execute from /tmp.",
                )
            )
        elif level == "medium":
            out.append(
                _make_scored_finding(
                    category="persistence",
                    title="Cron entry invokes network downloader",
                    evidence=f"{entry} ({reason})",
                    advice="Verify this scheduled download belongs to software you trust.",
                    signal_mask=scoring.SIG_PERSISTENCE,
                    min_severity="medium",
                    max_severity="medium",
                    benign_explanation="Used by some monitoring pings or update checks.",
                )
            )
    out.append(
        _make_scored_finding(
            category="persistence",
            title=f"{len(entries)} scheduled cron {'entry' if len(entries) == 1 else 'entries'}",
            evidence="; ".join(entries[:5]) + (" ..." if len(entries) > 5 else ""),
            advice="Confirm each scheduled command in `crontab -l` is yours.",
            signal_mask=scoring.SIG_PERSISTENCE,
            benign_explanation="Normal for developer backups, sync scripts, or local automation.",
        )
    )
    return out


def _entity_key_from_path_or_label(path: str, label: str = "") -> str:
    n = norm_path(path)
    if n:
        m = _APP_BUNDLE_RE.search(n)
        if m:
            return m.group(1)
        return n
    return label.casefold().strip()


def correlate_entities(
    items: list[dict[str, Any]],
    rows: list[dict[str, Any]],
    proc_paths: dict[int, str],
    grants: list[dict[str, Any]],
    signatures: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Correlate launchd items, live network processes, and TCC grants into unified entities
    scored strictly through `mac_watchdog.scoring`.
    """
    entities: dict[str, dict[str, Any]] = {}

    def _slot(key: str) -> dict[str, Any]:
        return entities.setdefault(
            key,
            {
                "entity": key,
                "launch_signals": 0,
                "process_signals": 0,
                "tcc_signals": 0,
                "sources": [],
            },
        )

    for item in items:
        if item.get("parse_error") or item.get("permission_denied") or item.get("is_symlink"):
            continue
        prog = str(item.get("program", ""))
        label = str(item.get("label", ""))
        working_dir = str(item.get("working_directory", ""))
        exe_base = posixpath.basename(norm_path(prog)) if prog else ""
        # Do not collapse distinct LaunchAgents that all invoke `/bin/sh` or `python3` into one entity.
        if _is_interpreter_name(exe_base) and label:
            key = f"launchd:{label.casefold().strip()}"
        else:
            key = _entity_key_from_path_or_label(prog, label)
        if not key:
            continue
        slot = _slot(key)
        slot["launch_signals"] |= scoring.SIG_PERSISTENCE
        raw_args = item.get("args")
        extra_mask, _, _ = _analyze_launch_command(
            prog, raw_args if isinstance(raw_args, list) else [], working_directory=working_dir
        )
        slot["launch_signals"] |= extra_mask
        sig_info = _lookup_signature(prog, signatures)
        if sig_info and sig_info.get("bad_signature"):
            slot["launch_signals"] |= scoring.SIG_BAD_SIGNATURE
        env_vars = item.get("env_vars") if isinstance(item.get("env_vars"), dict) else {}
        if any(k in DYLD_INJECTION_VARS and env_vars[k] for k in env_vars):
            slot["launch_signals"] |= scoring.SIG_DYLD_INSERT
        if "launchd" not in slot["sources"]:
            slot["sources"].append("launchd")

    for r in rows:
        pid = r.get("pid")
        raw_path = proc_paths.get(pid, "") if isinstance(pid, int) else ""
        path, script_mask = _split_process_path(raw_path)
        cmd = str(r.get("command", ""))
        exe_base = posixpath.basename(norm_path(path)) if path else cmd.casefold()
        key = _entity_key_from_path_or_label(path, cmd)
        if not key:
            continue
        slot = _slot(key)
        slot["process_signals"] |= scoring.SIG_NETWORK | script_mask
        if path and is_unusual_path(path):
            slot["process_signals"] |= scoring.SIG_UNUSUAL_PATH
        if exe_base in INTERACTIVE_SHELLS or cmd.casefold() in INTERACTIVE_SHELLS:
            slot["process_signals"] |= scoring.SIG_INLINE_DANGER
        sig_info = _lookup_signature(path, signatures)
        if sig_info and sig_info.get("bad_signature"):
            slot["process_signals"] |= scoring.SIG_BAD_SIGNATURE
        if (cmd.casefold() in SUSPICIOUS_NAMES or exe_base in SUSPICIOUS_NAMES) and not (
            path and is_apple_path(path)
        ):
            slot["process_signals"] |= scoring.SIG_NAME_SUSPICIOUS
        if "network" not in slot["sources"]:
            slot["sources"].append("network")

    for g in grants:
        client = str(g.get("client", ""))
        client_type = g.get("client_type", 0)
        is_path_client = client_type == 1 or client.startswith("/")
        key = _entity_key_from_path_or_label(client if is_path_client else "", client)
        matched_key = key
        # Unambiguous `.app` match: only link a bundle ID to an `.app` entity when
        # exactly ONE `.app` entity matches its final bundle segment.
        if key not in entities and not is_path_client and "." in client:
            tail = client.rsplit(".", 1)[-1].casefold()
            matches = [existing for existing in entities if existing.endswith(f"/{tail}.app")]
            if len(matches) == 1:
                matched_key = matches[0]
        if not matched_key:
            continue
        slot = _slot(matched_key)
        slot["tcc_signals"] |= scoring.SIG_PRIVACY_GRANT
        if is_path_client and is_unusual_path(client):
            slot["tcc_signals"] |= scoring.SIG_UNUSUAL_PATH
        if is_path_client:
            sig_info = _lookup_signature(client, signatures)
            if sig_info and sig_info.get("bad_signature"):
                slot["tcc_signals"] |= scoring.SIG_BAD_SIGNATURE
        if "tcc" not in slot["sources"]:
            slot["sources"].append("tcc")

    correlated: list[dict[str, Any]] = []
    for key in sorted(entities):
        slot = entities[key]
        if len(slot["sources"]) < 2:
            continue
        combined = scoring.correlate_entity_signals(
            slot["launch_signals"], slot["process_signals"], slot["tcc_signals"]
        )
        score = scoring.signal_risk_score(combined)
        sev = scoring.severity(score)
        correlated.append(
            {
                "entity": key,
                "sources": slot["sources"],
                "signal_mask": combined,
                "signals": scoring.signals_to_names(combined),
                "score": score,
                "severity_code": sev,
                "severity": scoring.severity_name(sev),
            }
        )
    return correlated


def baseline_id(report: dict[str, Any]) -> str:
    stable = json.dumps(
        {
            "launch_items": [
                {
                    "label": x.get("label", ""),
                    "program": x.get("program", ""),
                    "args": x.get("args", []),
                    "sha256": x.get("sha256", ""),
                }
                for x in report.get("launch_items", [])
                if isinstance(x, dict)
            ],
            "tcc_grants": [
                {"service": x.get("service", ""), "client": x.get("client", "")}
                for x in report.get("tcc_grants", [])
                if isinstance(x, dict)
            ],
            "cron": report.get("cron", []),
        },
        sort_keys=True,
    )
    return hashlib.sha256(stable.encode("utf-8")).hexdigest()[:16]


def _probe_ok(report: dict[str, Any], name: str) -> bool:
    cov = report.get("coverage")
    if not isinstance(cov, dict):
        return True  # Legacy baseline without coverage field
    entry = cov.get(name)
    if entry is None:
        return True
    if isinstance(entry, str):
        return entry == "ok"
    if isinstance(entry, dict):
        return entry.get("status") == "ok"
    if isinstance(entry, list):
        return all(isinstance(x, dict) and x.get("status") in ("ok", "skipped") for x in entry)
    return False


def _location_status(report: dict[str, Any], key: str) -> dict[str, str] | None:
    """Map coverage target -> status for per-location probes; None for legacy shapes."""
    cov = report.get("coverage")
    entries = cov.get(key) if isinstance(cov, dict) else None
    if not isinstance(entries, list):
        return None
    return {str(e.get("target", "")): str(e.get("status", "")) for e in entries if isinstance(e, dict)}


def _comparison_scope(
    old: dict[str, Any], new: dict[str, Any], key: str, located: bool
) -> tuple[bool, set[str], set[str], set[str]]:
    """Decide what can be compared as `(usable, blind, no_additions, no_removals)`.

    One unreadable file or location must not switch drift detection off for the
    rest, so only the affected locations are excluded. "partial" means the
    location was listed but some entries may be missing: what is present is still
    evidence. Legacy reports without per-location coverage are all-or-nothing.
    """
    old_status = _location_status(old, key)
    new_status = _location_status(new, key)
    if old_status is None or new_status is None or not located:
        return _probe_ok(old, key) and _probe_ok(new, key), set(), set(), set()
    readable = ("ok", "partial", "skipped")
    blind = {
        target
        for statuses in (old_status, new_status)
        for target, status in statuses.items()
        if status not in readable
    }
    # A location only one report looked at (`sudo -H` changes the home directory,
    # for example) was never compared, however cleanly that report read it.
    blind |= old_status.keys() ^ new_status.keys()
    # A partial TCC read (live WAL) can omit recent grants, so absence proves nothing.
    # Launch directories list every file, so their removals stay comparable.
    unprovable = (
        {t for t, status in new_status.items() if status == "partial"} if key == "tcc" else set()
    )
    return True, blind, blind, blind | unprovable


def diff_baseline(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """Compute baseline drift across launch items (including args, env/flags & sha256),
    TCC, and cron. Coverage-aware: skips only the locations that could not be read.
    """
    skipped_comparisons: list[str] = []

    stored_bid = old.get("baseline_id")
    baseline_id_matches: bool | None = None
    if isinstance(stored_bid, str) and _HEX16_RE.match(stored_bid):
        baseline_id_matches = stored_bid == baseline_id(old)

    def _rows(report: dict[str, Any], field_name: str) -> list[dict[str, Any]]:
        raw = report.get(field_name)
        return [x for x in raw if isinstance(x, dict)] if isinstance(raw, list) else []

    new_launch: list[list[str]] = []
    changed_launch: list[dict[str, Any]] = []
    removed_launch: list[list[str]] = []

    old_items = _rows(old, "launch_items")
    new_items = _rows(new, "launch_items")
    usable, blind, no_add, no_remove = _comparison_scope(
        old, new, "launch_items", all(x.get("path") for x in old_items + new_items)
    )
    if usable:
        skipped_comparisons += [f"launch_items [{t}]" for t in sorted(blind)]

        def _index_launch(items: list[dict[str, Any]]) -> dict[tuple[str, str], dict[str, Any]]:
            return {(str(x.get("label", "")), str(x.get("path", ""))): x for x in items}

        def _where(item: dict[str, Any]) -> str:
            return posixpath.dirname(str(item.get("path", "")))

        old_idx = _index_launch(old_items)
        new_idx = _index_launch(new_items)
        for k, item in sorted(new_idx.items()):
            if k not in old_idx:
                if _where(item) not in no_add:
                    new_launch.append([item.get("label", ""), item.get("program", "")])
            elif _where(item) not in blind:
                prev = old_idx[k]
                prev_sha = prev.get("sha256", "")
                curr_sha = item.get("sha256", "")
                sha_differs = bool(prev_sha and curr_sha and prev_sha != curr_sha)
                args_differ = (prev.get("args") or []) != (item.get("args") or [])
                prog_differs = prev.get("program", "") != item.get("program", "")
                env_differs = (prev.get("env_vars") or {}) != (item.get("env_vars") or {})
                flags_differ = (
                    ("run_at_load" in prev and bool(prev.get("run_at_load")) != bool(item.get("run_at_load")))
                    or ("keep_alive" in prev and bool(prev.get("keep_alive")) != bool(item.get("keep_alive")))
                )
                if sha_differs or args_differ or prog_differs or env_differs or flags_differ:
                    changed_launch.append(
                        {
                            "label": item.get("label", ""),
                            "path": item.get("path", ""),
                            "old_program": prev.get("program", ""),
                            "new_program": item.get("program", ""),
                            "old_args": prev.get("args", []),
                            "new_args": item.get("args", []),
                            "old_sha256": prev_sha,
                            "new_sha256": curr_sha,
                        }
                    )
        for k, prev in sorted(old_idx.items()):
            if k not in new_idx and _where(prev) not in no_remove:
                removed_launch.append([prev.get("label", ""), prev.get("program", "")])
    else:
        skipped_comparisons.append("launch_items")

    new_tcc: list[list[str]] = []
    removed_tcc: list[list[str]] = []
    old_grants = _rows(old, "tcc_grants")
    new_grants = _rows(new, "tcc_grants")
    usable, blind, no_add, no_remove = _comparison_scope(
        old, new, "tcc", all(x.get("db") for x in old_grants + new_grants)
    )
    if usable:
        skipped_comparisons += [f"tcc [{t}]" for t in sorted(blind | no_remove)]

        def _key(grant: dict[str, Any]) -> tuple[str, ...]:
            # Automation grants are per target app, so a new target is a new grant.
            target = str(grant.get("indirect_object_identifier") or "")
            base = (str(grant.get("service", "")), str(grant.get("client", "")))
            return (*base, target) if target else base

        def _keys(grants: list[dict[str, Any]], excluded: set[str]) -> set[tuple[str, ...]]:
            return {_key(x) for x in grants if str(x.get("db", "")) not in excluded}

        new_tcc = [list(x) for x in sorted(_keys(new_grants, no_add) - _keys(old_grants, set()))]
        removed_tcc = [list(x) for x in sorted(_keys(old_grants, no_remove) - _keys(new_grants, set()))]
    else:
        skipped_comparisons.append("tcc")

    new_cron: list[str] = []
    removed_cron: list[str] = []
    if _probe_ok(old, "cron") and _probe_ok(new, "cron"):
        old_cron = {str(x) for x in (old.get("cron") if isinstance(old.get("cron"), list) else [])}
        curr_cron = {str(x) for x in (new.get("cron") if isinstance(new.get("cron"), list) else [])}
        new_cron = sorted(curr_cron - old_cron)
        removed_cron = sorted(old_cron - curr_cron)
    else:
        skipped_comparisons.append("cron")

    drift_count = (
        len(new_launch)
        + len(changed_launch)
        + len(removed_launch)
        + len(new_tcc)
        + len(removed_tcc)
        + len(new_cron)
        + len(removed_cron)
    )
    return {
        "new_launch_items": new_launch,
        "changed_launch_items": changed_launch,
        "removed_launch_items": removed_launch,
        "new_tcc_grants": new_tcc,
        "removed_tcc_grants": removed_tcc,
        "new_cron": new_cron,
        "removed_cron": removed_cron,
        "skipped_comparisons": skipped_comparisons,
        "baseline_id_matches": baseline_id_matches,
        "drift_count": drift_count,
    }


def _count_incomplete(coverage: Any) -> tuple[int, list[str]]:
    """List coverage gaps, failing closed: a probe that is absent or recorded in
    an unexpected shape counts as not checked.
    """
    cov = coverage if isinstance(coverage, dict) else {}
    gaps: list[str] = []
    host = cov.get("platform")
    if not isinstance(host, dict):
        gaps.append("platform: not recorded")
    elif host.get("status") != "ok":
        gaps.append(f"platform ({host.get('reason') or 'non-macOS host'})")
    for probe_key in ("ps", "lsof", "cron"):
        entry = cov.get(probe_key)
        if not isinstance(entry, dict):
            gaps.append(f"{probe_key}: not recorded")
        elif entry.get("status") != "ok":
            gaps.append(f"{probe_key}: {entry.get('status')} ({entry.get('reason', 'unknown')})")
    for group_key in ("launch_items", "tcc"):
        entries = cov.get(group_key)
        if not isinstance(entries, list) or not entries:
            gaps.append(f"{group_key}: not recorded")
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                gaps.append(f"{group_key}: malformed coverage entry")
            elif entry.get("status") not in ("ok", "skipped"):
                gaps.append(
                    f"{group_key} [{entry.get('target', '')}]: {entry.get('status')} ({entry.get('reason', '')})"
                )
    return len(gaps), gaps


def _build_report(
    coverage: dict[str, Any],
    rows: list[dict[str, Any]],
    paths: dict[int, str],
    items: list[dict[str, Any]],
    grants: list[dict[str, Any]],
    cron: list[str],
    signatures: dict[str, dict[str, Any]] | None = None,
    source_mode: str = "live",
) -> dict[str, Any]:
    incomplete_count, incomplete_gaps = _count_incomplete(coverage)
    findings = (
        network_findings(rows, paths, signatures=signatures)
        + persistence_findings(items, signatures=signatures)
        + tcc_findings(grants, signatures=signatures)
        + cron_findings(cron)
    )
    correlated = correlate_entities(items, rows, paths, grants, signatures=signatures)

    high_count = sum(1 for f in findings if f.severity == "high")
    verdict = scoring.eval_verdict_with_kernel(
        high_count=high_count,
        drift_count=0,
        incomplete_count=incomplete_count,
    )

    report: dict[str, Any] = {
        "tool": "mac-watchdog",
        "version": "0.2.0",
        "read_only": True,
        "source_mode": source_mode,
        "coverage": coverage,
        "incomplete_count": incomplete_count,
        "incomplete_gaps": incomplete_gaps,
        "connections": rows,
        "launch_items": items,
        "tcc_grants": grants,
        "cron": cron,
        "correlated_entities": correlated,
        "findings": [f.dict() for f in findings],
        "verdict": verdict,
        "known_blind_spots": KNOWN_BLIND_SPOTS,
    }
    report["baseline_id"] = baseline_id(report)
    return report


def audit(
    home: str | Path | None = None,
    tcc_db_paths: list[str] | None = None,
) -> dict[str, Any]:
    """Run all read-only defensive collectors and score findings via the verified kernel policy."""
    sys_name = platform.system()
    platform_cov = (
        {
            "status": "ok",
            "system": sys_name,
            "euid": os.geteuid() if hasattr(os, "geteuid") else None,
            "reason": "",
        }
        if sys_name == "Darwin"
        else {
            "status": "unsupported",
            "system": sys_name,
            "euid": os.geteuid() if hasattr(os, "geteuid") else None,
            "reason": f"target platform is macOS (Darwin), running on {sys_name}",
        }
    )

    lsof_res = run_status(
        [ALLOWED_READONLY_TOOLS["lsof"], "-nP", "+c", "0", "-iTCP", "-sTCP:ESTABLISHED,LISTEN"],
        allow_empty_rc1=True,
    )
    # Keep whatever was printed; a non-ok status is still recorded as a coverage gap.
    rows = parse_lsof(lsof_res.stdout)

    # Resolve paths after lsof to reduce short-lived process races.
    paths, ps_res = collect_process_paths()
    items, launch_cov = collect_launch_items(home=home)
    grants, tcc_cov = collect_tcc_grants(
        db_paths=tcc_db_paths, verify_csreq=(sys_name == "Darwin")
    )
    cron, cron_res = collect_cron_entries()

    coverage: dict[str, Any] = {
        "platform": platform_cov,
        "lsof": lsof_res.dict(),
        "ps": ps_res.dict(),
        "launch_items": launch_cov,
        "tcc": tcc_cov,
        "cron": cron_res.dict(),
    }
    return _build_report(
        coverage=coverage,
        rows=rows,
        paths=paths,
        items=items,
        grants=grants,
        cron=cron,
        source_mode="live",
    )


def _safe_bundle_file(bundle_root: Path, rel_path: str) -> Path:
    """Resolve a relative capture-bundle path without allowing traversal or symlinks."""
    if not isinstance(rel_path, str) or not rel_path or rel_path.startswith("/") or "\\" in rel_path:
        raise ValueError(f"invalid relative path in manifest: {rel_path!r}")
    parts = Path(rel_path).parts
    if any(p in ("..", "", ".") for p in parts):
        raise ValueError(f"path traversal refused in manifest: {rel_path!r}")
    cur = bundle_root
    for part in parts:
        cur = cur / part
        try:
            st = os.lstat(cur)
        except OSError as exc:
            raise ValueError(f"missing bundle entry `{rel_path}`: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"symlink refused in capture bundle: {rel_path}")
    return cur


_PROBE_FILES: dict[str, tuple[str, ...]] = {
    "lsof": ("probes/lsof_field.txt", "probes/lsof_tcp.txt"),
    "ps": ("probes/ps.txt",),
    "cron": ("probes/crontab.txt",),
    "launch_items": ("probes/launch_items.json",),
    "tcc": ("probes/tcc_grants.json",),
}


def _require_probe_files(coverage: dict[str, Any], loaded: dict[str, bytes]) -> dict[str, Any]:
    """Downgrade coverage for any probe whose evidence file is not in the bundle."""
    checked = dict(coverage)
    for key, candidates in _PROBE_FILES.items():
        if any(name in loaded for name in candidates):
            continue
        gap = {"status": "missing", "reason": "bundle has no probe file"}
        if key in ("launch_items", "tcc"):
            existing = checked.get(key)
            checked[key] = [*(existing if isinstance(existing, list) else []), {"target": "bundle", **gap}]
        else:
            checked[key] = gap
    return checked


def _load_json_probe(raw: bytes, name: str) -> Any:
    try:
        return json.loads(raw.decode("utf-8"))
    except RecursionError as exc:
        raise ValueError(f"{name} is nested too deeply") from exc


def audit_from_capture(bundle_dir: str | Path) -> dict[str, Any]:
    """Analyze an offline, privacy-redacted macOS capture bundle with ZERO live system probes.

    Validates `manifest.json` (schema version, file count/size caps, no symlinks or
    path traversal, exact SHA-256 checksums) before feeding the captured probe data
    through the exact same scoring, correlation, and kernel verdict pipeline as `audit()`.
    """
    root = Path(bundle_dir)
    try:
        root_st = os.lstat(root)
    except OSError as exc:
        raise ValueError(f"cannot stat bundle directory: {exc}") from exc
    if stat.S_ISLNK(root_st.st_mode) or not stat.S_ISDIR(root_st.st_mode):
        raise ValueError("capture bundle must be a real directory (not a symlink)")

    manifest_raw, m_state = _read_regular_file_bounded(
        root / "manifest.json", max_bytes=MAX_CAPTURE_FILE_BYTES
    )
    if m_state != "ok" or manifest_raw is None:
        raise ValueError(f"cannot read manifest.json: {m_state}")
    try:
        manifest = _load_json_probe(manifest_raw, "manifest.json")
    except ValueError as exc:
        raise ValueError(f"invalid manifest.json: {exc}") from exc
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
        raise ValueError("manifest.json must be an object with schema_version == 1")

    file_specs = manifest.get("files")
    if not isinstance(file_specs, list) or len(file_specs) > MAX_CAPTURE_FILES:
        raise ValueError("manifest.json `files` must be a bounded list")

    loaded_files: dict[str, bytes] = {}
    total_bytes = 0
    for entry in file_specs:
        if not isinstance(entry, dict):
            raise ValueError("manifest file entry must be an object")
        rel = entry.get("path")
        expected_sha = entry.get("sha256")
        if not isinstance(rel, str) or not isinstance(expected_sha, str):
            raise ValueError("manifest file entry requires string `path` and `sha256`")
        target = _safe_bundle_file(root, rel)
        raw, state = _read_regular_file_bounded(target, max_bytes=MAX_CAPTURE_FILE_BYTES)
        if state != "ok" or raw is None:
            raise ValueError(f"cannot read bundle file `{rel}`: {state}")
        total_bytes += len(raw)
        if total_bytes > MAX_CAPTURE_TOTAL_BYTES:
            raise ValueError("capture bundle exceeds total size limit")
        actual_sha = hashlib.sha256(raw).hexdigest()
        if actual_sha != expected_sha.lower():
            raise ValueError(f"SHA-256 mismatch for `{rel}`")
        loaded_files[rel] = raw

    coverage = manifest.get("coverage")
    if not isinstance(coverage, dict):
        raise ValueError("manifest.json must include a `coverage` object")

    coverage = _require_probe_files(coverage, loaded_files)

    rows: list[dict[str, Any]] = []
    if "probes/lsof_field.txt" in loaded_files:
        rows = parse_lsof_field_mode(loaded_files["probes/lsof_field.txt"].decode("utf-8", errors="replace"))
    elif "probes/lsof_tcp.txt" in loaded_files:
        rows = parse_lsof(loaded_files["probes/lsof_tcp.txt"].decode("utf-8", errors="replace"))

    paths: dict[int, str] = {}
    if "probes/ps.txt" in loaded_files:
        paths = parse_ps_lines(loaded_files["probes/ps.txt"].decode("utf-8", errors="replace"))

    cron: list[str] = []
    if "probes/crontab.txt" in loaded_files:
        cron = parse_cron_lines(loaded_files["probes/crontab.txt"].decode("utf-8", errors="replace"))

    items: list[dict[str, Any]] = []
    if "probes/launch_items.json" in loaded_files:
        parsed_items = _load_json_probe(loaded_files["probes/launch_items.json"], "launch_items.json")
        if not isinstance(parsed_items, list):
            raise ValueError("probes/launch_items.json must be a JSON array")
        items = [x for x in parsed_items if isinstance(x, dict)]

    grants: list[dict[str, Any]] = []
    if "probes/tcc_grants.json" in loaded_files:
        parsed_grants = _load_json_probe(loaded_files["probes/tcc_grants.json"], "tcc_grants.json")
        if not isinstance(parsed_grants, list):
            raise ValueError("probes/tcc_grants.json must be a JSON array")
        grants = [x for x in parsed_grants if isinstance(x, dict)]

    signatures: dict[str, dict[str, Any]] = {}
    if "probes/signatures.json" in loaded_files:
        parsed_sigs = _load_json_probe(loaded_files["probes/signatures.json"], "signatures.json")
        if not isinstance(parsed_sigs, dict):
            raise ValueError("probes/signatures.json must be a JSON object")
        for spath, sdata in parsed_sigs.items():
            if isinstance(spath, str) and isinstance(sdata, dict):
                signatures[spath] = sdata

    report = _build_report(
        coverage=coverage,
        rows=rows,
        paths=paths,
        items=items,
        grants=grants,
        cron=cron,
        signatures=signatures or None,
        source_mode="offline_capture",
    )
    report["capture_metadata"] = {
        "captured_at_utc": manifest.get("captured_at_utc", ""),
        "macos_version": manifest.get("macos_version", ""),
        "arch": manifest.get("arch", ""),
        "redacted": bool(manifest.get("redacted", True)),
    }
    return report


def markdown(report: dict[str, Any]) -> str:
    """Render an injection-safe Markdown report with prominent coverage, verdict,
    correlated entities, and baseline diff sections.
    """
    bid = sanitize_markdown(str(report.get("baseline_id", "unknown")))
    findings = report.get("findings", [])
    incomplete_gaps = report.get("incomplete_gaps")
    if incomplete_gaps is None:
        _, incomplete_gaps = _count_incomplete(report.get("coverage", {}))
    incomplete_count = len(incomplete_gaps)

    lines: list[str] = [
        f"# Mac Watchdog report\n\nBaseline `{bid}` · read-only · {len(findings)} findings\n"
    ]

    verdict = report.get("verdict")
    if isinstance(verdict, dict):
        v_name = sanitize_markdown(str(verdict.get("verdict", "unknown")))
        v_code = verdict.get("exit_code", "?")
        v_backend = sanitize_markdown(str(verdict.get("kernel_backend", "python_mirror")))
        mode = sanitize_markdown(str(report.get("source_mode", "live")))
        lines.append(
            f"Verdict: **{v_name}** (exit `{v_code}`) · mode `{mode}` · kernel `{v_backend}`\n"
        )

    if incomplete_count > 0:
        lines.append("## INCOMPLETE AUDIT — NOT CHECKED / DEGRADED PROBES\n")
        for gap in incomplete_gaps:
            lines.append(f"- **NOT CHECKED**: {sanitize_markdown(gap)}")
        lines.append("")

    diff = report.get("diff")
    if isinstance(diff, dict):
        lines.append("## Baseline Diff\n")
        if diff.get("baseline_id_matches") is False:
            lines.append(
                "- **WARNING**: stored `baseline_id` does not match baseline contents (possible manual edit or tampering)."
            )
        drift_total = diff.get("drift_count", 0)
        if drift_total == 0:
            lines.append("- No baseline drift detected in comparable probes.")
        else:
            for item in diff.get("new_launch_items", []):
                lines.append(f"- **NEW launch item**: `{sanitize_markdown(str(item))}`")
            for item in diff.get("changed_launch_items", []):
                lbl = sanitize_markdown(str(item.get("label", "")))
                lines.append(
                    f"- **CHANGED launch item**: `{lbl}` (`{sanitize_markdown(str(item.get('old_args', [])))}` -> `{sanitize_markdown(str(item.get('new_args', [])))}`)"
                )
            for item in diff.get("removed_launch_items", []):
                lines.append(f"- **REMOVED launch item**: `{sanitize_markdown(str(item))}`")
            for item in diff.get("new_tcc_grants", []):
                lines.append(f"- **NEW TCC grant**: `{sanitize_markdown(str(item))}`")
            for item in diff.get("removed_tcc_grants", []):
                lines.append(f"- **REMOVED TCC grant**: `{sanitize_markdown(str(item))}`")
            for item in diff.get("new_cron", []):
                lines.append(f"- **NEW cron**: `{sanitize_markdown(str(item))}`")
            for item in diff.get("removed_cron", []):
                lines.append(f"- **REMOVED cron**: `{sanitize_markdown(str(item))}`")
        if diff.get("skipped_comparisons"):
            lines.append(
                f"- Skipped comparisons (unreadable, or checked in only one report): `{sanitize_markdown(', '.join(diff['skipped_comparisons']))}`"
            )
        lines.append("")

    correlated = report.get("correlated_entities")
    if isinstance(correlated, list) and correlated:
        lines.append("## Correlated Entities\n")
        for ent in correlated:
            if not isinstance(ent, dict):
                continue
            sev = sanitize_markdown(str(ent.get("severity", "low")).upper())
            entity_name = sanitize_markdown(str(ent.get("entity", "")))
            sources = sanitize_markdown(", ".join(str(s) for s in ent.get("sources", [])))
            sigs = sanitize_markdown(", ".join(str(s) for s in ent.get("signals", [])))
            sc = ent.get("score", 0)
            lines.append(
                f"- **{sev}** `{entity_name}` [score={sc}] · sources: `{sources}` · signals: `{sigs}`"
            )
        lines.append("")

    if findings:
        lines.append("## Findings\n")
        for f in findings:
            sev = sanitize_markdown(str(f.get("severity", "low")).upper())
            cat = sanitize_markdown(str(f.get("category", "")))
            title = sanitize_markdown(str(f.get("title", "")))
            evidence = sanitize_markdown(str(f.get("evidence", "")))
            advice = sanitize_markdown(str(f.get("advice", "")))
            score = f.get("score")
            score_tag = f" [score={score}]" if isinstance(score, int) and score > 0 else ""
            lines.append(f"- **{sev} {cat}**{score_tag}: {title}")
            lines.append(f"  - Evidence: `{evidence}`")
            benign = f.get("benign_explanation", "")
            if benign:
                lines.append(f"  - Benign possibility: {sanitize_markdown(str(benign))}")
            lines.append(f"  - Next step: {advice}")
        lines.append("")
    elif incomplete_count > 0:
        lines.append(
            "No findings from the probes that ran, **but the audit was INCOMPLETE** (see NOT CHECKED above). Do not treat this report as clean.\n"
        )
    else:
        lines.append("No findings from enabled checks. This is not proof a Mac is clean.\n")

    blind_spots = report.get("known_blind_spots", KNOWN_BLIND_SPOTS)
    if blind_spots:
        lines.append("## Known Blind Spots\n")
        for spot in blind_spots:
            lines.append(f"- {sanitize_markdown(str(spot))}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"
