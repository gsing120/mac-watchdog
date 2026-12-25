import argparse, json, os, stat, sys
from .core import audit, diff_baseline, incomplete_checks, markdown

MAX_BASELINE_BYTES = 16 * 1024 * 1024


def _load_baseline(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except OSError as e:
        raise ValueError(f"cannot open baseline {path!r}: {e.strerror or e}") from e
    wrapped = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"baseline {path!r} is not a regular file")
        if st.st_size > MAX_BASELINE_BYTES:
            raise ValueError(f"baseline {path!r} exceeds size limit ({MAX_BASELINE_BYTES} bytes)")
        wrapped = True
        with os.fdopen(fd, "rb") as f:
            raw_bytes = f.read(MAX_BASELINE_BYTES + 1)
        if len(raw_bytes) > MAX_BASELINE_BYTES:
            raise ValueError(f"baseline {path!r} exceeds size limit ({MAX_BASELINE_BYTES} bytes)")
        try:
            raw = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as e:
            raise ValueError(f"baseline {path!r} is not valid UTF-8: {e}") from e
    finally:
        if not wrapped:
            try:
                os.close(fd)
            except OSError:
                pass
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as e:
        raise ValueError(f"invalid baseline JSON in {path!r}: {e}") from e
    if not isinstance(data, dict):
        raise ValueError(f"baseline {path!r} must be a JSON object")
    return data


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="mac-watchdog",
        description="Read-only macOS persistence and network auditor",
    )
    p.add_argument("--json", action="store_true")
    p.add_argument("--baseline", help="previous JSON report to diff")
    a = p.parse_args(argv)
    baseline_data = None
    if a.baseline:
        try:
            baseline_data = _load_baseline(a.baseline)
        except ValueError as e:
            print(f"mac-watchdog: error: {e}", file=sys.stderr)
            return 3
    r = audit()
    if baseline_data is not None:
        r["diff"] = diff_baseline(baseline_data, r)
    print(json.dumps(r, indent=2) if a.json else markdown(r), end="" if not a.json else "\n")
    if any(f.get("severity") == "high" for f in r.get("findings", []) if isinstance(f, dict)):
        return 1
    if incomplete_checks(r):
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
