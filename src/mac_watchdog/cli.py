import argparse,json,sys
from .core import audit,markdown,diff_baseline
def main(argv=None):
    p=argparse.ArgumentParser(prog="mac-watchdog",description="Read-only macOS persistence and network auditor")
    p.add_argument("--json",action="store_true"); p.add_argument("--baseline",help="previous JSON report to diff")
    a=p.parse_args(argv); r=audit()
    if a.baseline:
        with open(a.baseline) as f: r["diff"]=diff_baseline(json.load(f),r)
    print(json.dumps(r,indent=2) if a.json else markdown(r),end="" if not a.json else "\n")
    return 2 if any(f["severity"]=="high" for f in r["findings"]) else 0
if __name__=="__main__": sys.exit(main())
