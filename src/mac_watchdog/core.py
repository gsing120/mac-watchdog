"""Read-only defensive macOS persistence/network auditor. No deletion, no kill, no upload."""
from __future__ import annotations
import hashlib, json, os, plistlib, re, sqlite3, subprocess
from dataclasses import dataclass, asdict
from pathlib import Path

APPLE_PREFIXES=("/System/","/usr/libexec/","/usr/sbin/","/sbin/")
SUSPICIOUS_NAMES={"updaterd","helperd","agentd","syshelper","macupdate"}
PERSIST_DIRS=["~/Library/LaunchAgents","/Library/LaunchAgents","/Library/LaunchDaemons"]
TCC_SERVICES={"kTCCServiceSystemPolicyAllFiles":"Full Disk Access","kTCCServiceScreenCapture":"Screen Recording","kTCCServiceAccessibility":"Accessibility","kTCCServiceMicrophone":"Microphone","kTCCServiceCamera":"Camera"}

@dataclass
class Finding:
    severity:str; category:str; title:str; evidence:str; advice:str
    def dict(self): return asdict(self)

def run(cmd, timeout=15):
    try:
        p=subprocess.run(cmd,capture_output=True,text=True,timeout=timeout)
        return p.stdout
    except Exception: return ""

def parse_lsof(text):
    rows=[]
    for line in text.splitlines()[1:]:
        p=line.split()
        if len(p)>=9 and p[1].isdigit():
            rows.append({"command":p[0],"pid":int(p[1]),"user":p[2],"name":" ".join(p[8:])})
    return rows

def network_findings(rows, process_paths=None):
    process_paths=process_paths or {}; out=[]; seen=set()
    for r in rows:
        key=(r["command"],r["pid"],r["name"])
        if key in seen: continue
        seen.add(key)
        path=process_paths.get(r["pid"],"")
        if r["command"].lower() in SUSPICIOUS_NAMES and not path.startswith(APPLE_PREFIXES):
            out.append(Finding("high","network",f"Unexplained persistent-looking process {r['command']}",f"PID {r['pid']} {r['name']} path={path or 'unknown'}","Verify in Activity Monitor; if unrecognized, disconnect and investigate from a clean device."))
        elif path and ("/tmp/" in path or "/Users/Shared/" in path or "/.cache/" in path):
            out.append(Finding("high","network",f"Network process running from unusual path {r['command']}",f"PID {r['pid']} {path} -> {r['name']}","Verify signature and origin before trusting it."))
    return out

def process_paths():
    out={}
    for line in run(["ps","-axo","pid=,comm="]).splitlines():
        m=re.match(r"\s*(\d+)\s+(.+)",line)
        if m: out[int(m.group(1))]=m.group(2).strip()
    return out

def launch_items(home=None):
    items=[]
    for d in PERSIST_DIRS:
        p=Path(os.path.expanduser(d)) if home is None else Path(home)/Path(d).name
        if not p.exists(): continue
        for f in sorted(p.glob("*.plist")):
            try:
                data=plistlib.loads(f.read_bytes());
                if not isinstance(data,dict): raise ValueError("plist root not dict")
            except Exception:
                items.append({"path":str(f),"label":f.stem,"program":"","args":[],"parse_error":True}); continue
            args=([data["Program"]] if data.get("Program") else [])+(data.get("ProgramArguments") or [])
            items.append({"path":str(f),"label":data.get("Label",f.stem),"program":args[0] if args else "","args":args,"run_at_load":bool(data.get("RunAtLoad")),"keep_alive":bool(data.get("KeepAlive"))})
    return items

def persistence_findings(items):
    out=[]
    for i in items:
        prog=i.get("program","")
        if i.get("parse_error"):
            out.append(Finding("medium","persistence","Unreadable launch plist",i["path"],"Inspect manually; malformed persistence is worth explaining."))
        elif any(any(x in a for x in ["/tmp/","/Users/Shared/","/.cache/","/Downloads/"]) for a in i.get("args",[prog])):
            out.append(Finding("high","persistence",f"Launch item runs from unusual path: {i['label']}",f"{i['path']} -> {prog}","Verify you installed it; check code signature."))
        elif i.get("keep_alive") and prog and not prog.startswith(APPLE_PREFIXES):
            out.append(Finding("low","persistence",f"KeepAlive launch item: {i['label']}",f"{i['path']} -> {prog}","Confirm this is software you recognize."))
    return out

def tcc_grants(db_paths=None):
    grants=[]
    paths=db_paths or [os.path.expanduser("~/Library/Application Support/com.apple.TCC/TCC.db"),"/Library/Application Support/com.apple.TCC/TCC.db"]
    for db in paths:
        if not Path(db).exists(): continue
        try:
            con=sqlite3.connect(f"file:{db}?mode=ro&immutable=1",uri=True)
            for service,client,auth in con.execute("SELECT service,client,auth_value FROM access WHERE auth_value=2"):
                if service in TCC_SERVICES: grants.append({"service":TCC_SERVICES[service],"client":client,"db":db})
            con.close()
        except Exception: pass
    return grants

def tcc_findings(grants):
    return [Finding("medium","privacy",f"{g['service']} granted to {g['client']}",g["db"],"Confirm you granted this in System Settings > Privacy & Security.") for g in grants if not g["client"].startswith("com.apple.")]

def cron_entries():
    txt=run(["crontab","-l"]); return [l for l in txt.splitlines() if l.strip() and not l.startswith("#")]

def baseline_id(report):
    stable=json.dumps({k:report[k] for k in ("launch_items","tcc_grants","cron")},sort_keys=True)
    return hashlib.sha256(stable.encode()).hexdigest()[:16]

def audit():
    paths=process_paths(); rows=parse_lsof(run(["lsof","-nP","-iTCP","-sTCP:ESTABLISHED"]))
    items=launch_items(); grants=tcc_grants(); cron=cron_entries()
    findings=network_findings(rows,paths)+persistence_findings(items)+tcc_findings(grants)
    if cron: findings.append(Finding("low","persistence",f"{len(cron)} cron entries","crontab -l","Confirm each scheduled command is yours."))
    report={"tool":"mac-watchdog","read_only":True,"connections":rows,"launch_items":items,"tcc_grants":grants,"cron":cron,"findings":[f.dict() for f in findings]}
    report["baseline_id"]=baseline_id(report); return report

def diff_baseline(old,new):
    def keys(r,k,fields): return {tuple(str(x.get(f,"")) for f in fields) for x in r.get(k,[])}
    return {"new_launch_items":sorted(keys(new,"launch_items",["label","program"])-keys(old,"launch_items",["label","program"])),
            "new_tcc_grants":sorted(keys(new,"tcc_grants",["service","client"])-keys(old,"tcc_grants",["service","client"]))}

def markdown(report):
    lines=[f"# Mac Watchdog report\n\nBaseline `{report['baseline_id']}` · read-only · {len(report['findings'])} findings\n"]
    if report.get("diff"): lines.append(f"Diff vs baseline: `{report['diff']}`\n")
    for f in report["findings"]: lines.append(f"- **{f['severity'].upper()} {f['category']}**: {f['title']}\n  - Evidence: `{f['evidence']}`\n  - {f['advice']}")
    if not report["findings"]: lines.append("No findings from enabled checks. This is not proof a Mac is clean.")
    return "\n".join(lines)+"\n"
