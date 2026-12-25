"""Read-only defensive macOS persistence/network auditor. No deletion, no kill, no upload."""
from __future__ import annotations
import contextlib, hashlib, json, os, plistlib, posixpath, re, sqlite3, stat, subprocess, urllib.parse
from dataclasses import dataclass, asdict
from pathlib import Path

APPLE_PREFIXES=("/System/","/usr/libexec/","/usr/sbin/","/sbin/")
_APPLE_PREFIXES_NORM=tuple(p.casefold() for p in APPLE_PREFIXES)
SUSPICIOUS_NAMES={"updaterd","helperd","agentd","syshelper","macupdate"}
SHELL_NAMES={"sh","bash","zsh","dash","ksh","tcsh","csh"}
INTERPRETER_NAMES=SHELL_NAMES|{"osascript","python","python3","perl","ruby","node","env"}
DANGEROUS_ENV_KEYS={"DYLD_INSERT_LIBRARIES","DYLD_FRAMEWORK_PATH","DYLD_LIBRARY_PATH","LD_PRELOAD"}
HIGH_RISK_APPLE_TCC_CLIENTS={"com.apple.Terminal","com.apple.ScriptEditor2"}
PERSIST_DIRS=["~/Library/LaunchAgents","/Library/LaunchAgents","/Library/LaunchDaemons"]
TCC_SERVICES={
    "kTCCServiceSystemPolicyAllFiles":"Full Disk Access",
    "kTCCServiceScreenCapture":"Screen Recording",
    "kTCCServiceAccessibility":"Accessibility",
    "kTCCServiceMicrophone":"Microphone",
    "kTCCServiceCamera":"Camera",
    "kTCCServiceListenEvent":"Input Monitoring",
    "kTCCServicePostEvent":"Synthetic Input (PostEvent)",
    "kTCCServiceAppleEvents":"Automation (AppleEvents)",
    "kTCCServiceEndpointSecurityClient":"Endpoint Security",
    "kTCCServiceSystemPolicyDesktopFolder":"Desktop Folder",
    "kTCCServiceSystemPolicyDocumentsFolder":"Documents Folder",
    "kTCCServiceSystemPolicyDownloadsFolder":"Downloads Folder",
}

PS_BIN="/bin/ps"
LSOF_BIN="/usr/sbin/lsof"
CRONTAB_BIN="/usr/bin/crontab"
SAFE_ENV={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","LC_ALL":"C"}
MAX_PLIST_BYTES=1_048_576
DEFAULT_BLIND_SPOTS=(
    "com.apple.* TCC clients are not signature-verified (csreq not decoded).",
    "LISTEN/UDP sockets, Login Items, config profiles, and system extensions are not collected.",
    "Without root/Full Disk Access, other users' sockets, root-only plists, and TCC.db may be unreadable.",
)

_VAR_FOLDERS_TMP_RE=re.compile(r"^/var/folders/[^/]+/[^/]+/t(?:/|$)")
_USER_CACHE_RE=re.compile(r"^/(?:users|home)/[^/]+/\.cache(?:/|$)")
_USER_DOWNLOADS_RE=re.compile(r"^/(?:users|home)/[^/]+/downloads(?:/|$)")
_CRON_ENV_RE=re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\s*=")
_REVERSE_DEV_RE=re.compile(r"/dev/(?:tcp|udp)/",re.IGNORECASE)
_PIPE_EXEC_RE=re.compile(
    r"(?:\b(?:curl|wget|fetch)\b[^|\n]*\|[^|\n]*\b(?:sh|bash|zsh|dash|ksh|python3?|perl|ruby)\b)"
    r"|(?:\bbase64\b[^|\n]*(?:-d|-D|--decode)\b[^|\n]*\|[^|\n]*\b(?:sh|bash|zsh|dash|ksh|python3?|perl|ruby)\b)",
    re.IGNORECASE,
)
_REDIR_RE=re.compile(r"(?:\d*>>?|\&>>?)\s*(?:\"[^\"]*\"|'[^']*'|\S+)")
_OSASCRIPT_SHELL_RE=re.compile(r"\bdo\s+shell\s+script\b",re.IGNORECASE)
_NET_FETCH_RE=re.compile(r"\b(?:curl|wget|fetch)\b",re.IGNORECASE)
_CONTROL_OR_BIDI_RE=re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff`]")

@dataclass
class Finding:
    severity:str; category:str; title:str; evidence:str; advice:str
    def dict(self): return asdict(self)

def normalize_path(path):
    if not isinstance(path,str) or not path: return ""
    p=posixpath.normpath(path)
    p=re.sub(r"^/+","/",p)
    for target in ("/tmp","/var","/etc"):
        pref="/private"+target
        if p==pref or p.startswith(pref+"/"):
            p=p[len("/private"):]; break
    return p.casefold()

def is_apple_path(path):
    n=normalize_path(path)
    return bool(n) and n.startswith(_APPLE_PREFIXES_NORM)

def is_unusual_path(path, include_downloads=False):
    n=normalize_path(path)
    if not n: return False
    if n.startswith(("/tmp/","/var/tmp/","/users/shared/","/dev/shm/")): return True
    if _VAR_FOLDERS_TMP_RE.match(n): return True
    if _USER_CACHE_RE.match(n): return True
    if include_downloads and (_USER_DOWNLOADS_RE.match(n) or n.startswith("/downloads/")): return True
    return False

def _md_safe(value):
    s=str(value)
    return _CONTROL_OR_BIDI_RE.sub(lambda m:f"\\u{ord(m.group(0)):04x}",s)

def run_status(cmd, timeout=15, empty_ok_rc=None, empty_ok_stderr_substr=None):
    try:
        p=subprocess.run(
            cmd,capture_output=True,text=True,encoding="utf-8",errors="replace",
            stdin=subprocess.DEVNULL,timeout=timeout,env=SAFE_ENV,check=False,
        )
    except FileNotFoundError:
        return "unavailable","",f"not found: {cmd[0]}"
    except PermissionError:
        return "unreadable","",f"permission denied: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return "timeout","",f"timed out after {timeout}s"
    except OSError as e:
        return "failed","",f"{type(e).__name__}: {e}"
    except Exception as e:
        return "failed","",f"{type(e).__name__}: {e}"
    out=getattr(p,"stdout","") or ""
    err=getattr(p,"stderr","") or ""
    rc=getattr(p,"returncode",0)
    if rc==0:
        return "ok",out,""
    if empty_ok_rc is not None and rc==empty_ok_rc:
        if empty_ok_stderr_substr:
            if empty_ok_stderr_substr.lower() in err.lower():
                return "ok","",""
        elif not out.strip() and not err.strip():
            return "ok","",""
    detail=err.strip()[:200] or f"exit {rc}"
    return "failed",out,f"exit {rc}: {detail}" if err.strip() else f"exit {rc}"

def run(cmd, timeout=15):
    _,out,_=run_status(cmd,timeout=timeout)
    return out

def parse_lsof(text):
    rows=[]
    if not isinstance(text,str): return rows
    for line in text.splitlines():
        p=line.split()
        if len(p)>=9 and p[1].isascii() and p[1].isdigit():
            cmd=p[0].replace("\\x20"," ")
            rows.append({"command":cmd,"pid":int(p[1]),"user":p[2],"name":" ".join(p[8:])})
    return rows

def network_findings(rows, process_paths=None):
    process_paths=process_paths or {}; out=[]; grouped={}
    for r in rows:
        if not isinstance(r,dict): continue
        pid=r.get("pid"); cmd=r.get("command",""); name=r.get("name","")
        if not isinstance(pid,int) or not isinstance(cmd,str) or not isinstance(name,str): continue
        key=(pid,cmd)
        entry=grouped.setdefault(key,{"names":[],"seen":set()})
        if name not in entry["seen"]:
            entry["seen"].add(name); entry["names"].append(name)
    for (pid,cmd),info in grouped.items():
        path=process_paths.get(pid,"")
        if not isinstance(path,str): path=""
        names=info["names"]
        conn_desc=names[0] if len(names)==1 else f"{names[0]} (+{len(names)-1} more, {len(names)} unique)"
        cmd_l=cmd.lower()
        base_l=posixpath.basename(normalize_path(path)) if path else ""
        if path and is_unusual_path(path):
            out.append(Finding("high","network",f"Network process running from unusual path {cmd}",f"PID {pid} {path} -> {conn_desc}","Verify signature and origin before trusting it."))
        elif cmd_l in SUSPICIOUS_NAMES and not is_apple_path(path):
            out.append(Finding("medium","network",f"Unexplained persistent-looking process {cmd}",f"PID {pid} {conn_desc} path={path or 'unknown'}","Verify in Activity Monitor and code signature; name alone is not proof of malice."))
        elif cmd_l in SHELL_NAMES or base_l in SHELL_NAMES:
            out.append(Finding("medium","network",f"Shell process holding established TCP socket: {cmd}",f"PID {pid} {path or 'unknown'} -> {conn_desc}","Confirm this is an expected remote session; shells rarely hold direct TCP sockets."))
    return out

def process_paths_with_status():
    status,txt,reason=run_status([PS_BIN,"-axo","pid=,comm="])
    out={}
    for line in txt.splitlines():
        m=re.match(r"\s*(\d+)\s+(.+)",line,re.ASCII)
        if m: out[int(m.group(1))]=m.group(2).strip()
    return out,{"status":status,"reason":reason}

def process_paths():
    out,_=process_paths_with_status()
    return out

def _read_regular_file_safe(path, max_bytes=MAX_PLIST_BYTES):
    try:
        fd=os.open(str(path),os.O_RDONLY|os.O_NONBLOCK)
    except PermissionError:
        return None,"permission_denied"
    except OSError as e:
        return None,f"os_error:{e.errno}"
    wrapped=False
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None,"non_regular_file"
        if st.st_size>max_bytes:
            return None,"too_large"
        wrapped=True
        with os.fdopen(fd,"rb") as fh:
            raw=fh.read(max_bytes+1)
        if len(raw)>max_bytes:
            return None,"too_large"
        return raw,None
    except PermissionError:
        return None,"permission_denied"
    except OSError as e:
        return None,f"os_error:{e.errno}"
    finally:
        if not wrapped:
            try: os.close(fd)
            except OSError: pass

def launch_items_with_status(home=None):
    items=[]; coverage={}; seen_dirs=set()
    for d in PERSIST_DIRS:
        p=Path(os.path.expanduser(d)) if home is None else Path(home)/Path(d).name
        try:
            key_dir=str(p.resolve())
        except OSError:
            key_dir=str(p)
        if key_dir in seen_dirs: continue
        seen_dirs.add(key_dir)
        cov_key=f"launchd:{p}"
        try:
            if not p.exists():
                coverage[cov_key]={"status":"skipped","reason":"not present"}; continue
            if not p.is_dir():
                coverage[cov_key]={"status":"failed","reason":"not a directory"}; continue
            entries=sorted(
                (e for e in p.iterdir() if e.name.lower().endswith(".plist")),
                key=lambda e:e.name.casefold(),
            )
        except PermissionError:
            coverage[cov_key]={"status":"unreadable","reason":"permission denied"}; continue
        except OSError as e:
            coverage[cov_key]={"status":"failed","reason":f"{type(e).__name__}: {e}"}; continue
        unreadable_count=0; parse_error_count=0
        for f in entries:
            raw,read_err=_read_regular_file_safe(f,MAX_PLIST_BYTES)
            if read_err is not None:
                if read_err=="permission_denied":
                    unreadable_count+=1
                    items.append({"path":str(f),"label":f.stem,"program":"","args":[],"unreadable":True,"parse_error":False,"error":read_err})
                else:
                    parse_error_count+=1
                    items.append({"path":str(f),"label":f.stem,"program":"","args":[],"parse_error":True,"error":read_err})
                continue
            plist_sha=hashlib.sha256(raw).hexdigest()
            try:
                data=plistlib.loads(raw)
                if not isinstance(data,dict): raise ValueError("plist root not dict")
            except Exception:
                parse_error_count+=1
                items.append({"path":str(f),"label":f.stem,"program":"","args":[],"parse_error":True,"error":"invalid_plist","plist_sha256":plist_sha})
                continue
            malformed=False
            raw_label=data.get("Label")
            if raw_label is None: label=f.stem
            elif isinstance(raw_label,str): label=raw_label
            else: label=f.stem; malformed=True
            raw_prog=data.get("Program")
            prog_key=""
            if raw_prog is not None:
                if isinstance(raw_prog,str): prog_key=raw_prog
                else: malformed=True
            raw_args=data.get("ProgramArguments")
            prog_args=[]
            if raw_args is not None:
                if isinstance(raw_args,list):
                    for a in raw_args:
                        if isinstance(a,str): prog_args.append(a)
                        else: malformed=True
                else:
                    malformed=True
            if prog_key:
                args=list(prog_args) if (prog_args and prog_args[0]==prog_key) else [prog_key]+prog_args
                program=prog_key
            else:
                args=prog_args
                program=args[0] if args else ""
            item={
                "path":str(f),
                "label":label,
                "program":program,
                "args":args,
                "run_at_load":bool(data.get("RunAtLoad")),
                "keep_alive":bool(data.get("KeepAlive")),
                "plist_sha256":plist_sha,
            }
            if malformed:
                parse_error_count+=1
                item["parse_error"]=True
                item["error"]="invalid_field_type"
            env_raw=data.get("EnvironmentVariables")
            if isinstance(env_raw,dict):
                env_inject={k:v for k,v in env_raw.items() if isinstance(k,str) and k in DANGEROUS_ENV_KEYS and isinstance(v,str)}
                if env_inject: item["env_inject"]=env_inject
            items.append(item)
        if unreadable_count or parse_error_count:
            parts=[]
            if unreadable_count: parts.append(f"{unreadable_count} unreadable")
            if parse_error_count: parts.append(f"{parse_error_count} malformed")
            coverage[cov_key]={"status":"partial","reason":", ".join(parts)}
        else:
            coverage[cov_key]={"status":"ok","reason":""}
    return items,coverage

def launch_items(home=None):
    items,_=launch_items_with_status(home=home)
    return items

def _inspect_inline_command(cmd):
    if not isinstance(cmd,str) or not cmd.strip(): return None,""
    if _REVERSE_DEV_RE.search(cmd):
        return "high","reverse-shell device redirection (/dev/tcp or /dev/udp)"
    if _PIPE_EXEC_RE.search(cmd):
        return "high","download/decode piped directly to interpreter"
    cleaned=_REDIR_RE.sub(" ",cmd)
    for tok in re.split(r"[\s;&|()<>'\"`]+",cleaned):
        if tok.startswith("/") and is_unusual_path(tok,include_downloads=True):
            return "high",f"inline command references unusual path {tok}"
    if _OSASCRIPT_SHELL_RE.search(cmd):
        return "medium","inline osascript shell execution"
    if _NET_FETCH_RE.search(cmd):
        return "medium","inline network fetch in scheduled command"
    return None,""

def persistence_findings(items):
    out=[]
    for i in items:
        if not isinstance(i,dict): continue
        prog=i.get("program","") if isinstance(i.get("program"),str) else ""
        label=i.get("label","") if isinstance(i.get("label"),str) else ""
        path=i.get("path","") if isinstance(i.get("path"),str) else ""
        raw_args=i.get("args")
        args=[a for a in raw_args if isinstance(a,str)] if isinstance(raw_args,list) else ([prog] if prog else [])
        env_inject=i.get("env_inject") if isinstance(i.get("env_inject"),dict) else {}
        if i.get("error")=="permission_denied" or i.get("unreadable"):
            out.append(Finding("low","persistence","Unreadable launch plist (permission denied)",path,"Inspect with appropriate privileges if unrecognized; root-only daemons are often unreadable by standard users."))
            continue
        if i.get("parse_error"):
            reason=f" ({i['error']})" if i.get("error") else ""
            out.append(Finding("medium","persistence","Unreadable launch plist",f"{path}{reason}","Inspect manually; malformed persistence is worth explaining."))
            if i.get("error")!="invalid_field_type":
                continue
        if env_inject:
            keys=", ".join(sorted(env_inject.keys()))
            out.append(Finding("high","persistence",f"Launch item injects loader environment variable: {label}",f"{path} -> {keys}={env_inject}","Verify you installed this; DYLD/LD preload injection can hijack legitimate binaries."))
            continue
        all_targets=args if args else ([prog] if prog else [])
        unusual_target=next((a for a in all_targets if is_unusual_path(a,include_downloads=True)),None)
        if unusual_target:
            out.append(Finding("high","persistence",f"Launch item runs from unusual path: {label}",f"{path} -> {unusual_target}","Verify you installed it; check code signature."))
            continue
        base_l=posixpath.basename(normalize_path(prog)) if prog else ""
        inline_sev=None; inline_why=""
        if base_l in INTERPRETER_NAMES or any(re.fullmatch(r"-[A-Za-z]*[ce]",a) for a in args):
            for idx,a in enumerate(args):
                if re.fullmatch(r"-[A-Za-z]*[ce]",a) and idx+1<len(args):
                    sev,why=_inspect_inline_command(args[idx+1])
                else:
                    continue
                if sev=="high":
                    inline_sev,inline_why=sev,why; break
                if sev=="medium" and inline_sev is None:
                    inline_sev,inline_why=sev,why
        if inline_sev:
            out.append(Finding(inline_sev,"persistence",f"Launch item runs suspicious inline command: {label}",f"{path} -> {inline_why}","Review the full command and verify you installed it."))
        elif i.get("keep_alive") and prog and not is_apple_path(prog):
            out.append(Finding("low","persistence",f"KeepAlive launch item: {label}",f"{path} -> {prog}","Confirm this is software you recognize."))
    return out

def tcc_grants_with_status(db_paths=None):
    grants=[]; coverage={}
    paths=db_paths or [os.path.expanduser("~/Library/Application Support/com.apple.TCC/TCC.db"),"/Library/Application Support/com.apple.TCC/TCC.db"]
    for db in paths:
        db_str=str(db); cov_key=f"tcc:{db_str}"
        try:
            st=os.stat(db_str)
            if not stat.S_ISREG(st.st_mode):
                coverage[cov_key]={"status":"failed","reason":"not a regular file"}; continue
        except FileNotFoundError:
            coverage[cov_key]={"status":"skipped","reason":"not present"}; continue
        except PermissionError:
            coverage[cov_key]={"status":"unreadable","reason":"permission denied (Full Disk Access required)"}; continue
        except OSError as e:
            coverage[cov_key]={"status":"failed","reason":f"{type(e).__name__}: {e}"}; continue
        wal_nonempty=False
        try:
            wal_st=os.stat(f"{db_str}-wal")
            wal_nonempty=stat.S_ISREG(wal_st.st_mode) and wal_st.st_size>0
        except OSError:
            pass
        encoded=urllib.parse.quote(os.path.abspath(db_str),safe="/")
        uri=f"file:{encoded}?mode=ro&immutable=1"
        try:
            with contextlib.closing(sqlite3.connect(uri,uri=True,timeout=2.0)) as con:
                try:
                    rows=con.execute("SELECT service,client,auth_value FROM access WHERE auth_value=2").fetchall()
                except sqlite3.OperationalError as e:
                    if "no such column" in str(e).lower():
                        rows=con.execute("SELECT service,client,allowed FROM access WHERE allowed=1").fetchall()
                    else:
                        raise
                for service,client,_ in rows:
                    if service in TCC_SERVICES:
                        client_str=client.decode("utf-8","replace") if isinstance(client,(bytes,bytearray)) else str(client)
                        grants.append({"service":TCC_SERVICES[service],"client":client_str,"db":db_str})
            if wal_nonempty:
                coverage[cov_key]={"status":"partial","reason":"non-empty WAL file present; immutable read may miss recent grants"}
            else:
                coverage[cov_key]={"status":"ok","reason":""}
        except PermissionError:
            coverage[cov_key]={"status":"unreadable","reason":"permission denied"}
        except (sqlite3.Error,OSError) as e:
            coverage[cov_key]={"status":"failed","reason":f"{type(e).__name__}: {e}"}
    return grants,coverage

def tcc_grants(db_paths=None):
    grants,_=tcc_grants_with_status(db_paths=db_paths)
    return grants

def tcc_findings(grants):
    out=[]
    for g in grants:
        if not isinstance(g,dict): continue
        client=g.get("client",""); service=g.get("service",""); db=g.get("db","")
        if not isinstance(client,str) or not isinstance(service,str): continue
        if client.startswith("/") and is_unusual_path(client,include_downloads=True):
            out.append(Finding("high","privacy",f"{service} granted to unusual path {client}",str(db),"Verify origin immediately; privacy grants to temp/shared paths are high risk."))
        elif client in HIGH_RISK_APPLE_TCC_CLIENTS:
            out.append(Finding("medium","privacy",f"{service} granted to interactive host {client}",str(db),"Grants to Terminal/Script Editor extend to commands run inside them; confirm this is intentional."))
        elif client.startswith("com.apple.") and "/" not in client and ".." not in client:
            continue
        else:
            out.append(Finding("medium","privacy",f"{service} granted to {client}",str(db),"Confirm you granted this in System Settings > Privacy & Security."))
    return out

def cron_entries_with_status():
    status,txt,reason=run_status([CRONTAB_BIN,"-l"],empty_ok_rc=1,empty_ok_stderr_substr="no crontab")
    entries=[]
    for line in txt.splitlines():
        s=line.strip()
        if not s or s.startswith("#") or _CRON_ENV_RE.match(s): continue
        entries.append(s)
    return entries,{"status":status,"reason":reason}

def cron_entries():
    entries,_=cron_entries_with_status()
    return entries

def _cron_command_body(entry):
    if entry.startswith("@"):
        parts=entry.split(None,1)
        return parts[1] if len(parts)>1 else ""
    parts=entry.split(None,5)
    return parts[5] if len(parts)>=6 else entry

def cron_findings(entries):
    out=[]
    if not entries: return out
    for entry in entries:
        if not isinstance(entry,str): continue
        cmd=_cron_command_body(entry)
        sev,why=_inspect_inline_command(cmd)
        if sev:
            out.append(Finding(sev,"persistence","Suspicious cron entry",f"{entry[:200]} ({why})","Confirm this scheduled command is yours and safe."))
    preview="; ".join(e[:80] for e in entries[:3])
    suffix=f" (+{len(entries)-3} more)" if len(entries)>3 else ""
    out.append(Finding("low","persistence",f"{len(entries)} cron entries",f"{preview}{suffix}","Confirm each scheduled command is yours."))
    return out

def baseline_id(report):
    stable=json.dumps({k:report.get(k,[]) for k in ("launch_items","tcc_grants","cron")},sort_keys=True,default=str)
    return hashlib.sha256(stable.encode()).hexdigest()[:16]

def audit():
    # Snapshot lsof before ps to reduce the race window for newly spawned processes.
    lsof_status,lsof_txt,lsof_reason=run_status([LSOF_BIN,"+c","0","-nP","-iTCP","-sTCP:ESTABLISHED"],empty_ok_rc=1)
    rows=parse_lsof(lsof_txt)
    paths,ps_cov=process_paths_with_status()
    items,launch_cov=launch_items_with_status()
    grants,tcc_cov=tcc_grants_with_status()
    cron,cron_cov=cron_entries_with_status()
    coverage={"lsof":{"status":lsof_status,"reason":lsof_reason},"ps":ps_cov,"crontab":cron_cov}
    coverage.update(launch_cov)
    coverage.update(tcc_cov)
    findings=network_findings(rows,paths)+persistence_findings(items)+tcc_findings(grants)+cron_findings(cron)
    report={
        "tool":"mac-watchdog",
        "read_only":True,
        "coverage":coverage,
        "notes":list(DEFAULT_BLIND_SPOTS),
        "connections":rows,
        "launch_items":items,
        "tcc_grants":grants,
        "cron":cron,
        "findings":[f.dict() for f in findings],
    }
    report["baseline_id"]=baseline_id(report)
    return report

def _probe_ok(report, prefix):
    cov=report.get("coverage")
    if not isinstance(cov,dict) or not cov: return True
    matched=[v for k,v in cov.items() if k==prefix or k.startswith(prefix+":")]
    if not matched: return True
    return all(isinstance(v,dict) and v.get("status") in ("ok","skipped") for v in matched)

def _launch_key(item):
    label=str(item.get("label",""))
    program=str(item.get("program",""))
    raw_args=item.get("args")
    args=[str(a) for a in raw_args] if isinstance(raw_args,list) else []
    return (label,program,json.dumps(args))

def _tcc_key(grant):
    return (str(grant.get("service","")),str(grant.get("client","")))

def diff_baseline(old,new):
    if not isinstance(old,dict) or not isinstance(new,dict):
        raise ValueError("baseline and report must be JSON objects")
    skipped=[]
    def safe_list(r,k):
        val=r.get(k,[])
        return val if isinstance(val,list) else []
    diff={
        "new_launch_items":[],
        "removed_launch_items":[],
        "changed_launch_items":[],
        "new_tcc_grants":[],
        "removed_tcc_grants":[],
        "new_cron":[],
        "removed_cron":[],
    }
    if _probe_ok(old,"launchd") and _probe_ok(new,"launchd"):
        old_items=[x for x in safe_list(old,"launch_items") if isinstance(x,dict)]
        new_items=[x for x in safe_list(new,"launch_items") if isinstance(x,dict)]
        old_keys={_launch_key(x) for x in old_items}
        new_keys={_launch_key(x) for x in new_items}
        diff["new_launch_items"]=sorted(new_keys-old_keys)
        diff["removed_launch_items"]=sorted(old_keys-new_keys)
        old_sha={(str(x.get("label","")),str(x.get("program",""))):x["plist_sha256"] for x in old_items if isinstance(x.get("plist_sha256"),str)}
        new_sha={(str(x.get("label","")),str(x.get("program",""))):x["plist_sha256"] for x in new_items if isinstance(x.get("plist_sha256"),str)}
        diff["changed_launch_items"]=sorted(k for k in (old_sha.keys()&new_sha.keys()) if old_sha[k]!=new_sha[k])
    else:
        skipped.append("launchd")
    if _probe_ok(old,"tcc") and _probe_ok(new,"tcc"):
        old_tcc={_tcc_key(x) for x in safe_list(old,"tcc_grants") if isinstance(x,dict)}
        new_tcc={_tcc_key(x) for x in safe_list(new,"tcc_grants") if isinstance(x,dict)}
        diff["new_tcc_grants"]=sorted(new_tcc-old_tcc)
        diff["removed_tcc_grants"]=sorted(old_tcc-new_tcc)
    else:
        skipped.append("tcc")
    if _probe_ok(old,"crontab") and _probe_ok(new,"crontab"):
        old_cron={str(x) for x in safe_list(old,"cron")}
        new_cron={str(x) for x in safe_list(new,"cron")}
        diff["new_cron"]=sorted(new_cron-old_cron)
        diff["removed_cron"]=sorted(old_cron-new_cron)
    else:
        skipped.append("crontab")
    if skipped: diff["skipped_diff_probes"]=skipped
    return diff

def incomplete_checks(report):
    cov=report.get("coverage")
    if not isinstance(cov,dict): return {}
    return {
        k:v for k,v in cov.items()
        if isinstance(v,dict) and v.get("status") not in ("ok","skipped")
    }

def markdown(report):
    bid=_md_safe(report.get("baseline_id","unknown"))
    findings=report.get("findings") if isinstance(report.get("findings"),list) else []
    lines=[f"# Mac Watchdog report\n\nBaseline `{bid}` · read-only · {len(findings)} findings\n"]
    gaps=incomplete_checks(report)
    if gaps:
        lines.append("**INCOMPLETE**: One or more checks did not complete cleanly; blind spots remain.")
        for check,info in sorted(gaps.items()):
            lines.append(f"- NOT CHECKED: `{_md_safe(check)}` ({_md_safe(info.get('status','unknown'))}: {_md_safe(info.get('reason',''))})")
        lines.append("")
    diff=report.get("diff")
    if isinstance(diff,dict) and any(bool(v) for v in diff.values()):
        non_empty={k:v for k,v in diff.items() if v}
        lines.append(f"Diff vs baseline: `{_md_safe(json.dumps(non_empty,sort_keys=True))}`\n")
    for f in findings:
        if not isinstance(f,dict): continue
        sev=_md_safe(str(f.get("severity","")).upper())
        cat=_md_safe(f.get("category",""))
        title=_md_safe(f.get("title",""))
        ev=_md_safe(f.get("evidence",""))
        adv=_md_safe(f.get("advice",""))
        lines.append(f"- **{sev} {cat}**: {title}\n  - Evidence: `{ev}`\n  - {adv}")
    if not findings:
        if gaps:
            lines.append("No findings from completed checks. INCOMPLETE checks remain blind spots; this is not proof a Mac is clean.")
        else:
            lines.append("No findings from enabled checks. This is not proof a Mac is clean.")
    notes=report.get("notes")
    if isinstance(notes,list) and notes:
        lines.append("\nBlind spots:")
        for n in notes:
            lines.append(f"- {_md_safe(n)}")
    return "\n".join(lines)+"\n"
