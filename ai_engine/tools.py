import subprocess, json, re
from urllib.parse import urlparse
ALLOWED = {"nmap","nuclei","nikto","gobuster","ffuf","sqlmap","whatweb","dig","whois","sslscan","hydra","wpscan"}
def _clean_target(target: str) -> str:
    t = target.strip()
    if "://" in t: t = urlparse(t).netloc
    t = t.split("/")[0].split(":")[0]
    if not re.match(r"^[A-Za-z0-9.\-]+$", t): raise ValueError(f"Invalid target: {target}")
    if t in ("localhost","127.0.0.1","::1"): raise ValueError("Refusing localhost")
    return t
def run_tool(binary: str, args: list, timeout: int = 35) -> dict:
    if binary not in ALLOWED: return {"tool": binary, "error": f"BLOCKED: {binary} not in allowlist"}
    try:
        r = subprocess.run([binary]+args, capture_output=True, text=True, timeout=timeout)
        return {"tool": binary, "rc": r.returncode, "output": (r.stdout+r.stderr)[:12000]}
    except subprocess.TimeoutExpired: return {"tool": binary, "output": f"TIMEOUT after {timeout}s - AUTO-CONTINUE to next phase"}
    except FileNotFoundError: return {"tool": binary, "error": f"NOT INSTALLED: {binary}"}
    except Exception as e: return {"tool": binary, "error": str(e)}
def nmap_scan(host: str) -> dict:
    return run_tool("nmap", ["-sV","-sC","--top-ports","100","-T4","-oN","-",_clean_target(host)], timeout=35)
def nmap_vuln(host: str) -> dict:
    return run_tool("nmap", ["-sV","--script","vuln","--top-ports","50","-T4","-oN","-",_clean_target(host)], timeout=35)
def whatweb_scan(url: str) -> dict: return run_tool("whatweb", ["--no-errors","--log-brief=-",url], timeout=60)
def gobuster_scan(url: str) -> dict: return run_tool("gobuster", ["dir","-u",url,"-w","/usr/share/wordlists/dirb/common.txt","-q","-t","20","--timeout","10s"], timeout=35)
def nuclei_scan(url: str) -> dict: return run_tool("nuclei", ["-u",url,"-jsonl","-silent","-nc","-timeout","10"], timeout=35)
def nikto_scan(url: str) -> dict: return run_tool("nikto", ["-h",url,"-timeout","10","-nointeractive"], timeout=35)
def ssl_scan(host: str) -> dict: return run_tool("sslscan", ["--no-colour",_clean_target(host)], timeout=30)
def sqlmap_poc(url: str) -> dict: return run_tool("sqlmap", ["-u",url,"--batch","--level=1","--risk=1","--threads=2","--timeout=10"], timeout=35)
def parse_nuclei_jsonl(output: str) -> list:
    f=[]
    for line in output.splitlines():
        try:
            j=json.loads(line); f.append(f"[{j.get('info',{}).get('severity','info').upper()}] {j.get('info',{}).get('name','?')} - {j.get('matched-at','')}")
        except: pass
    return f
def parse_nmap_ports(output: str) -> list:
    p=[]
    for line in output.splitlines():
        m=re.match(r"(\d+/\w+)\s+open\s+(\S+)\s*(.*)", line.strip())
        if m: p.append(f"Port {m.group(1)} OPEN {m.group(2)} {m.group(3)}".strip())
    return p
