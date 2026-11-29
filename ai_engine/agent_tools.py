import subprocess, json, socket, re
def run_cmd(cmd, timeout=120):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return (r.stdout + r.stderr)[:8000]
    except FileNotFoundError:
        return f"TOOL MISSING: {cmd[0]} not in container"
    except Exception as e:
        return f"ERROR {cmd}: {e}"
def megido_auto_pentest(target):
    try:
        from .auto_pentest import run_auto_pentest
        res = run_auto_pentest(target)
        return f"=== MEGIDO auto_pentest (YOUR tool) ===\n{json.dumps(res, indent=2)[:6000]}"
    except Exception as e:
        return f"Megido auto_pentest error: {e}"
def megido_full_pentest(target):
    try:
        from .pentest import full_pentest
        return f"=== MEGIDO full_pentest 6 phases (YOUR tool) ===\n{full_pentest(target, allow_exploit=False)[:6000]}"
    except Exception as e:
        return f"Megido full_pentest error: {e}"
def tool_nmap(target):
    return f"=== NMAP ===\n{run_cmd(['nmap','-sV','-sC','-T4','--top-ports','1000', target], 120)}"
def tool_nuclei(target):
    url = target if target.startswith('http') else f"http://{target}"
    return f"=== NUCLEI ===\n{run_cmd(['nuclei','-u', url, '-silent'], 120)}"
def tool_nikto(target):
    url = target if target.startswith('http') else f"http://{target}"
    return f"=== NIKTO ===\n{run_cmd(['nikto','-h', url], 120)}"
def tool_gobuster(target):
    url = target if target.startswith('http') else f"http://{target}"
    return f"=== GOBUSTER ===\n{run_cmd(['gobuster','dir','-u', url, '-w','/usr/share/wordlists/dirb/common.txt','-q'], 120)}"
def tool_whatweb(target):
    url = target if target.startswith('http') else f"http://{target}"
    return f"=== WHATWEB ===\n{run_cmd(['whatweb', url], 60)}"
def run_all_tools(target, use_megido=True):
    out = [f"🧠 AGENT ORCHESTRATOR - Target: {target}"]
    if use_megido:
        out.append(megido_auto_pentest(target))
        out.append(megido_full_pentest(target))
    out.append(tool_nmap(target))
    nmap_txt = out[-1]
    is_web = any(p in nmap_txt for p in ["80/tcp open","443/tcp open","8080","8000"]) or "http" in target
    if is_web:
        out.append(tool_whatweb(target)); out.append(tool_gobuster(target)); out.append(tool_nuclei(target)); out.append(tool_nikto(target))
    else:
        out.append("Web tools skipped - no web port open. Agent focused on network services.")
    combined = "\n".join(out)
    ports = re.findall(r"(\d+)/tcp\s+open\s+(\S+)", combined)
    out.append(f"\n=== AGENT COMBINED NEXT STEP ===\nOpen: {ports}")
    return "\n".join(out)
