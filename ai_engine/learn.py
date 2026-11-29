# Auto-learning - Megido learns from output by itself, no hardcoded ifs
import re
from ai_engine.memory import add_lesson, log_attempt

# Pattern library - Megido scans output for these by itself
PATTERNS = [
    (r"cap_setuid", "cap_setuid python",
     "If python has cap_setuid, run: python3 -c 'import os; os.setuid(0); os.system(\"/bin/bash\")' -> root",
     "privesc", "python3 -c 'import os; os.setuid(0); os.system(\"/bin/bash\")'"),
    (r"uid=0\(root\)", "got root",
     "Got root - save how you got here, this chain works",
     "privesc", ""),
    (r"530.*Login|530 Login incorrect", "ftp 530",
     "Anonymous FTP failed with 530 - do NOT retry anonymous, try web / creds from leak",
     "vsftpd", ""),
    (r"curl.*000|Failed to connect|Connection refused", "curl 000",
     "curl 000 = no connection - check ping + tun0 + HTB status first, do NOT brute force",
     "connectivity", "ping -c1 TARGET; ip a show tun0"),
    (r"Destination Host Unreachable", "host unreachable",
     "tun0 UP + Host Unreachable = machine expired/reset. Respawn, get NEW IP",
     "connectivity", ""),
    (r"404.*download|traversal.*404", "traversal blocked",
     "Traversal blocked 404 - do NOT keep trying ../, pivot to other vector",
     "web", ""),
    (r"0 packets", "0 packets pcap",
     "0 packets = no traffic during capture window. Generate traffic IN PARALLEL or pivot",
     "capture", ""),
    (r"user\.txt|root\.txt|[a-f0-9]{32}", "flag found",
     "Flag format found - save it, this path leads to flags",
     "flags", ""),
    (r"password|passwd|creds.*:", "creds leaked",
     "Creds leaked in output - try them on SSH / FTP / web login immediately",
     "creds", ""),
    (r"SUID|/usr/bin.*suid|find.*-perm.*4000", "suid binary",
     "SUID binary found - check GTFOBins for that binary",
     "privesc", "find / -perm -4000 2>/dev/null"),
    (r"sudo.*NOPASSWD|\(ALL\) NOPASSWD", "sudo nopasswd",
     "sudo NOPASSWD found - run that binary with sudo, check GTFOBins",
     "privesc", "sudo -l"),
]

def learn_from_result(target=None, action=None, success=None, output="", technique=None, confidence=None, **kwargs):
    # views.py calls with technique=, old code calls with action= - support both
    if technique is not None and action is None:
        action = technique
    if action is None and "technique" in kwargs:
        action = kwargs["technique"]
    if target is None and "target" in kwargs:
        target = kwargs["target"]
    if action is None:
        action = ""
    if target is None:
        target = ""
    if output is None:
        output = ""

    # 1. Megido decides success itself if you don't tell it
    if success is None:
        if "uid=0(root)" in output or "root.txt" in output or "user.txt" in output:
            success = True
        elif "permission denied" in output.lower() or "404" in output or "530" in output:
            success = False
        else:
            success = True if output else False

    log_attempt(target, action, output[:500], success)

    # BRIDGE: also teach ai_core memory, otherwise ask() never sees this lesson
    try:
        from ai_engine.ai_core import ai_engine as _core
        _core.learn(f"[LESSON {target} | {action}] {output[:1500]} success={success}")
    except Exception as _e:
        pass

    # 2. Scan output for ANY known pattern - no manual ifs
    learned = []
    combined = f"{action} {output}".lower()
    for regex, pattern, lesson, applies_to, next_action in PATTERNS:
        if re.search(regex, combined, re.IGNORECASE):
            add_lesson(pattern, lesson, applies_to, next_action=next_action, confidence=confidence if confidence is not None else (0.9 if success else 0.6))
            learned.append(pattern)

    return f"Logged + auto-learned: {learned}" if learned else "Logged, no new pattern"

def learn_from_session(target, session_text):
    # Feed a whole terminal session, Megido splits it itself
    for line in session_text.splitlines():
        if line.strip():
            learn_from_result(target, line.strip(), None, line)
    return "Session learned"
