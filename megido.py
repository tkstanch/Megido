import sys, subprocess
from ai_engine.scope_router import get_scope_for_target
from ai_engine.memory import recall, log_attempt
from ai_engine.learn import learn_from_result

def run_and_learn(target, cmd_list, label):
    """Megido runs it, learns it by itself - you never call learn manually"""
    print(f"\n[*] {label}: {' '.join(cmd_list)}")
    r = subprocess.run(cmd_list, capture_output=True, text=True)
    print(r.stdout[:2000])
    # AUTO-LEARN - no True/False from you, it decides from output
    learn_from_result(target, label, None, r.stdout + r.stderr)
    return r

if len(sys.argv) < 3:
    print("Usage: python3 megido.py pentest <target>")
    sys.exit(1)

cmd, target = sys.argv[1], sys.argv[2]

if cmd == "pentest":
    scope, msg = get_scope_for_target(target)
    print(f"\nTarget: {target} | Scope: {msg}")
    if not scope:
        print("BLOCKED: Unknown target")
        sys.exit(1)
    recall(target)  # recall FIRST, with fixed filter
    run_and_learn(target, ["nmap", "-sV", "-sC", "-Pn", target], "nmap")
    run_and_learn(target, ["getcap", "-r", "/usr/bin"], "getcap check")
    print("\n[+] Done. Memory saved. Next run will recall these automatically.")
elif cmd == "memory":
    recall(target)
elif cmd == "lessons":
    from ai_engine.memory import get_lessons_for_target
    for l in get_lessons_for_target(target):
        print(l)
