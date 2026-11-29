import os, time, subprocess

LESSONS_FILE = "LESSONS.md"

def load_lessons():
    if not os.path.exists(LESSONS_FILE):
        open(LESSONS_FILE, "w").write("# LESSONS LEARNED - DO NOT REPEAT\n1. collab-session-token is NOT a Bearer API token. Use API Token from Account > Apps & Integrations > API Access.\n2. PATCH /sheets/{id}/shares = 501 Not Implemented. Do NOT use it.\n3. 501 = wrong endpoint, not vuln. 401/403 = not vuln. Only 200 + victim data = vuln.\n")
    print(open(LESSONS_FILE).read())

def save_lesson(t):
    open(LESSONS_FILE, "a").write(f"\n- {t}\n")
    print(f"[LEARNED] {t}")

load_lessons()
target = input("\nEnter Target IP / Domain: ").strip()
print("\n1 = HackTheBox Lab\n2 = Real Target (Bug Bounty)\n3 = Cancel")
choice = input("Choose 1 / 2 / 3: ").strip()

if choice == "1":
    mode = "HTB"
    if input(f"Confirm this is your active HTB machine {target}? (yes/no): ").strip().lower() != "yes":
        print("Cancelled."); exit()
    print(f"[MODE] HTB LAB - {target} - Max 3 attempts, 1 req/sec")
elif choice == "2":
    mode = "REAL"
    prog = input("Bug Bounty Program Name: ").strip()
    if input(f"Do you have written authorization to test {target} under {prog}? (yes/no): ").strip().lower() != "yes":
        print("STOPPED - No authorization."); exit()
    print(f"[AUTHORIZED] {prog} - {target} - SAFE_POC_ONLY")
else:
    print("Cancelled."); exit()

print(f"\n[STEP 1] nmap {target}...")
r = subprocess.run(["nmap", "-sV", "-sC", "-T4", target], capture_output=True, text=True, timeout=120)
print(r.stdout[:2000])

for attempt in range(1, 4):
    print(f"\n--- Attempt {attempt}/3 ---")
    tech = input("Technique to try (or 'stop'): ").strip()
    if tech.lower() == "stop": break
    out = input(f"Paste output of '{tech}' (or 'fail'): ").strip()
    if "fail" in out.lower() or out == "":
        save_lesson(f"FAILED: {tech} on {target} - DO NOT REPEAT, try different technique")
        print("[MEGIDO] Learned. Next try will be DIFFERENT.")
    else:
        save_lesson(f"SUCCESS: {tech} on {target} - {out[:200]}")
        print("[MEGIDO] Success logged. Stopping.")
        break
    time.sleep(1)
print("\n[DONE] Check LESSONS.md - Megido remembers this next time, IP not hardcoded.")
