import pathlib, sys
sys.path.insert(0, '/app')
sys.path.insert(0, '.')
from ai_engine.ai_core import MEGIDOAI

ai = MEGIDOAI()
up = pathlib.Path("ai_engine/uploads")

# Only videos MEGIDO needs for bug bounty - skip Python, Forensics, DarkNet etc for now
KEYWORDS = ["xss", "sqli", "sql injection", "lfi", "rfi", "xxe", "csrf", "ssrf", "idor", "file inclusion", "code execution", "blind sql", "union", "parameter tamper", "cookie poison", "web application", "bug bounty", "owasp", "shodan", "burp", "nmap"]

# Skip already trained
trained = ai.custom
todo = []
for f in sorted(up.iterdir()):
    if f.suffix.lower() != ".mp4": continue
    if f.name in trained: continue
    if any(k in f.name.lower() for k in KEYWORDS):
        todo.append(f)

print(f"Found {len(todo)} relevant videos to train (out of {len(list(up.glob('*.mp4')))} mp4s)")
print("\n".join([t.name for t in todo[:20]]))

# Train in batches of 10 so you can stop anytime
for i, f in enumerate(todo[:10]):
    print(f"\n[{i+1}/10] Training {f.name}...")
    try:
        res = ai.train_from_video(str(f))
        print(res[:200])
    except Exception as e:
        print(f"Failed {f.name}: {e}")

print(f"\nDone batch. CUSTOM size now: {len(ai.custom)}")
