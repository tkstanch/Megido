import json, pathlib, datetime
MEM_FILE = pathlib.Path("ai_engine/memory.jsonl")
LESSONS_FILE = pathlib.Path("ai_engine/lessons.json")
def _now(): return datetime.datetime.now().isoformat()

def log_attempt(target, action, result, success, notes=""):
    entry = {"time": _now(), "target": target, "action": action, "result": result, "success": success, "notes": notes}
    MEM_FILE.parent.mkdir(parents=True, exist_ok=True)
    with MEM_FILE.open("a") as f: f.write(json.dumps(entry)+"\n")
    return entry

def add_lesson(pattern, lesson, applies_to="all", next_action="", confidence=0.8):
    lessons = json.loads(LESSONS_FILE.read_text()) if LESSONS_FILE.exists() else []
    # DEDUP + BOOST: if already knows it, increase confidence instead of duplicating
    for l in lessons:
        if l["pattern"] == pattern:
            l["confidence"] = min(1.0, l.get("confidence", 0.5) + 0.1)
            l["seen_count"] = l.get("seen_count", 1) + 1
            l["last_seen"] = _now()
            LESSONS_FILE.write_text(json.dumps(lessons, indent=2))
            return f"Boosted {pattern} to {l['confidence']}"
    lessons.append({"time": _now(), "pattern": pattern, "lesson": lesson, "applies_to": applies_to, "next_action": next_action, "confidence": confidence, "seen_count": 1, "last_seen": _now()})
    LESSONS_FILE.write_text(json.dumps(lessons, indent=2))
    print(f"[Megido LEARNED] {pattern}: {lesson}")
    return lesson

def get_lessons_for_target(target, service=""):
    if not LESSONS_FILE.exists(): return []
    lessons = json.loads(LESSONS_FILE.read_text())
    hist_text = MEM_FILE.read_text().lower() if MEM_FILE.exists() else ""
    out = []
    for l in lessons:
        pat = l["pattern"].lower()
        # FIX: match ANY word in pattern, not whole phrase
        pat_words = pat.split()
        matched = (
            l["applies_to"] == "all"
            or pat in hist_text
            or pat in service.lower()
            or l["applies_to"] in hist_text
            or any(w in hist_text for w in pat_words if len(w) > 3)
            or l.get("confidence", 0) >= 0.9  # high-confidence lessons always show
        )
        if matched:
            out.append(l)
    # Sort by confidence - best lessons first
    return sorted(out, key=lambda x: x.get("confidence", 0), reverse=True)

def get_history(target=""):
    if not MEM_FILE.exists(): return []
    out = []
    for line in MEM_FILE.read_text().splitlines():
        try:
            e = json.loads(line)
            if not target or target in e["target"]: out.append(e)
        except: pass
    return out

def recall(target):
    print(f"\n=== MEGIDO MEMORY for {target} ===")
    hist = get_history(target)
    for h in hist[-10:]:
        print(f"[{h['time'][:19]}] {h['action']} -> {'✅' if h['success'] else '❌'} {h['result'][:120]}")
    lessons = get_lessons_for_target(target)
    print("\n=== LESSONS LEARNED (best first) ===")
    for l in lessons:
        print(f"- [{l['pattern']} | conf {l.get('confidence',0):.1f}] {l['lesson']}")
        if l.get("next_action"): print(f"  -> Try: {l['next_action']}")
    if not lessons: print("No lessons yet.")
