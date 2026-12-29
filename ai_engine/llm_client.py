import os, json, urllib.request

def get_config():
    return {
        "provider": os.getenv("MEGIDO_AI_PROVIDER", "ollama"),
        "model": os.getenv("MEGIDO_AI_MODEL", "megido-ai:v3"),
        # In Docker, localhost = container. host.docker.internal = your PC
        "base_url": os.getenv("MEGIDO_AI_BASE_URL", "http://host.docker.internal:11434"),
        "api_key": os.getenv("MEGIDO_AI_API_KEY", ""),
        "timeout": int(os.getenv("MEGIDO_AI_TIMEOUT", "120")),
    }

def health():
    c = get_config()
    if c["provider"] == "ollama":
        try:
            with urllib.request.urlopen(c["base_url"] + "/api/tags", timeout=5) as r:
                data = json.loads(r.read())
                names = [m.get("name","") for m in data.get("models",[])]
                return {"online": c["model"] in names, "provider": "ollama", "model": c["model"], "models": names}
        except Exception as e:
            return {"online": False, "provider": "ollama", "model": c["model"], "error": str(e)}
    return {"online": False, "configured": bool(c["api_key"]), "provider": c["provider"], "model": c["model"], "error": "not probed"}

def chat(prompt, system="You are MEGIDO PENTEST AGENT. You DO pentesting. Give exact commands.", config=None):
    c = config or get_config()
    if c["provider"] == "ollama":
        payload = json.dumps({"model": c["model"], "prompt": f"{system}\n\n{prompt}", "stream": False}).encode()
        req = urllib.request.Request(c["base_url"] + "/api/generate", data=payload, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=c["timeout"]) as r:
            return json.loads(r.read()).get("response","").strip()
    if c["provider"] == "openai":
        payload = json.dumps({"model": c["model"], "messages": [{"role":"system","content":system},{"role":"user","content":prompt}]}).encode()
        req = urllib.request.Request(c.get("base_url","https://api.openai.com/v1").rstrip("/") + "/chat/completions", data=payload, headers={"Content-Type":"application/json","Authorization":f"Bearer {c['api_key']}"})
        with urllib.request.urlopen(req, timeout=c["timeout"]) as r:
            return json.loads(r.read())["choices"][0]["message"]["content"]
    raise ValueError(f"Unknown provider {c['provider']}")
