from .llm_client import health
def ai_status(request):
    h = health()
    return {"AI_MODEL": h.get("model","megido-ai:v3"), "AI_ENABLED": h.get("online", False), "AI_PROVIDER": h.get("provider","ollama")}
