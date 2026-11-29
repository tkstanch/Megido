from .services import megido_ai
def ai_status(request):
    return {"AI_MODEL": "megido-ai:v3", "AI_ENABLED": True}
