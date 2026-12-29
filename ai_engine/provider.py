import os
from .llm_client import chat as _chat, get_config

def config_for_user(user):
    """Return (config_dict, error). Superuser -> local trained model by default."""
    if user is not None and getattr(user, 'is_authenticated', False):
        s = getattr(user, 'ai_settings', None)
        if s is not None:
            if s.provider == 'local':
                if not user.is_superuser:
                    return None, 'Local Megido model is owner-only. Choose your own provider in AI settings.'
                c = get_config(); c.update(provider='ollama', model=s.model or c['model']); return c, None
            if s.provider == 'ollama':
                if not s.base_url or not s.model:
                    return None, 'Set your Ollama base_url and model in AI settings.'
                return {'provider':'ollama','model':s.model,'base_url':s.base_url.rstrip('/'),'api_key':'','timeout':120}, None
            if not s.api_key or not s.model:
                return None, 'Set your API key and model in AI settings.'
            return {'provider':'openai','model':s.model,'base_url':(s.base_url or 'https://api.openai.com/v1').rstrip('/'),'api_key':s.api_key,'timeout':120}, None
        if user.is_superuser:
            return get_config(), None
        return None, 'No AI provider configured. Open AI settings and add your own provider/key.'
    return None, 'Login required to use AI chat.'

def ask_llm(user, prompt, system=None):
    c, err = config_for_user(user)
    if err:
        return None, err
    try:
        return _chat(prompt, system=system or 'You are MEGIDO, a pentest copilot. Be direct, technical, concise. Use [TYPE][POC][FIX] where relevant.', config=c), None
    except Exception as e:
        return None, f'AI provider error ({c["provider"]}/{c["model"]}): {e}'
