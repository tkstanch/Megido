from django import template
from ai_engine.services import megido_ai
register = template.Library()

@register.simple_tag
def ai_analyze(question, vuln_type="general"):
    try:
        return megido_ai.ask('global', question, vuln_type)
    except Exception as e:
        return f"AI offline: {e}"
