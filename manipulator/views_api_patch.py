# Add this to your manipulator/views.py
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
import json
from .manipulator_engine import manipulator

@csrf_exempt
def api_attack(request):
    if request.method != 'POST':
        return JsonResponse({'error': 'POST only'}, status=400)
    try:
        data = json.loads(request.body)
        result = manipulator.execute_attack(
            raw_request=data.get('raw_request',''),
            attack_type=data.get('attack_type','sniper'),
            payload_lists=data.get('payload_lists', [[]]),
            options=data.get('options', {})
        )
        return JsonResponse(result)
    except Exception as e:
        return JsonResponse({'error': str(e)}, status=500)
