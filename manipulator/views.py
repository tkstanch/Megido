from django.shortcuts import render
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
import json
try:
    from .manipulator_engine import manipulator
except:
    from manipulator.manipulator_engine import manipulator

def dashboard(request):
    return render(request, 'manipulator/dashboard.html')

@csrf_exempt
def api_attack(request):
    if request.method != 'POST':
        return JsonResponse({'error': 'POST only'}, status=400)
    try:
        data = json.loads(request.body)
        result = manipulator.execute_attack(
            raw_request=data.get('raw_request',''),
            attack_type=data.get('attack_type','sniper'),
            payload_lists=data.get('payload_lists',[[]]),
            options=data.get('options',{})
        )
        return JsonResponse(result)
    except Exception as e:
        import traceback
        traceback.print_exc()
        return JsonResponse({'error': str(e)}, status=500)
