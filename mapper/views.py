from django.shortcuts import render
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
import json
from .mapper_engine import IndustryMapper

def mapper_dashboard(request):
    return render(request, 'mapper/dashboard.html')

@csrf_exempt
def api_map_target(request):
    if request.method != 'POST':
        return JsonResponse({'error': 'POST required'}, status=400)
    try:
        data = json.loads(request.body)
        target = data.get('url') or data.get('target')
        if not target:
            return JsonResponse({'error': 'No target'}, status=400)
        if not target.startswith('http'):
            target = 'https://' + target
        mapper = IndustryMapper(target)
        results = mapper.run()
        return JsonResponse(results)
    except Exception as e:
        return JsonResponse({'error': str(e)}, status=500)

def api_map_status(request):
    return JsonResponse({'status': 'ready', 'features': ['crawler','tech-fingerprint','dangerous-js','outdated-check','sensitive-files','priority-queue']})
