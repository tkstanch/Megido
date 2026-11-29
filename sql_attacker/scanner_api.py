from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
import json
from .models import SQLInjectionTask

@csrf_exempt
def create_from_scanner(request):
    if request.method != 'POST':
        return JsonResponse({'error': 'POST only'}, status=405)
    try:
        data = json.loads(request.body) if request.body else {}
        target_url = data.get('target_url')
        param = data.get('param', 'id')
        method = data.get('method', 'GET')
        if not target_url:
            return JsonResponse({'error': 'target_url required'}, status=400)
        
        task = SQLInjectionTask.objects.create(
            target_url=target_url,
            http_method=method,
            get_params={param: "1"} if method=="GET" else None,
            post_params={param: "1"} if method=="POST" else None,
        )
        try:
            from .tasks import sql_injection_task
            sql_injection_task.delay(task.id)
        except:
            pass
        return JsonResponse({'task_id': task.id, 'url': f'/sql-attacker/tasks/{task.id}/', 'dashboard': '/sql-attacker/'})
    except Exception as e:
        return JsonResponse({'error': str(e)}, status=500)

def scanner_status(request):
    return JsonResponse({'enabled': True, 'dashboard': '/sql-attacker/', 'toggle_available': True})
