from django.shortcuts import render
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
import json
INTERCEPT_ENABLED=False
INTERCEPT_QUEUE=[]

def interceptor_dashboard(request):
    return render(request, "interceptor/dashboard.html", {"enabled": INTERCEPT_ENABLED, "queue_len": len(INTERCEPT_QUEUE)})

@csrf_exempt
def api_toggle(request):
    global INTERCEPT_ENABLED
    if request.method=="POST":
        try:
            data=json.loads(request.body)
            INTERCEPT_ENABLED=data.get("on", not INTERCEPT_ENABLED)
        except:
            INTERCEPT_ENABLED=not INTERCEPT_ENABLED
    return JsonResponse({"enabled": INTERCEPT_ENABLED})

@csrf_exempt
def api_queue(request):
    global INTERCEPT_QUEUE
    if request.method=="POST":
        try:
            data=json.loads(request.body)
            if data:
                INTERCEPT_QUEUE.append(data)
                if len(INTERCEPT_QUEUE)>30:
                    INTERCEPT_QUEUE=INTERCEPT_QUEUE[-30:]
        except Exception as e:
            return JsonResponse({"error": str(e)}, status=400)
    return JsonResponse({"queue": INTERCEPT_QUEUE, "enabled": INTERCEPT_ENABLED, "count": len(INTERCEPT_QUEUE)})

@csrf_exempt
def api_forward(request):
    global INTERCEPT_QUEUE
    if INTERCEPT_QUEUE:
        INTERCEPT_QUEUE.pop(0)
    return JsonResponse({"ok": True, "remaining": len(INTERCEPT_QUEUE)})

@csrf_exempt
def api_drop(request):
    global INTERCEPT_QUEUE
    if INTERCEPT_QUEUE:
        INTERCEPT_QUEUE.pop(0)
    return JsonResponse({"ok": True})
