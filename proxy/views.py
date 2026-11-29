from django.shortcuts import render, get_object_or_404
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from .models import ProxyRequest, ProxyResponse
import json

def proxy_dashboard(request):
    count = ProxyRequest.objects.count()
    return render(request, "proxy/dashboard.html", {"proxy_status": "Running", "total_requests": count})

def proxy_list_api(request):
    reqs = ProxyRequest.objects.order_by("-timestamp")[:200]
    data=[]
    for r in reqs:
        resp = getattr(r, "response", None)
        data.append({
            "id": r.id,
            "method": getattr(r, "method", "GET"),
            "url": getattr(r, "url", ""),
            "host": getattr(r, "host", ""),
            "status_code": resp.status_code if resp else 200,
            "length": len(resp.body) if resp and resp.body else 0,
            "timestamp": r.timestamp.isoformat() if r.timestamp else "",
        })
    return JsonResponse({"requests": data, "status": "Running", "total": ProxyRequest.objects.count()})

@csrf_exempt
def proxy_log_api(request):
    if request.method=="POST":
        try:
            body=json.loads(request.body)
            req = ProxyRequest.objects.create(
                url=body.get("url","http://example.com"),
                method=body.get("method","GET"),
                headers=body.get("request_headers", body.get("headers","")),
                body=body.get("request_body", body.get("body","")),
                host=body.get("host","example.com"),
                port=body.get("port",80),
            )
            if body.get("status_code"):
                ProxyResponse.objects.create(
                    request=req,
                    status_code=body.get("status_code",200),
                    headers=body.get("response_headers",""),
                    body=body.get("response_body","")[:20000],
                    response_time=100,
                )
            return JsonResponse({"ok":True, "id": req.id})
        except Exception as e:
            import traceback; traceback.print_exc()
            return JsonResponse({"error":str(e)}, status=400)
    return JsonResponse({"error":"POST only"})

def proxy_detail_api(request, pk):
    r=get_object_or_404(ProxyRequest, pk=pk)
    resp = getattr(r, "response", None)
    return JsonResponse({
        "id": r.id,
        "method": getattr(r, "method", "GET"),
        "url": getattr(r, "url", ""),
        "host": getattr(r, "host", ""),
        "request_headers": getattr(r, "headers", ""),
        "request_body": getattr(r, "body", ""),
        "status_code": resp.status_code if resp else 200,
        "response_headers": resp.headers if resp else "",
        "response_body": (resp.body if resp and resp.body else "")[:15000],
    })

@csrf_exempt
def proxy_clear_api(request):
    if request.method=="POST":
        ProxyRequest.objects.all().delete()
    return JsonResponse({"ok":True, "total": 0})
