from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
import json, os, traceback
from .whitelist_request import generate_whitelist_email, save_company, load_companies

@csrf_exempt
def api_whitelist(request):
    try:
        data = {}
        if request.body:
            try:
                data = json.loads(request.body.decode())
            except:
                data = {}
        data.update(request.GET.dict())
        if not data.get('company'):
            return JsonResponse({"error":"need company"}, status=400)
        email = generate_whitelist_email(
            company=data.get('company'),
            h1_user=data.get('h1_user') or os.getenv('H1_USER','radicalglitch'),
            ip=data.get('ip') or request.META.get('REMOTE_ADDR','REDACTED'),
            reference_id=data.get('reference_id','REDACTED_REF_ID'),
            target=data.get('target'),
            custom_email=data.get('custom_email')
        )
        return JsonResponse({"email": email, "company": data.get('company')})
    except ValueError as e:
        return JsonResponse({"error": str(e)}, status=400)
    except Exception as e:
        traceback.print_exc()
        return JsonResponse({"error": str(e), "trace": traceback.format_exc()}, status=500)

@csrf_exempt
def api_add_company(request):
    try:
        data = json.loads(request.body.decode() or "{}")
        cid = data.get('id')
        if not cid:
            return JsonResponse({"error":"need id"}, status=400)
        companies = save_company(cid, {
            "name": data.get('name', cid),
            "email": data.get('email'),
            "cc": data.get('cc',''),
            "waf": data.get('waf','WAF'),
            "default_target": data.get('target',''),
            "notes": data.get('notes','')
        })
        return JsonResponse({"status":"saved", "companies": companies})
    except Exception as e:
        traceback.print_exc()
        return JsonResponse({"error": str(e)}, status=500)
