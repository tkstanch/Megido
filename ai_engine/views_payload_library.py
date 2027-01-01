from django.http import JsonResponse
from django.shortcuts import render
import pathlib, json

def payload_library_view(request):
    base = pathlib.Path("ai_engine/payloads")
    master = base / "master_payloads.json"
    payloads = {}
    if master.exists():
        payloads = json.loads(master.read_text())
    context = {
        "payloads": payloads,
        "total_types": len(payloads),
        "total_payloads": sum(len(v) for v in payloads.values()),
        "master_path": str(master),
        "verified_sources": {
            "xss": "https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/XSS%20Injection/README.md",
        },
        "roe": {
            "ip": "REDACTED",
            "header": "X-HackerOne-Research: radicalglitch",
            "rate": "1 req/sec",
            "whitelist": "REDACTED_WHITELIST_EMAIL"
        }
    }
    return render(request, "ai_engine/payload_library.html", context)

def payload_library_api(request):
    base = pathlib.Path("ai_engine/payloads")
    master = base / "master_payloads.json"
    vuln = request.GET.get("type", "xss")
    if master.exists():
        data = json.loads(master.read_text())
        if vuln == "all":
            return JsonResponse(data)
        return JsonResponse({vuln: data.get(vuln, [])})
    return JsonResponse({"error": "not found"}, status=404)

def payload_inject_api(request):
    import subprocess, pathlib
    target = request.GET.get("target")
    if not target:
        return JsonResponse({"error": "target required"}, status=400)
    vuln_type = request.GET.get("vuln", "xss")
    try:
        result = subprocess.run(
            ["python3", "ai_engine/payload_injector.py", target, vuln_type],
            capture_output=True, text=True, timeout=30
        )
        vault_file = pathlib.Path(f"vault/02-Vulnerability/injection_{vuln_type}.md")
        content = vault_file.read_text()[:5000] if vault_file.exists() else result.stdout[:5000]
        return JsonResponse({"target": target, "vuln": vuln_type, "output": content, "vault": str(vault_file)})
    except Exception as e:
        return JsonResponse({"error": str(e)}, status=500)
