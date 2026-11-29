import requests
from django.conf import settings

class ScannerCollaboratorClient:
    def __init__(self, scan_id):
        self.scan_id = scan_id
        self.base = "http://127.0.0.1:8000" if "127.0.0.1" in str(settings.ALLOWED_HOSTS) else "http://web:8000"
    
    def get_payload(self, vuln_type="ssrf", url="", parameter=""):
        try:
            r = requests.post(
                f"{self.base}/collaborator/api/collaborator/create/",
                json={"scan_id": self.scan_id, "vuln_type": vuln_type, "url": url, "parameter": parameter},
                timeout=5
            )
            data = r.json()
            return data["domain"], data["http_url"], data["token"]
        except Exception as e:
            # Fallback for offline
            import uuid
            token = uuid.uuid4().hex[:16]
            return f"{token}.oob.megido.local", f"http://{token}.oob.megido.local", token

    def poll(self, token):
        try:
            r = requests.get(f"{self.base}/collaborator/api/poll/{token}/", timeout=5)
            return r.json()
        except:
            return {"hits": 0}
