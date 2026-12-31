import os
import requests

class ScannerCollaboratorClient:
    def __init__(self, scan_id):
        self.scan_id = scan_id
        self.base = os.environ.get("COLLABORATOR_BASE_URL", "http://web:8000")
        self.headers = {"X-Collaborator-Key": os.environ.get("COLLABORATOR_SECRET", "")}

    def get_payload(self, vuln_type="ssrf", url="", parameter=""):
        r = requests.post(
            f"{self.base}/collaborator/api/collaborator/create/",
            json={"scan_id": self.scan_id, "vuln_type": vuln_type, "url": url, "parameter": parameter},
            headers=self.headers, timeout=5,
        )
        r.raise_for_status()
        data = r.json()
        return data["domain"], data["http_url"], data["token"]

    def poll(self, token):
        r = requests.get(f"{self.base}/collaborator/api/poll/{token}/", headers=self.headers, timeout=5)
        r.raise_for_status()
        return r.json()
