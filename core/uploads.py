"""Shared safe-upload helpers. Forensics + any future upload view."""
import pathlib
import uuid
from django.conf import settings
from django.core.files.storage import FileSystemStorage

MAX_UPLOAD_BYTES = 100 * 1024 * 1024  # 100 MB

class PrivateStorage(FileSystemStorage):
    def url(self, name):
        raise ValueError("Uploaded file has no public URL - use the download view.")

private_storage = PrivateStorage(
    location=str(pathlib.Path(settings.BASE_DIR) / "private_uploads"),
    base_url=None,
)

def safe_upload_path(instance, filename):
    """uuid4 + sanitized extension only. Kills traversal, overwrite, double-ext tricks."""
    ext = pathlib.Path(filename or "").suffix.lower()[:10]  # e.g. .html, .exe, .bin
    # Strip anything non-alphanumeric from ext (defense in depth)
    ext = "".join(c for c in ext if c.isalnum() or c == ".")
    if not ext.startswith("."):
        ext = ""
    return f"forensics/{uuid.uuid4().hex}{ext}"

def validate_upload_size(uploaded_file, max_bytes=MAX_UPLOAD_BYTES):
    if uploaded_file.size > max_bytes:
        raise ValueError(f"File too large: {uploaded_file.size / 1024 / 1024:.1f} MB (max {max_bytes / 1024 / 1024:.0f} MB)")
