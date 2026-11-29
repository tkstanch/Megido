import logging
from django.utils import timezone

logger = logging.getLogger('megido.audit')

def log_probe_event(user, target_url, action, details=None):
    """Compliance audit log"""
    entry = f"[{timezone.now().isoformat()}] user={user} action={action} target={target_url} details={details}"
    logger.info(entry)
    print(entry)  # also to console for dev
    # You can also write to DB if you have AuditLog model

def log_session_result(session_id, stats):
    logger.info(f"Session {session_id} completed: {stats}")
