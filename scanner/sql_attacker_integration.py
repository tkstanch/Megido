import logging
logger = logging.getLogger(__name__)

def launch_sql_attacker_from_finding(target_url, param="id", method="GET", payload=""):
    try:
        from sql_attacker.models import SQLInjectionTask
        # Avoid duplicates
        existing = SQLInjectionTask.objects.filter(
            target_url=target_url,
            status__in=['pending','running','awaiting_confirmation']
        ).first()
        if existing:
            return existing
            
        task = SQLInjectionTask.objects.create(
            target_url=target_url,
            http_method=method,
            get_params={param: payload} if method=="GET" else None,
            post_params={param: payload} if method=="POST" else None,
            enable_error_based=True,
            enable_time_based=True,
            enable_exploitation=True,
        )
        # Try celery
        try:
            from sql_attacker.tasks import sql_injection_task
            sql_injection_task.delay(task.id)
        except Exception as e:
            logger.info(f"Celery not running, task queued as pending: {e}")
        return task
    except Exception as e:
        logger.error(f"SQL Attacker integration failed: {e}")
        return None
