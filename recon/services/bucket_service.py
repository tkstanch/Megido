"""
Cloud bucket discovery service for the Recon app.

Checks AWS S3 bucket existence and basic permissions; generates name
variations from keywords.
"""
from discover.ssrf import SSRFBlocked
import logging

from django.conf import settings

logger = logging.getLogger(__name__)


def _get_timeout():
    return getattr(settings, 'NETWORK_DEFAULT_TIMEOUT', 30)


def generate_bucket_names(keyword: str) -> list:
    """
    Generate plausible S3 / cloud bucket name variations from *keyword*.

    Args:
        keyword: The seed keyword (e.g. a company name).

    Returns:
        A deduplicated list of bucket name strings.
    """
    # Clean keyword: 'https://smartsheet.com/foo' / 'www.smartsheet.com' / 'smartsheet.com'
    # -> 'smartsheet'. Bucket names can't contain : / .com suffixes.
    import re as _re2
    s = (keyword or '').strip().lower()
    s = _re2.sub(r'^https?[:/]+', '', s)   # strip https://, http://, http:/, http:
    s = s.split('/')[0].split('?')[0].split('#')[0].split('@')[-1]
    s = s.removeprefix('www.')
    s = s.split('.')[0]                    # smartsheet.com -> smartsheet
    s = _re2.sub(r'[^a-z0-9-]+', '-', s).strip('-')
    kw = s or keyword.lower().replace(' ', '-').replace('_', '-')
    names = [
        kw,
        f"{kw}-backup",
        f"{kw}-backups",
        f"{kw}-data",
        f"{kw}-dev",
        f"{kw}-staging",
        f"{kw}-prod",
        f"{kw}-assets",
        f"{kw}-media",
        f"{kw}-uploads",
        f"{kw}-files",
        f"{kw}-static",
        f"{kw}-logs",
        f"{kw}-db",
        f"backup-{kw}",
        f"data-{kw}",
        f"dev-{kw}",
    ]
    return list(dict.fromkeys(names))


def check_s3_bucket(bucket_name: str) -> dict:
    """
    Check whether an AWS S3 bucket exists and probe its access level.

    The check is performed without credentials (anonymous HTTP request) so
    only public buckets can be discovered.

    Args:
        bucket_name: The S3 bucket name to check.

    Returns:
        A dict with keys: exists (bool), is_public (bool or None),
        is_listable (bool), is_writable (bool), bucket_url (str),
        error (str).
    """
    result = {
        'exists': False,
        'is_public': None,
        'is_listable': False,
        'is_writable': False,
        'bucket_url': '',
        'error': '',
    }

    try:
        import requests
        import re as _re
        if not isinstance(bucket_name, str) or not _re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", bucket_name.strip().lower()) or ".." in bucket_name or bucket_name.startswith("xn--"):
            result["error"] = f"Invalid bucket name: {bucket_name}"
            return result
        bucket_name = bucket_name.strip().lower()
        # Dotted names break virtual-hosted SSL (cert is for *.s3.amazonaws.com) -> use path-style
        if "." in bucket_name:
            bucket_url = f"https://s3.amazonaws.com/{bucket_name}"
        else:
            bucket_url = f"https://{bucket_name}.s3.amazonaws.com"
        result['bucket_url'] = bucket_url

        resp = requests.get(bucket_url, timeout=_get_timeout())
        status = resp.status_code

        if status == 404:
            # Bucket does not exist
            return result

        result['exists'] = True

        if status == 200:
            result['is_public'] = True
            # A 200 on bucket root typically means listing is allowed
            result['is_listable'] = True
        elif status == 403:
            result['is_public'] = False
        elif status == 301:
            result['is_public'] = True

        # Read-only writability check: ACL + bucket policy (NO real PUT - never write to someone else's bucket)
        # Parse ACL per-<Grant>: only count WRITE if the SAME grant is to AllUsers/AuthenticatedUsers
        try:
            acl = requests.get(bucket_url + "/?acl", timeout=_get_timeout())
            if acl.status_code == 200:
                body = acl.text or ""
                for grant in _re.findall(r"<Grant>.*?</Grant>", body, flags=_re.DOTALL):
                    is_public_grant = "AllUsers" in grant or "AuthenticatedUsers" in grant
                    if not is_public_grant:
                        continue
                    perm = _re.search(r"<Permission>(.*?)</Permission>", grant)
                    if not perm:
                        continue
                    perm = perm.group(1).strip()
                    if perm in ("WRITE", "FULL_CONTROL"):
                        result['is_writable'] = True
                    if perm in ("READ", "FULL_CONTROL"):
                        result['is_listable'] = True
        except Exception:
            pass
        # Policy: parse JSON, only Allow + Principal "*" + PutObject/s3:* counts
        try:
            pol = requests.get(bucket_url + "/?policy", timeout=_get_timeout())
            if pol.status_code == 200:
                import json as _json
                try:
                    doc = _json.loads(pol.text or "{}")
                except Exception:
                    doc = {}
                stmts = doc.get("Statement", [])
                if isinstance(stmts, dict):
                    stmts = [stmts]
                for st in stmts:
                    if not isinstance(st, dict) or st.get("Effect") != "Allow":
                        continue
                    principal = st.get("Principal", "")
                    is_star = principal == "*" or (isinstance(principal, dict) and principal.get("AWS") == "*")
                    if not is_star:
                        continue
                    actions = st.get("Action", [])
                    if isinstance(actions, str):
                        actions = [actions]
                    if any(a in ("s3:PutObject", "s3:*", "s3:Put*", "*") for a in actions):
                        result['is_writable'] = True
                    if any(a in ("s3:ListBucket", "s3:GetObject", "s3:*", "*") for a in actions):
                        result['is_listable'] = True
        except Exception:
            pass

    except Exception as exc:
        logger.error("S3 bucket check failed for %s: %s", bucket_name, exc)
        result['error'] = str(exc)

    return result
