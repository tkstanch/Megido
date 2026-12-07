"""
WHOIS and reverse-WHOIS service for the Recon app.

Performs WHOIS lookups using the python-whois library (optional) and
integrates with ViewDNS.info for reverse WHOIS queries.  Falls back to
the RDAP API when python-whois is unavailable or the lookup fails.
"""
import json
import logging
from django.conf import settings

logger = logging.getLogger(__name__)

_TIMEOUT = None



def normalize_domain_input(raw):
    """'https://app.example.com/foo?x=1' -> 'app.example.com'"""
    if not raw:
        return ""
    s = raw.strip().lower()
    # strip scheme, all sloppy forms: https:// http:// http:/ http: http// //
    # loop so http/com... -> com... and http://... -> ... both work
    # longest prefixes first
    for prefix in ("https://", "http://", "https:/", "http:/", "https/", "http/", "https:", "http:", "//"):
        if s.startswith(prefix):
            s = s[len(prefix):]
            break
    # handle leftover leading http/https word with no colon/slash: http//example.com, http example.com
    # (already covered by // strip above, but keep this for http// case)
    s = s.lstrip("/")
    s = s.lstrip("/")
    # userinfo
    if "@" in s:
        s = s.rsplit("@", 1)[-1]
    # path / query / fragment
    for sep in ("/", "?", "#"):
        if sep in s:
            s = s.split(sep, 1)[0]
    # port, or [ipv6]
    if s.startswith("["):
        s = s.split("]", 1)[0].lstrip("[")
    elif ":" in s:
        s = s.split(":", 1)[0]
    s = s.strip().rstrip(".")
    # fix doubled: com.smartsheet.smartsheet -> smartsheet.com
    # fix reversed: com.smartsheet -> smartsheet.com
    parts = s.split(".")
    if len(parts) >= 2 and parts[-1] == parts[-2]:
        parts = parts[:-1]
        s = ".".join(parts)
    if len(parts) >= 2 and parts[0] in ("com", "net", "org", "io") and parts[-1] not in ("com", "net", "org", "io", "co", "uk"):
        # com.smartsheet -> smartsheet.com
        s = ".".join(reversed(parts))
    return s
def _get_timeout():
    global _TIMEOUT
    if _TIMEOUT is None:
        _TIMEOUT = getattr(settings, 'NETWORK_DEFAULT_TIMEOUT', 30)
    return _TIMEOUT



def _registrable_domain(host):
    """'app.example.com' -> 'example.com', 'a.b.co.uk' -> 'b.co.uk'"""
    host = (host or "").strip().lower()
    try:
        import tldextract
        ext = tldextract.extract(host)
        if ext.domain and ext.suffix:
            return f"{ext.domain}.{ext.suffix}"
    except Exception:
        pass
    parts = (host or "").strip(".").lower().split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host

def perform_whois_lookup(domain: str) -> dict:
    """
    Perform a WHOIS lookup for *domain* and return a structured dict.

    Tries the ``python-whois`` library first.  If the library is not
    installed or the lookup fails, falls back to the RDAP API
    (``https://rdap.org/domain/{domain}``) which requires no library and
    returns structured JSON.

    Args:
        domain: The domain name to look up (e.g. ``example.com``).

    Returns:
        A dict with keys: registrar, registrant_name, registrant_email,
        registrant_org, registrant_phone, registrant_address,
        creation_date, expiration_date, name_servers, status, raw_data.
    """
    domain = _registrable_domain(domain)
    result = {
        'registrar': '',
        'registrant_name': '',
        'registrant_email': '',
        'registrant_org': '',
        'registrant_phone': '',
        'registrant_address': '',
        'creation_date': '',
        'expiration_date': '',
        'name_servers': '[]',
        'status': '',
        'raw_data': '',
        'warning': '',
    }

    whois_ok = False
    try:
        import whois  # python-whois
        whois_ok = True
    except ImportError:
        logger.warning("python-whois not installed; falling back to RDAP")

    if whois_ok:
        try:
            w = whois.whois(domain)
            result['raw_data'] = str(w.text) if hasattr(w, 'text') else str(w)

            result['registrar'] = _first(w.get('registrar', ''))
            result['registrant_name'] = _first(w.get('name', ''))
            result['registrant_email'] = _first(w.get('emails', ''))
            result['registrant_org'] = _first(w.get('org', ''))

            ns = w.get('name_servers', [])
            if isinstance(ns, list):
                result['name_servers'] = json.dumps([str(n).lower() for n in ns])
            elif ns:
                result['name_servers'] = json.dumps([str(ns).lower()])

            creation = w.get('creation_date')
            if creation:
                result['creation_date'] = str(_first(creation))

            expiration = w.get('expiration_date')
            if expiration:
                result['expiration_date'] = str(_first(expiration))

            status = w.get('status', '')
            if isinstance(status, list):
                result['status'] = ', '.join(str(s) for s in status)
            elif status:
                result['status'] = str(status)

            # If we got at least a registrar, consider it successful
            if result['registrar'] or result['raw_data']:
                return result
            logger.warning("python-whois returned empty data for %s; trying RDAP", domain)
        except Exception as exc:
            logger.warning("python-whois lookup failed for %s: %s; falling back to RDAP", domain, exc)

    # RDAP fallback
    return _rdap_lookup(domain, result)


def _parse_registrant_vcard(vcard: list, result: dict) -> None:
    """Extract registrant fields from a vCard array into *result*.

    *vcard* is the ``vcardArray`` value from an RDAP entity, which has the
    structure ``["vcard", [[field_name, params, type, value], ...]]``.
    ``vcard[1]`` contains the list of individual field entries.
    """
    for entry in vcard[1] if len(vcard) > 1 else []:
        if entry[0] == 'fn' and not result['registrant_name']:
            result['registrant_name'] = entry[3]
        elif entry[0] == 'email' and not result['registrant_email']:
            result['registrant_email'] = entry[3]
        elif entry[0] == 'org' and not result['registrant_org']:
            result['registrant_org'] = entry[3]
        elif entry[0] == 'tel' and not result['registrant_phone']:
            result['registrant_phone'] = entry[3]


def _rdap_lookup(domain: str, result: dict) -> dict:
    """
    Fetch domain registration data from the RDAP API and populate *result*.

    Args:
        domain: Domain name to look up.
        result: Existing result dict to populate (modified in place).

    Returns:
        The populated result dict.
    """
    domain = _registrable_domain(domain)
    try:
        import requests
        url = f"https://rdap.org/domain/{domain}"
        response = requests.get(url, timeout=_get_timeout(), headers={'Accept': 'application/json'})
        response.raise_for_status()
        data = response.json()
        result['raw_data'] = json.dumps(data)

        # Registrar and registrant – also search nested sub-entities because
        # many RDAP servers nest registrant/abuse contacts inside the registrar
        # entity rather than at the top level.
        for entity in data.get('entities', []):
            roles = entity.get('roles', [])
            vcard = entity.get('vcardArray', [])

            if 'registrar' in roles:
                if vcard:
                    for entry in vcard[1] if len(vcard) > 1 else []:
                        if entry[0] == 'fn':
                            result['registrar'] = entry[3]
                            break
                # Fallback: some RDAP responses carry registrar identity in
                # publicIds (e.g. IANA Registrar ID) when a vCard fn is absent.
                if not result['registrar']:
                    for pub_id in entity.get('publicIds', []):
                        identifier = pub_id.get('identifier', '')
                        if identifier:
                            result['registrar'] = identifier
                            break

                # Search nested sub-entities (registrant info is often nested
                # inside the registrar entity in real-world RDAP responses).
                for sub_entity in entity.get('entities', []):
                    sub_roles = sub_entity.get('roles', [])
                    sub_vcard = sub_entity.get('vcardArray', [])
                    if 'registrant' in sub_roles and sub_vcard:
                        _parse_registrant_vcard(sub_vcard, result)

            if 'registrant' in roles and vcard:
                _parse_registrant_vcard(vcard, result)

        # Name servers
        ns_list = []
        for ns in data.get('nameservers', []):
            ldh_name = ns.get('ldhName', '')
            if ldh_name:
                ns_list.append(ldh_name.lower())
        if ns_list:
            result['name_servers'] = json.dumps(ns_list)

        # Dates
        for event in data.get('events', []):
            action = event.get('eventAction', '')
            date = event.get('eventDate', '')
            if action == 'registration' and not result['creation_date']:
                result['creation_date'] = date
            elif action == 'expiration' and not result['expiration_date']:
                result['expiration_date'] = date

        # Status
        statuses = data.get('status', [])
        if statuses:
            result['status'] = ', '.join(statuses)

        # Warn when no meaningful registration data was found
        if not any([
            result['registrar'],
            result['registrant_name'],
            result['registrant_org'],
            result['creation_date'],
            result['expiration_date'],
        ]):
            logger.warning(
                "RDAP returned no registration data for %s; "
                "domain may have privacy protection enabled",
                domain,
            )
            result['warning'] = (
                'WHOIS data could not be retrieved. '
                'The domain may have privacy protection enabled.'
            )
        else:
            logger.info("RDAP lookup successful for %s", domain)
    except Exception as exc:
        logger.error("RDAP lookup failed for %s: %s", domain, exc)
        result['warning'] = (
            'WHOIS data could not be retrieved. '
            'Please try again later or check the domain name.'
        )

    return result


def _first(value):
    """Return the first element if *value* is a list, otherwise *value* itself."""
    if isinstance(value, list):
        return value[0] if value else ''
    return value or ''


def perform_reverse_whois(query: str, query_type: str = 'email') -> dict:
    """
    Perform a reverse WHOIS lookup via the ViewDNS.info API.

    This requires ``VIEWDNS_API_KEY`` to be set in Django settings.

    Args:
        query: The value to search for (e.g. an email address or org name).
        query_type: One of ``email``, ``name``, ``address``, ``company``
                    (as supported by ViewDNS).

    Returns:
        A dict with keys ``success`` (bool), ``domains`` (list), and
        ``error`` (str on failure).
    """
    api_key = getattr(settings, 'VIEWDNS_API_KEY', '')
    if not api_key:
        logger.warning("VIEWDNS_API_KEY not configured; reverse WHOIS unavailable")
        return {'success': False, 'domains': [], 'error': 'API key not configured'}

    try:
        import requests
        url = (
            f"https://api.viewdns.info/reversewhois/"
            f"?q={query}&apikey={api_key}&output=json"
        )
        response = requests.get(url, timeout=_get_timeout())
        response.raise_for_status()
        data = response.json()
        domains = [
            d.get('domain', '') for d in data.get('response', {}).get('domains', [])
        ]
        return {'success': True, 'domains': domains, 'error': ''}
    except Exception as exc:
        logger.error("Reverse WHOIS failed for %s: %s", query, exc)
        return {'success': False, 'domains': [], 'error': str(exc)}
