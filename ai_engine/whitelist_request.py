import time, os, json, pathlib

def load_companies():
    p = pathlib.Path(__file__).parent / "knowledge" / "companies.json"
    if p.exists():
        try:
            return json.loads(p.read_text())
        except:
            pass
    return {}

def save_company(company_id, config):
    p = pathlib.Path(__file__).parent / "knowledge" / "companies.json"
    companies = load_companies()
    companies[company_id] = config
    p.parent.mkdir(exist_ok=True)
    p.write_text(json.dumps(companies, indent=2))
    return companies

def generate_whitelist_email(company=None, h1_user="radicalglitch", ip="REDACTED", reference_id="REDACTED_REF_ID", target=None, custom_email=None):
    companies = load_companies()
    if not company or company not in companies:
        raise ValueError(f"unknown company {company!r}; known: {sorted(companies)}")
    cfg = dict(companies[company])
    if target: cfg["default_target"] = target
    if custom_email: cfg["email"] = custom_email
    body = f"""To: {cfg['email']}
Cc: {cfg.get('cc','')}
Subject: [HackerOne Researcher {h1_user}] Whitelist Request - {cfg['name']} - IP {ip}

Hello {cfg['name']} Security Team,

I am authorized researcher {h1_user} participating in your Responsible Disclosure Program.

Target: {cfg['default_target']}
My Public IP: {ip}
WAF Reference: {reference_id}
Date: {time.strftime('%Y-%m-%d')}

Blocked by {cfg.get('waf','WAF')} - Acesso Bloqueado.

Headers Used: X-HackerOne-Research: {h1_user}

Request: Please whitelist IP {ip} for testing in-scope assets only.
I commit to: No DoS, no aggressive scanning (1 req/sec), no brute force, no financial tx, no PII, responsible disclosure.

Thanks,
{h1_user}
MEGIDO AI
"""
    pathlib.Path("/tmp/whitelist_drafts").mkdir(exist_ok=True)
    open(f"/tmp/whitelist_drafts/{company}_{ip}.txt","w").write(body)
    return body
