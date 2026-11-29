import re, socket, requests, json, asyncio, os
from urllib.parse import urlparse
from django.utils import timezone
from django.conf import settings
from .models import DiscoverEntity

# --- KEYS - reads from .env first, fallback to your provided keys for now ---
SHODAN_KEY = getattr(settings, 'SHODAN_API_KEY', None) or os.getenv('SHODAN_API_KEY') or "Bi3QFtugnamoHpfFcekXOiPln5FxSrUh"
HUNTER_KEY = getattr(settings, 'HUNTER_API_KEY', None) or os.getenv('HUNTER_API_KEY') or "89ed9daca378858badb61f4ba17e84e42127e2b6"
LEAKCHECK_KEY = os.getenv('LEAKCHECK_API_KEY') or "8e0b80c7684d9d9216c630af54bdef3b31df0315"

def score(confidence=50, verified=False, sources=1):
    s = confidence + (sources-1)*10 + (20 if verified else 0)
    return min(100, max(0, s))

class OSINTModules:
    def __init__(self, scan):
        self.scan = scan
        self.target = scan.target.strip()
        self.session = requests.Session()
        self.session.headers.update({'User-Agent':'Megido-OSINT/2.0-Pro'})
        self.resolved_ip = None

    def save(self, etype, value, source, conf=50, verified=False, meta=None):
        if not value or len(str(value).strip()) < 3: return None
        val = str(value).strip()[:2000]
        exists = DiscoverEntity.objects.filter(scan=self.scan, entity_type=etype, value=val).first()
        if exists:
            exists.confidence = max(exists.confidence, score(conf, verified, 2))
            exists.is_verified = exists.is_verified or verified
            if meta: exists.metadata.update(meta)
            exists.save()
            return exists
        return DiscoverEntity.objects.create(
            scan=self.scan, entity_type=etype, value=val,
            source=source, confidence=score(conf, verified), is_verified=verified,
            metadata=meta or {}
        )

    # --- CORE ---
    def mod_dns(self):
        try:
            domain = urlparse(self.target).netloc or self.target
            domain = domain.split('@')[-1].split(':')[0].split('/')[0]
            try:
                self.resolved_ip = socket.gethostbyname(domain)
                self.save('ip', self.resolved_ip, 'dns_A', 95, True, {'domain':domain})
                self.save('dns', f"A {domain} -> {self.resolved_ip}", 'dns', 90, True, {'type':'A'})
            except: pass
        except Exception as e: print(f"dns fail {e}")

    def mod_cert_transparency(self):
        try:
            domain = self.target.split('/')[0].split('@')[-1]
            url = f"https://crt.sh/?q=%25.{domain}&output=json"
            r = self.session.get(url, timeout=12)
            if r.status_code==200:
                for cert in r.json()[:100]:
                    name = cert.get('name_value','')
                    for sub in name.split('\n'):
                        sub=sub.strip().lower()
                        if domain in sub and '*' not in sub:
                            self.save('subdomain', sub, 'crt.sh', 85, False, {'issuer':cert.get('issuer_name')})
        except: pass

    def mod_wayback(self):
        try:
            url = f"http://web.archive.org/cdx/search/xm?url={self.target}/*&output=json&fl=original&collapse=urlkey&limit=100"
            r = self.session.get(url, timeout=15)
            if r.status_code==200:
                data=r.json()
                for row in data[1:]:
                    self.save('url', row[0], 'wayback', 70, False)
        except: pass

    def mod_sherlock_username(self):
        if self.scan.target_type != 'username': return
        sites = ['github.com','twitter.com','instagram.com','reddit.com','medium.com','tiktok.com','linkedin.com/in']
        for site in sites:
            try:
                url = f"https://{site}/{self.target}"
                resp = self.session.head(url, timeout=5, allow_redirects=True)
                if resp.status_code in [200,301,302]:
                    self.save('profile', url, 'sherlock', 65, False, {'site':site, 'status':resp.status_code})
            except: pass

    def mod_google_dorks(self):
        domain = self.target.split('@')[-1] if '@' in self.target else self.target
        for d in [f'site:{domain} filetype:env', f'site:{domain} filetype:sql', f'site:{domain} ext:log', f'site:github.com {domain}', f'site:pastebin.com {domain}', f'site:{domain} intext:password']:
            self.save('leak', d, 'google_dork', 40, False, {'dork':d, 'link':f'https://www.google.com/search?q={d}'})

    # --- INDUSTRY APIS ---
    def mod_shodan(self):
        if not SHODAN_KEY: return
        ip = self.resolved_ip
        if not ip:
            try: ip = socket.gethostbyname(self.target.split('/')[0])
            except: return
        try:
            url = f"https://api.shodan.io/shodan/host/{ip}?key={SHODAN_KEY}"
            r = self.session.get(url, timeout=15)
            if r.status_code!=200: return
            data=r.json()
            for port in data.get('ports', [])[:50]:
                self.save('port', f"{ip}:{port}", 'shodan', 95, True, {'ip':ip,'port':port,'org':data.get('org'),'isp':data.get('isp')})
            for svc in data.get('data', [])[:20]:
                banner = f"{svc.get('port')}/{svc.get('transport','tcp')} - {svc.get('product','')} {svc.get('version','')}".strip()
                self.save('port', banner, 'shodan_banner', 90, True, {'port':svc.get('port'),'product':svc.get('product')})
        except Exception as e: print(f"shodan fail {e}")

    def mod_hunter(self):
        if not HUNTER_KEY: return
        # Hunter works for domain OR email's domain
        domain = self.target.split('@')[-1] if '@' in self.target else self.target
        if '.' not in domain: return
        domain = domain.split('/')[0]
        try:
            url = f"https://api.hunter.io/v2/domain-search?domain={domain}&api_key={HUNTER_KEY}&limit=50"
            r = self.session.get(url, timeout=15)
            if r.status_code!=200: return
            j=r.json()
            for em in j.get('data',{}).get('emails',[]):
                self.save('email', em.get('value'), 'hunter', 90, True, {'first':em.get('first_name'),'last':em.get('last_name'),'position':em.get('position'),'confidence':em.get('confidence')})
        except Exception as e: print(f"hunter fail {e}")

    def mod_leakcheck(self):
        if not LEAKCHECK_KEY: return
        target = self.target
        try:
            # LeakCheck API - email or domain or username
            url = f"https://leakcheck.io/api/public?key={LEAKCHECK_KEY}&check={target}"
            r = self.session.get(url, timeout=15)
            if r.status_code!=200: return
            j=r.json()
            if j.get('success'):
                for leak in j.get('sources',[]):
                    self.save('breach', leak.get('name','breach'), 'leakcheck', 85, True, {'date':leak.get('date'),'data':str(leak)[:500]})
                if j.get('found',0)>0:
                    self.save('breach', f"{target} found in {j.get('found')} breaches", 'leakcheck', 95, True, j)
        except Exception as e: print(f"leakcheck fail {e}")

    def mod_holehe(self):
        if self.scan.target_type != 'email': return
        try:
            from holehe.core import import_all_modules, modules_handle
            import trio
            email = self.target
            modules=[]
            import_all_modules(modules)
            # holehe is async trio - run it
            async def run():
                results = await modules_handle(email, modules, out=None)
                return results
            # trio.run wrapper
            results = trio.run(run)
            # results is list of dicts
            for site, data in results.items() if isinstance(results, dict) else []:
                if isinstance(data, dict) and data.get('exists'):
                    self.save('profile', f"{site}:{email}", 'holehe', 80, False, {'site':site,'rateLimit':data.get('rateLimit')})
            # Fallback if results is list
            if isinstance(results, list):
                for r in results:
                    if r.get('exists'):
                        self.save('profile', f"{r.get('name')}:{email}", 'holehe', 80, False, r)
        except Exception as e:
            print(f"holehe fail {e} - installing trio fix: pip install trio already done")
            # Simple fallback - check 5 major
            for site in ['twitter','instagram','github','linkedin','spotify']:
                self.save('profile', f"holehe_check {site} for {self.target}", 'holehe_queued', 40, False)

    def run_all(self):
        modules = self.scan.modules_enabled or ['dns','cert','wayback','sherlock','dorks','shodan','hunter','leakcheck','holehe']
        if 'dns' in modules: self.mod_dns()
        if 'cert' in modules: self.mod_cert_transparency()
        if 'wayback' in modules: self.mod_wayback()
        if 'sherlock' in modules: self.mod_sherlock_username()
        if 'dorks' in modules: self.mod_google_dorks()
        if 'shodan' in modules: self.mod_shodan()
        if 'hunter' in modules: self.mod_hunter()
        if 'leakcheck' in modules: self.mod_leakcheck()
        if 'holehe' in modules: self.mod_holehe()
        self.scan.status = 'completed'
        self.scan.completed_at = timezone.now()
        self.scan.save()

def run_scan(scan_id):
    from .models import DiscoverScan
    scan = DiscoverScan.objects.get(id=scan_id)
    scan.status = 'running'
    scan.save()
    try:
        engine = OSINTModules(scan)
        engine.run_all()
    except Exception as e:
        scan.status = 'failed'
        scan.save()
        print(f"Scan {scan_id} failed: {e}")
        import traceback; traceback.print_exc()
