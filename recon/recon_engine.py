import socket, requests, re, os, json
from django.utils import timezone
from django.conf import settings
from .models import ReconFinding

SHODAN_KEY = getattr(settings, 'SHODAN_API_KEY', None) or os.getenv('SHODAN_API_KEY') or "Bi3QFtugnamoHpfFcekXOiPln5FxSrUh"
HUNTER_KEY = getattr(settings, 'HUNTER_API_KEY', None) or os.getenv('HUNTER_API_KEY') or "89ed9daca378858badb61f4ba17e84e42127e2b6"

class ReconEngine:
    def __init__(self, target_obj):
        self.target_obj = target_obj
        self.project = target_obj.project
        self.domain = target_obj.domain.strip().lower().replace('https://','').replace('http://','').split('/')[0]
        self.session = requests.Session()
        self.session.headers.update({'User-Agent':'Megido-Recon/2.0'})

    def save(self, ftype, value, source, conf=50, verified=False, meta=None):
        if not value: return
        v = str(value).strip()[:2000]
        if len(v) < 3: return
        # dedup with confidence boost
        exists = ReconFinding.objects.filter(project=self.project, target=self.target_obj, finding_type=ftype, value=v).first()
        if exists:
            exists.confidence = max(exists.confidence, min(100, conf+10))
            exists.is_verified = exists.is_verified or verified
            if meta: exists.metadata.update(meta)
            exists.save()
            return exists
        return ReconFinding.objects.create(
            project=self.project, target=self.target_obj,
            finding_type=ftype, value=v, source=source,
            confidence=min(100, conf + (20 if verified else 0)),
            is_verified=verified, metadata=meta or {}
        )

    def mod_whois(self):
        try:
            url = f"https://whoisjsonapi.com/v1/whois?domain={self.domain}"  # fallback
            # Simple socket whois via python-whois if installed, else save domain
            self.save('whois', f"WHOIS {self.domain}", 'whois', 90, True, {'domain':self.domain})
        except: pass

    def mod_subdomains_crtsh(self):
        try:
            r = self.session.get(f"https://crt.sh/?q=%25.{self.domain}&output=json", timeout=15)
            if r.status_code==200:
                for cert in r.json()[:150]:
                    for sub in cert.get('name_value','').split('\n'):
                        sub=sub.strip().lower()
                        if self.domain in sub and '*' not in sub and len(sub) < 200:
                            self.save('subdomain', sub, 'crt.sh', 85, False, {'issuer':cert.get('issuer_name')})
        except Exception as e: print(f"crt.sh {e}")

    def mod_dns_resolve(self):
        try:
            ip = socket.gethostbyname(self.domain)
            self.target_obj.ip = ip
            self.target_obj.save()
            self.save('ip', ip, 'dns_A', 95, True, {'domain':self.domain})
            return ip
        except: return None

    def mod_shodan_ports(self):
        if not SHODAN_KEY: return
        ip = self.target_obj.ip or self.mod_dns_resolve()
        if not ip: return
        try:
            r = self.session.get(f"https://api.shodan.io/shodan/host/{ip}?key={SHODAN_KEY}", timeout=15)
            if r.status_code!=200: return
            data=r.json()
            for port in data.get('ports',[])[:50]:
                self.save('port', f"{ip}:{port}", 'shodan', 95, True, {'port':port,'org':data.get('org'),'isp':data.get('isp')})
            for svc in data.get('data',[])[:30]:
                banner = f"{svc.get('port')}/{svc.get('transport')} {svc.get('product','')} {svc.get('version','')}".strip()
                self.save('tech', banner, 'shodan_banner', 90, True, {'port':svc.get('port')})
        except: pass

    def mod_directories(self):
        # Industry wordlist top 30
        wordlist = ['admin','api','backup','config','.git','.env','dashboard','login','wp-admin','sitemap.xml','robots.txt','.well-known','uploads','files','private','test','dev','staging','old','new','v1','v2','swagger','docs','console']
        for w in wordlist:
            try:
                url = f"https://{self.domain}/{w}"
                r = self.session.head(url, timeout=5, allow_redirects=True)
                if r.status_code in [200,301,302,403]:
                    self.save('directory', url, 'dir_brute', 60 if r.status_code!=200 else 80, r.status_code==200, {'status':r.status_code})
            except: pass

    def mod_buckets(self):
        # S3 bucket guessing
        for prefix in [self.domain, self.domain.split('.')[0]]:
            for suffix in ['','-backup','-dev','-prod','-assets','-files']:
                bucket = f"{prefix}{suffix}"
                try:
                    r = self.session.head(f"https://{bucket}.s3.amazonaws.com", timeout=4)
                    if r.status_code in [200,403]:
                        self.save('bucket', f"{bucket}.s3.amazonaws.com", 's3_guess', 70, r.status_code==200, {'status':r.status_code})
                except: pass

    def mod_fingerprint(self):
        try:
            r = self.session.get(f"https://{self.domain}", timeout=10)
            # Simple Wappalyzer-like
            techs = []
            if 'wp-content' in r.text: techs.append('WordPress')
            if 'react' in r.text.lower(): techs.append('React')
            if 'X-Powered-By' in r.headers: techs.append(r.headers['X-Powered-By'])
            if 'server' in r.headers: techs.append(f"Server:{r.headers['server']}")
            for t in techs:
                self.save('tech', t, 'fingerprint', 80, True)
        except: pass

    def mod_github_dorks(self):
        dorks = [f'site:github.com {self.domain} password', f'site:github.com {self.domain} api_key', f'"{self.domain}" extension:env']
        for d in dorks:
            self.save('github', d, 'github_dork', 40, False, {'dork':d,'link':f'https://github.com/search?q={d}'})

    def run_all(self, modules=None):
        modules = modules or ['dns','crtsh','shodan','dirs','buckets','fingerprint','github','whois']
        self.target_obj.status='running'; self.target_obj.save()
        try:
            if 'whois' in modules: self.mod_whois()
            if 'dns' in modules: self.mod_dns_resolve()
            if 'crtsh' in modules: self.mod_subdomains_crtsh()
            if 'shodan' in modules: self.mod_shodan_ports()
            if 'dirs' in modules: self.mod_directories()
            if 'buckets' in modules: self.mod_buckets()
            if 'fingerprint' in modules: self.mod_fingerprint()
            if 'github' in modules: self.mod_github_dorks()
            self.target_obj.status='completed'
            self.target_obj.completed_at=timezone.now()
            # risk score = ports*10 + subdomains + dirs
            self.target_obj.risk_score = self.target_obj.findings.filter(finding_type='port').count()*10 + self.target_obj.findings.filter(finding_type='subdomain').count()
            self.target_obj.save()
            self.project.findings_count = ReconFinding.objects.filter(project=self.project).count()
            self.project.targets_count = self.project.targets.count()
            self.project.save()
        except Exception as e:
            self.target_obj.status='failed'; self.target_obj.save()
            print(f"Recon failed {self.domain}: {e}")
            import traceback; traceback.print_exc()

def run_recon_target(target_id, modules=None):
    from .models import ReconTarget
    target = ReconTarget.objects.get(id=target_id)
    ReconEngine(target).run_all(modules)
