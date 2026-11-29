import re, requests
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
import concurrent.futures

SECRET_PATTERNS = {
    'AWS Key': r'AKIA[0-9A-Z]{16}',
    'Google API': r'AIza[0-9A-Za-z\-_]{35}',
    'JWT': r'eyJ[A-Za-z0-9_\-]{15,}\.[A-Za-z0-9_\-]{15,}\.[A-Za-z0-9_\-]{10,}',
    'API Key': r'(?i)["\']?(?:api_key|apikey|x-api-key)["\']?\s*[:=]\s*["\']([A-Za-z0-9_\-]{20,})["\']',
    'Bearer': r'Bearer\s+[A-Za-z0-9_\-\.]{20,}',
    'Private Key': r'-----BEGIN (?:RSA )?PRIVATE KEY-----',
}

DANGEROUS = {
    'eval() RCE': r'\beval\s*\(',
    'innerHTML XSS': r'\.innerHTML\s*=',
    'document.write XSS': r'document\.write\s*\(',
    'postMessage *': r'postMessage\s*\(.*?,\s*["\']\*["\']',
}

class IndustryMapper:
    def __init__(self, target_url):
        self.target = target_url.rstrip('/')
        self.domain = urlparse(self.target).netloc
        self.session = requests.Session()
        self.session.headers.update({'User-Agent': 'Megido-Mapper/v4 PRO'})
        self.results = {
            'target': self.target, 'tech_stack': [], 
            'wp_info': {'version':'unknown','plugins':[],'users_found':False,'exposed':[], 'theme': 'unknown'},
            'endpoints': set(), 'js_files': set(), 'parameters': set(),
            'secrets': [], 'dangerous_functions': [], 'security_issues': [], 
            'sensitive_files': [], 'apis': [], 'priority_queue': []
        }

    def run(self):
        self._crawl_pro()
        self._detect_wp_pro()
        self._scan_js_pro()
        self._check_headers_pro()
        self._check_apis_pro()
        self._build_priority_pro()
        return self._finalize()

    def _crawl_pro(self):
        to_visit = {self.target}
        visited = set()
        # Sensitive files first
        for path in ['/robots.txt','/sitemap.xml','/readme.html','/wp-sitemap.xml']:
            try:
                url = urljoin(self.target, path)
                r = self.session.get(url, timeout=5, verify=False)
                if r.status_code == 200:
                    self.results['sensitive_files'].append({'url': url, 'status': 200, 'size': len(r.text)})
                    self.results['endpoints'].add(url)
                    # Extract urls from sitemap/robots
                    for u in re.findall(r'https?://'+re.escape(self.domain)+r'[^\s<"]+|/[a-z0-9\-/]+', r.text)[:100]:
                        if len(u) > 3:
                            to_visit.add(urljoin(self.target, u.split()[0]))
            except: pass

        while to_visit and len(visited) < 80:
            url = to_visit.pop()
            if url in visited or self.domain not in url or url.endswith(('.jpg','.png','.pdf')): continue
            visited.add(url)
            try:
                r = self.session.get(url, timeout=6, verify=False)
                if r.status_code != 200: continue
                self.results['endpoints'].add(url)
                # Params from URL
                self.results['parameters'].update(re.findall(r'[?&]([a-zA-Z0-9_\-]{2,30})=', url))
                # Params from JS pattern documentNumber etc
                self.results['parameters'].update(re.findall(r'(?:documentNumber|cpf|conta|agencia|codigo)[\'"]?\s*[:=]', r.text, re.I))
                # Better param extraction
                self.results['parameters'].update(re.findall(r'name=["\']([a-zA-Z0-9_\-]{2,30})["\']', r.text))

                soup = BeautifulSoup(r.text, 'html.parser')
                for script in soup.find_all('script', src=True):
                    self.results['js_files'].add(urljoin(url, script['src']))
                for a in soup.find_all('a', href=True)[:200]:
                    href = urljoin(url, a['href']).split('#')[0].split('?')[0]
                    if self.domain in href and href not in visited and len(href) < 200:
                        to_visit.add(href)
            except: continue

    def _detect_wp_pro(self):
        # Multiple methods to get WP version
        checks = [
            (self.target, r'WordPress ([\d\.]+)'),
            (urljoin(self.target, '/readme.html'), r'Version ([\d\.]+)'),
            (urljoin(self.target, '/?feed=rss2'), r'<generator>.*WordPress v?([\d\.]+)'),
            (urljoin(self.target, r'/wp-includes/css/dist/block-library/style.min.css?ver=([\d\.]+)'), r'([\d\.]+)'),
        ]
        for url, pattern in checks:
            try:
                r = self.session.get(url, timeout=5, verify=False)
                m = re.search(pattern, r.text, re.I)
                if m:
                    self.results['wp_info']['version'] = m.group(1)
                    break
            except: continue
        
        # Theme & plugins
        try:
            r = self.session.get(self.target, timeout=5, verify=False)
            themes = re.findall(r'/wp-content/themes/([a-z0-9\-_]+)/', r.text)
            plugins = re.findall(r'/wp-content/plugins/([a-z0-9\-_]+)/', r.text)
            self.results['wp_info']['theme'] = themes[0] if themes else 'custom/xpi-theme'
            self.results['wp_info']['plugins'] = list(set(plugins))[:10]
            # User enum
            r2 = self.session.get(urljoin(self.target, '/wp-json/wp/v2/users'), timeout=4, verify=False)
            if r2.status_code == 200 and '"slug"' in r2.text:
                self.results['wp_info']['users_found'] = True
                self.results['wp_info']['exposed'].append({'url': urljoin(self.target, '/wp-json/wp/v2/users'), 'count': r2.text.count('"id"')})
        except: pass

        # Tech stack
        self.results['tech_stack'].append({'name': 'WordPress', 'version': self.results['wp_info']['version'], 'evidence': 'generator/readme'})
        if 'cloudflare' in r.headers.get('server','').lower() or 'cf-ray' in r.headers:
            self.results['tech_stack'].append({'name': 'Cloudflare', 'version': 'WAF/CDN'})
        if 'akama' in str(r.headers).lower():
            self.results['tech_stack'].append({'name': 'Akamai', 'version': 'CDN'})

    def _scan_js_pro(self):
        # Scan JS files for secrets + dangerous + params
        for js_url in list(self.results['js_files'])[:35]:
            try:
                r = self.session.get(js_url, timeout=5, verify=False)
                content = r.text
                # Extract more params from JS
                self.results['parameters'].update(re.findall(r'[?&]([a-zA-Z0-9_\-]{2,30})=', content))
                self.results['parameters'].update(re.findall(r'["\']([a-zA-Z]{2,20}Number|cpf|cnpj|token|id)["\']\s*[:=]', content, re.I))

                for name, pat in SECRET_PATTERNS.items():
                    if re.search(pat, content):
                        matches = re.findall(pat, content)
                        for val in matches[:2]:
                            v = val[0] if isinstance(val, tuple) else val
                            self.results['secrets'].append({'type': name, 'file': js_url.split('/')[-1][:30], 'value': str(v)[:50], 'full_url': js_url})

                for name, pat in DANGEROUS.items():
                    if re.search(pat, content):
                        self.results['dangerous_functions'].append({'type': name, 'file': js_url.split('/')[-1][:25], 'full_url': js_url})

                # Check source map
                m = re.search(r'sourceMappingURL=(.+?\.map)', content)
                if m:
                    try:
                        map_url = urljoin(js_url, m.group(1))
                        rm = self.session.get(map_url, timeout=3, verify=False)
                        if rm.status_code == 200 and 'AKIA' in rm.text or 'api_key' in rm.text.lower():
                            self.results['secrets'].append({'type': 'SourceMap Leak', 'file': m.group(1), 'value': 'Contains keys', 'full_url': map_url})
                    except: pass
            except: continue

    def _check_headers_pro(self):
        try:
            r = self.session.get(self.target, timeout=5, verify=False)
            h = {k.lower(): v for k, v in r.headers.items()}
            if 'content-security-policy' not in h:
                self.results['security_issues'].append({'title': 'Missing CSP', 'impact': 'XSS via innerHTML sink exploitable - your P4', 'severity': 'HIGH', 'evidence': 'No CSP header'})
            if 'x-frame-options' not in h:
                self.results['security_issues'].append({'title': 'Missing X-Frame-Options', 'impact': 'Clickjacking', 'severity': 'MEDIUM'})
            if h.get('access-control-allow-origin') == '*':
                self.results['security_issues'].append({'title': 'CORS Wildcard *', 'impact': 'Any origin can read', 'severity': 'HIGH'})
        except: pass

    def _check_apis_pro(self):
        api_paths = [
            '/wp-json/', '/wp-json/wp/v2/', '/wp-json/xpi/v1/', 
            '/api/', '/api/v1/', '/api/fundos/', '/graphql', '/api/graphql',
            '/.well-known/security.txt', '/swagger.json'
        ]
        for p in api_paths:
            try:
                url = urljoin(self.target, p)
                r = self.session.get(url, timeout=4, verify=False)
                if r.status_code in [200,401] and len(r.text) > 50 and '404' not in r.text[:200].lower():
                    self.results['apis'].append({'url': url, 'status': r.status_code, 'size': len(r.text)})
                    self.results['endpoints'].add(url)
            except: continue

    def _build_priority_pro(self):
        pq = []
        for s in self.results['secrets']:
            pq.append({'title': f"{s['type']} in {s['file']}", 'url': s.get('full_url', self.target), 'priority': 1, 'reason': f"{s['value'][:35]} - takeover possible", 'type': 'SECRET'})
        if self.results['wp_info']['users_found']:
            pq.append({'title': 'WP Users Enumerated', 'url': urljoin(self.target, '/wp-json/wp/v2/users'), 'priority': 2, 'reason': f"{self.results['wp_info']['exposed'][0]['count']} users - brute /wp-login.php", 'type': 'WP'})
        for api in self.results['apis']:
            if 'wp-json' in api['url']:
                pq.append({'title': f"API {api['url'].split('/wp-json/')[-1]}", 'url': api['url'], 'priority': 3, 'reason': 'Test IDOR - change IDs', 'type': 'API'})
        for df in self.results['dangerous_functions']:
            if 'innerHTML' in df['type']:
                pq.append({'title': f"{df['type']} in {df['file']}", 'url': df['full_url'], 'priority': 3, 'reason': 'XSS sink + No CSP = exploitable', 'type': 'XSS'})
        for si in self.results['security_issues']:
            if si['severity'] == 'HIGH':
                pq.append({'title': si['title'], 'url': self.target, 'priority': 4, 'reason': si['impact'], 'type': 'Misconfig'})
        
        # Always add param testing
        params = list(self.results['parameters'])[:6]
        if params:
            pq.append({'title': f"Test Params: {', '.join(params[:3])}", 'url': self.target, 'priority': 4, 'reason': 'IDOR, XSS, SQLi in Manipulator', 'type': 'FUNC'})

        pq.sort(key=lambda x: x['priority'])
        self.results['priority_queue'] = pq[:15]

    def _finalize(self):
        # Fix counts to match UI
        self.results['endpoints'] = list(self.results['endpoints'])[:150]
        self.results['js_files'] = list(self.results['js_files'])[:50]
        self.results['parameters'] = [p for p in list(self.results['parameters']) if len(p)>1 and len(p)<30][:20]
        return self.results