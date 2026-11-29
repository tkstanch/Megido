import re, requests, time
import concurrent.futures

class IntruderManipulator:
    def __init__(self):
        self.session = requests.Session()
        self.session.headers.update({'User-Agent': 'Megido-Intruder/3.0'})

    def execute_attack(self, raw_request, attack_type, payload_lists, options=None):
        options = options or {}
        grep_match = options.get('grep_match','')
        
        # Find § positions
        pos_matches = list(re.finditer(r'§(.*?)§', raw_request, re.DOTALL))
        if not pos_matches:
            return {'error': 'No § markers! Select a value like 123456 and click [Add §]. Example: documentNumber=§123456§'}

        positions = len(pos_matches)
        
        # Build combinations
        combos = []
        if attack_type == 'sniper':
            for pos_idx in range(positions):
                for payload in payload_lists[0]:
                    combos.append({pos_idx: payload})
        elif attack_type == 'battering_ram':
            for payload in payload_lists[0]:
                combos.append({i: payload for i in range(positions)})
        elif attack_type == 'pitchfork':
            max_len = max(len(lst) for lst in payload_lists) if payload_lists else 0
            for idx in range(max_len):
                m = {}
                for pi, lst in enumerate(payload_lists):
                    if idx < len(lst):
                        m[pi] = lst[idx]
                combos.append(m)
        elif attack_type == 'cluster_bomb':
            def combine(idx, cur):
                if idx == positions:
                    combos.append(cur.copy())
                    return
                lst = payload_lists[idx] if idx < len(payload_lists) else payload_lists[0]
                for p in lst:
                    cur[idx] = p
                    combine(idx+1, cur)
            combine(0, {})

        combos = combos[:3000]  # safety

        # Baseline
        baseline_raw = re.sub(r'§(.*?)§', lambda m: m.group(1), raw_request)
        baseline_resp = self._send(baseline_raw)
        baseline_len = len(baseline_resp['body']) if baseline_resp else 0

        def run_one(mapping):
            req = raw_request
            # Replace nth occurrence from last to keep indexes
            for pi in sorted(mapping.keys(), reverse=True):
                req = self._replace_nth(req, pi, mapping[pi])
            req = req.replace('§','')
            resp = self._send(req)
            if not resp:
                return None
            diff = len(resp['body']) - baseline_len
            interesting = False
            reason = []
            if abs(diff) > 80:
                interesting = True
                reason.append(f'Len {diff:+d}')
            if grep_match and grep_match.lower() in resp['body'].lower():
                interesting = True
                reason.append(f'Grep: {grep_match}')
            if baseline_resp and resp['status'] != baseline_resp['status']:
                interesting = True
                reason.append(f'Status {baseline_resp["status"]}→{resp["status"]}')
            
            return {
                'payloads': mapping,
                'payload_str': ' | '.join([f'P{i+1}={str(v)[:30]}' for i,v in mapping.items()]),
                'status': resp['status'],
                'length': len(resp['body']),
                'time_ms': resp['time_ms'],
                'interesting': interesting,
                'reason': ', '.join(reason),
                'body_preview': resp['body'][:4000],
                'baseline_diff': diff
            }

        results = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
            futs = [ex.submit(run_one, m) for m in combos]
            for f in concurrent.futures.as_completed(futs):
                r = f.result()
                if r: results.append(r)

        results.sort(key=lambda x: (not x['interesting'], -abs(x['baseline_diff'])))
        return {
            'positions': positions,
            'total_requests': len(combos),
            'baseline': {'status': baseline_resp['status'] if baseline_resp else 0, 'length': baseline_len},
            'results': results[:500]
        }

    def _replace_nth(self, text, n, payload):
        count = [0]
        def repl(m):
            if count[0] == n:
                count[0]+=1
                return payload
            count[0]+=1
            return m.group(1)
        # Only replace up to n+1 times to avoid over-replacing
        return re.sub(r'§(.*?)§', repl, text)

    def _send(self, raw):
        try:
            lines = raw.strip().splitlines()
            if not lines: return None
            first = lines[0].strip()
            # Support both full request and just URL
            if first.startswith('http'):
                url = first
                method = 'GET'
                headers = {}
                body = ''
            else:
                m = re.match(r'(\w+)\s+(\S+)\s+HTTP', first)
                if not m: return None
                method, path = m.group(1), m.group(2)
                headers = {}
                body = ''
                in_body = False
                host = ''
                for line in lines[1:]:
                    if not line.strip() and not in_body:
                        in_body = True
                        continue
                    if in_body:
                        body += line + '\n'
                    else:
                        if ':' in line:
                            k,v = line.split(':',1)
                            headers[k.strip()] = v.strip()
                            if k.lower() == 'host':
                                host = v.strip()
                if path.startswith('http'):
                    url = path
                else:
                    url = f'https://{host}{path}'
            start = time.time()
            if method == 'GET':
                r = self.session.get(url, headers=headers, verify=False, timeout=12)
            else:
                r = self.session.request(method, url, headers=headers, data=body.strip(), verify=False, timeout=12)
            return {'status': r.status_code, 'body': r.text, 'time_ms': int((time.time()-start)*1000)}
        except Exception as e:
            return {'status': 0, 'body': f'Error: {e}', 'time_ms': 0}

manipulator = IntruderManipulator()
