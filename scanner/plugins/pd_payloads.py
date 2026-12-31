"""ProjectDiscovery nuclei-templates DAST payload loader (local checkout)."""
import logging, os, random, re
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

CATEGORY_MAP = {
    'xss': 'xss', 'sqli': 'sqli', 'lfi': 'lfi', 'rfi': 'rfi',
    'xxe': 'xxe', 'ssrf': 'ssrf', 'redirect': 'open_redirect',
    'cmdi': 'rce', 'injection': 'rce', 'ssti': 'ssti',
    'csti': 'csti', 'crlf': 'crlf',
}

def _templates_root() -> Optional[Path]:
    env = os.environ.get('NUCLEI_TEMPLATES')
    for cand in [env, '~/nuclei-templates', '~/.local/nuclei-templates']:
        if cand and (Path(cand).expanduser() / 'dast').is_dir():
            return Path(cand).expanduser()
    return None


def _rand(s: str) -> str:
    s = re.sub(r'\{\{rand_int\((\d+),\s*(\d+)\)\}\}',
               lambda m: str(random.randint(int(m.group(1)), int(m.group(2)))), s)
    s = re.sub(r"\{\{rand_base\((\d+),\s*'([^']+)'\)\}\}",
               lambda m: ''.join(random.choices(m.group(2), k=int(m.group(1)))), s)
    s = re.sub(r'\{\{rand_text_alpha\((\d+)\)\}\}',
               lambda m: ''.join(random.choices('abcdefghijklmnopqrstuvwxyz', k=int(m.group(1)))), s)
    return s

def _render(s: str, variables: dict, context: dict) -> Optional[str]:
    if re.fullmatch(r'\{\{(?!interactsh-url\}\})[^{}()]+\}\}', s.strip()):
        return None
    oob = context.get('oob_host') or context.get('callback_host')
    subs = {
        'interactsh-url': oob, 'marker': oob,
        'Command': context.get('command', 'id'),
        'command': context.get('command', 'id'),
    }
    for k, v in variables.items():
        if isinstance(v, str):
            subs.setdefault(k, _rand(v))
    for _ in range(3):  # variables can nest, e.g. {{first}} -> {{rand_int(..)}}
        s = _rand(s)
        s2 = re.sub(r'\{\{([^{}()]+)\}\}',
                    lambda m: subs.get(m.group(1).strip()) or m.group(0), s)
        if s2 == s:
            break
        s = s2
    if '{{' in s:  # unresolved: interactsh, DSL funcs, etc. Don't inject raw.
        return None
    return s

@lru_cache(maxsize=8)
def _load_all(oob_host: Optional[str]) -> Dict[str, List[str]]:
    try:
        import yaml
    except ImportError:
        logger.warning('PyYAML missing, PD payloads disabled')
        return {}
    root = _templates_root()
    if not root:
        logger.warning('nuclei-templates not found, PD payloads disabled')
        return {}
    out: Dict[str, List[str]] = {}
    base = root / 'dast' / 'vulnerabilities'
    for path in sorted(base.rglob('*.yaml')):
        if 'csp-bypass' in path.parts or 'oob' in path.parts and not oob_host:
            continue
        cat = CATEGORY_MAP.get(path.parent.name) or CATEGORY_MAP.get(path.parent.parent.name)
        if not cat:
            continue
        try:
            doc = yaml.safe_load(path.read_text(errors='ignore')) or {}
        except Exception as e:
            logger.debug('skip %s: %s', path, e); continue
        variables = doc.get('variables') or {}
        for req in doc.get('http') or []:
            if not isinstance(req, dict):
                continue
            def _flatten(node):
                if isinstance(node, str):
                    yield node
                elif isinstance(node, dict):
                    for v in node.values():
                        yield from _flatten(v)
                elif isinstance(node, (list, tuple)):
                    for v in node:
                        yield from _flatten(v)
            for v in _flatten(req.get('payloads') or {}):
                if True:
                    if isinstance(v, str):
                        r = _render(v, variables, {'oob_host': oob_host})
                        if r and r not in out.setdefault(cat, []):
                            out[cat].append(r)
    # helpers/*.txt plain lists
    cmd = root / 'helpers' / 'payloads' / 'command-injection.txt'
    if cmd.is_file():
        for line in cmd.read_text(errors='ignore').splitlines():
            line = line.strip()
            if line and '{{' not in line and line not in out.setdefault('rce', []):
                out['rce'].append(line)
    logger.info('PD payloads loaded: %s', {k: len(v) for k, v in out.items()})
    return out

def get_pd_payloads(vuln_type: str, context: Optional[dict] = None) -> List[str]:
    context = context or {}
    return list(_load_all(context.get('oob_host') or context.get('callback_host'))
                .get(vuln_type, []))
