"""Extract books -> corpus.jsonl chunks. Scrubs IPs/refs, dedupes."""
import hashlib, html, json, pathlib, re, zipfile
import fitz
ROOT = pathlib.Path('ai_engine/knowledge/books')
OUT = pathlib.Path('ai_engine/training/corpus_books.jsonl')
SCRUB = [(re.compile(r'\b\d{1,3}(\.\d{1,3}){3}\b'), '<IP>'),
         (re.compile(r'Ref [0-9a-f.]+'), 'Ref <REF>'),
         (re.compile(r'(?i)(api[_-]?key|token|password)\s*[:=]\s*\S+'), r'\1=<SCRUBBED>')]
def clean(t):
    for pat, rep in SCRUB: t = pat.sub(rep, t)
    return re.sub(r'\s+', ' ', t).strip()
def text_of(p):
    try:
        if p.suffix.lower() == '.pdf':
            with fitz.open(p) as d: return '\n'.join(pg.get_text() for pg in d)
        if p.suffix.lower() == '.epub':
            with zipfile.ZipFile(p) as z:
                return '\n'.join(re.sub(r'<[^>]+>', ' ', z.read(n).decode('utf-8','ignore'))
                                 for n in z.namelist() if n.endswith(('.html','.xhtml')))
        if p.suffix.lower() in ('.html','.txt','.md',''):
            return re.sub(r'<[^>]+>', ' ', html.unescape(p.read_text(errors='ignore')))
    except Exception as e:
        print('SKIP', p.name[:60], e)
    return ''
seen, rows = set(), []
for p in sorted(ROOT.rglob('*')):
    if 'coordinate_geometry' in p.name or not p.is_file() or p.suffix.lower() in ('.jpg','.mp4','.mp3','.jwpub','.docx'): continue
    t = clean(text_of(p))
    if len(t) < 2000: continue
    for i in range(0, len(t), 1100):
        chunk = t[i:i+1400]
        h = hashlib.md5(chunk[:500].encode()).hexdigest()
        if len(chunk) < 400 or h in seen: continue
        seen.add(h)
        rows.append({'source': p.name, 'kind': 'book', 'text': chunk})
    print(p.name[:60], len(t))
OUT.write_text('\n'.join(json.dumps(r) for r in rows))
print(len(rows), 'chunks,', sum(len(r['text']) for r in rows)//1000, 'k chars ->', OUT)
