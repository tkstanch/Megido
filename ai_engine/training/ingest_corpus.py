# run: manage.py shell -c "exec(open('ai_engine/training/ingest_corpus.py').read())"
import json
from ai_engine.models import BookKnowledge
rows = [json.loads(l) for l in open('ai_engine/training/corpus_relevant.jsonl')]
BookKnowledge.objects.filter(file_path__startswith='corpus:').delete()
BookKnowledge.objects.bulk_create([
    BookKnowledge(title=r['source'][:500], content=r['text'].replace(chr(0),''), file_path='corpus:'+r['kind'])
    for r in rows], batch_size=500)
print('BookKnowledge now', BookKnowledge.objects.count())
