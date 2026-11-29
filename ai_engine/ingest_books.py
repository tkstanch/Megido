import os, json
import fitz  # PyMuPDF

def ingest_folder(folder, label=""):
    from ai_engine.models import BookKnowledge
    total = 0
    for fname in sorted(os.listdir(folder)):
        if not fname.lower().endswith(('.pdf','.txt','.md')):
            continue
        path = os.path.join(folder, fname)
        try:
            if fname.lower().endswith('.pdf'):
                doc = fitz.open(path)
                text = "\n".join([p.get_text() for p in doc])
            else:
                text = open(path, encoding='utf-8', errors='ignore').read()
        except Exception as e:
            print(f"SKIP {fname}: {e}")
            continue
        # Postgres rejects NUL bytes from PDFs
        text = text.replace("\x00", "").replace("\u0000", "")
        if len(text.strip()) < 200:
            print(f"SKIP {fname}: only {len(text)} chars")
            continue
        # 2000-char chunks, 200 overlap
        chunks = [text[i:i+2000] for i in range(0, len(text), 1800)]
        for j, chunk in enumerate(chunks):
            if len(chunk.strip()) < 100:
                continue
            BookKnowledge.objects.create(
                title=f"{fname} [p{j+1}]",
                content=chunk.replace(chr(0), ''),
                file_path=path,
            )
            total += 1
        print(f"{label} {fname} -> {len(chunks)} chunks ({len(text)} chars)")
    print(f"DONE {label}: {total} chunks")
    return total

def run():
    from ai_engine.models import BookKnowledge
    # Delete the 7178 empty title-only rows
    deleted, _ = BookKnowledge.objects.filter(content='').delete()
    print(f"Deleted {deleted} empty rows")
    ingest_folder("ai_engine/knowledge/books", "books/")
    ingest_folder("ai_engine/uploads", "uploads/")
    print("TOTAL NOW:", BookKnowledge.objects.count())
    print("WITH CONTENT:", BookKnowledge.objects.exclude(content='').count())

if __name__ == "__main__":
    run()
