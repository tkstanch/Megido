import pathlib, subprocess, tempfile, os, hashlib, re
from django.shortcuts import render, redirect
from django.contrib.auth.decorators import login_required, user_passes_test
from django.contrib import messages
from django.http import HttpResponseForbidden
from .models import BookKnowledge, TrainingAudit

# --- faster-whisper helper (no torch needed) ---
def transcribe_with_whisper(audio_path):
    """Try faster-whisper, then openai-whisper, else return placeholder."""
    try:
        from faster_whisper import WhisperModel
        model = WhisperModel("small", device="cpu", compute_type="int8")
        segments, _ = model.transcribe(str(audio_path))
        return " ".join([s.text for s in segments]).strip()
    except Exception as e1:
        print(f"faster-whisper failed: {e1}")
    try:
        import whisper
        model = whisper.load_model("small")
        return model.transcribe(str(audio_path))["text"]
    except Exception as e2:
        print(f"openai-whisper failed: {e2}")
        return f"[VIDEO {audio_path}: audio extracted but whisper not installed - {e2}]"


def is_owner(u):
    return u.is_authenticated and u.is_superuser  # ONLY admin superuser

ALLOWED = {".pdf",".txt",".md",".docx",".csv",".json",".html",".htm",".mp4",".mp3",".wav",".m4a",".webm",".mov",".mkv"}
MAX_SIZE = 500*1024*1024

def chunk_text(t, size=1500, overlap=200):
    out, i = [], 0
    while i < len(t):
        c = t[i:i+size].strip()
        if c: out.append(c)
        i += size-overlap
    return out

def extract_text(path: pathlib.Path) -> str:
    ext = path.suffix.lower()
    if ext in {".txt",".md",".csv",".json"}:
        return path.read_text(errors="ignore")[:500000]
    if ext in {".html",".htm"}:
        import re
        html = path.read_text(errors="ignore")
        html = re.sub(r"<script.*?</script>|<style.*?</style>", " ", html, flags=re.S|re.I)
        return re.sub(r"<[^>]+>", " ", html)[:500000]
    if ext == ".pdf":
        import fitz
        return "\n".join(p.get_text() for p in fitz.open(path))[:500000]
    if ext == ".docx":
        try:
            import docx
            return "\n".join(p.text for p in docx.Document(path).paragraphs)[:500000]
        except ImportError:
            return ""
    if ext in {".mp4",".mp3",".wav",".m4a",".webm",".mov",".mkv"}:
        return transcribe_video(path)
    return ""

def transcribe_video(path: pathlib.Path) -> str:
    with tempfile.TemporaryDirectory() as td:
        audio = os.path.join(td, "audio.wav")
        subprocess.run(["ffmpeg","-y","-i",str(path),"-vn","-ar","16000","-ac","1",audio],
                       capture_output=True, timeout=900)
        if not os.path.exists(audio):
            return f"[VIDEO {path.name}: no audio track found]"
        try:
            return transcribe_with_whisper(audio)
        except ImportError:
            return f"[VIDEO {path.name}: audio extracted but whisper not installed. Run: pip install openai-whisper then re-upload]"
        except Exception as e:
            return f"[VIDEO {path.name}: transcription failed: {e}]"

@login_required
@user_passes_test(is_owner)
def train_upload(request):
    docs = BookKnowledge.objects.order_by("-id")[:50]
    if request.method == "POST":
        f = request.FILES.get("file")
        title = (request.POST.get("title") or "").strip() or (f.name if f else "untitled")
        if not f:
            messages.error(request, "No file selected")
        elif pathlib.Path(f.name).suffix.lower() not in ALLOWED:
            messages.error(request, f"Not allowed. Allowed: {', '.join(sorted(ALLOWED))}")
        elif f.size > MAX_SIZE:
            messages.error(request, "File too large, max 500MB")
        else:
            # Save to same folder your old training used
            up = pathlib.Path(__file__).parent / "uploads"
            up.mkdir(exist_ok=True)
            dest = up / f.name
            with open(dest, "wb+") as d:
                for chunk in f.chunks(): d.write(chunk)
            text = extract_text(dest)
            chunks = chunk_text(text)
            for i, c in enumerate(chunks):
                BookKnowledge.objects.create(title=f"{title} [part {i+1}/{len(chunks)}]", content=c, file_path=str(dest))
            TrainingAudit.objects.create(
                user=request.user, username=request.user.username,
                ip_address=request.META.get("REMOTE_ADDR"),
                user_agent=request.META.get("HTTP_USER_AGENT","")[:500],
                content=title[:2000], content_hash=hashlib.sha256(text.encode(errors="ignore")).hexdigest(),
                status="approved", reason=f"Owner upload: {f.name}, {len(chunks)} chunks, {len(text)} chars")
            messages.success(request, f"Trained on {title} - {len(chunks)} chunks, {len(text)} chars. Agent can now use it.")
            return redirect("train_upload")
    return render(request, "ai_engine/train_upload.html", {"docs": docs})

@login_required
@user_passes_test(is_owner)
def train_delete(request, pk):
    # Delete all chunks of one title (title without [part] suffix)
    obj = BookKnowledge.objects.filter(pk=pk).first()
    if obj:
        base = obj.title.split(" [part ")[0]
        BookKnowledge.objects.filter(title__startswith=base).delete()
        messages.success(request, f"Deleted training: {base}")
    return redirect("train_upload")