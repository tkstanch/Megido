from io import BytesIO
from django.http import HttpResponse
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from django.utils import timezone

def generate_session_pdf(session):
    buffer = BytesIO()
    p = canvas.Canvas(buffer, pagesize=letter)
    w, h = letter

    p.setFont("Helvetica-Bold", 16)
    p.drawString(40, h-50, f"Megido Security Report - Session {session.id}")
    
    p.setFont("Helvetica", 10)
    p.drawString(40, h-80, f"Target: {session.target.url}")
    p.drawString(40, h-95, f"Parameter: {session.target.test_parameter}")
    p.drawString(40, h-110, f"Method: {session.target.http_method}")
    p.drawString(40, h-125, f"Date: {timezone.now().isoformat()}")
    p.drawString(40, h-140, f"Status: {session.status}")

    y = h-170
    p.setFont("Helvetica-Bold", 12)
    p.drawString(40, y, f"Summary: Tested {session.characters_tested} | Blocked {session.characters_blocked} | Allowed {session.characters_allowed}")
    y -= 20

    p.setFont("Helvetica-Bold", 10)
    p.drawString(40, y, "Character | Status | HTTP | Reflection | Reason")
    y -= 15
    p.setFont("Helvetica", 9)

    for probe in session.character_probes.all()[:200]:  # limit to 200 rows
        if y < 50:
            p.showPage()
            y = h-50
        line = f"{repr(probe.character):8} | {probe.status:7} | {probe.http_status_code} | {probe.reflection_found} | {(probe.error_message or '')[:60]}"
        p.drawString(40, y, line)
        y -= 12

    y -= 20
    p.setFont("Helvetica-Bold", 10)
    p.drawString(40, y, "Remediation: Review allowed characters for reflection/XSS risk. Blocked characters indicate WAF is active.")
    
    p.showPage()
    p.save()
    buffer.seek(0)
    return buffer

def pdf_response(buffer, filename="megido_report.pdf"):
    response = HttpResponse(buffer, content_type='application/pdf')
    response['Content-Disposition'] = f'attachment; filename="{filename}"'
    return response
