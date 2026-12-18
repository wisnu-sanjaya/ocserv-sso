"""Export tabel ke CSV dan PDF (reportlab). Dipakai daftar User, Group, dan Riwayat login."""
import csv
import io
import re
import time
from xml.sax.saxutils import escape

from flask import Response

MAX_PDF_ROWS = 5000


def _safe(v):
    """Cegah formula injection saat CSV dibuka di Excel/LibreOffice."""
    s = "" if v is None else str(v)
    if s and (s[0] in "=+@\t\r" or (s[0] == "-" and len(s) > 1 and not re.fullmatch(r"-[\d.,]+", s))):
        return "'" + s
    return s


def csv_response(filename, header, rows):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(header)
    for r in rows:
        w.writerow([_safe(c) for c in r])
    return Response("\ufeff" + buf.getvalue(), mimetype="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{filename}.csv"', "Cache-Control": "no-store"})


def _txt(v):
    s = "" if v is None else str(v)
    return escape(s.encode("latin-1", "replace").decode("latin-1"))


def pdf_multi(filename, title, sub, sections):
    """PDF landscape A4 berisi satu atau beberapa tabel. sections: [{"title","header","rows","weights"}]."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    buf = io.BytesIO()
    pw, _ph = landscape(A4)
    doc = SimpleDocTemplate(buf, pagesize=landscape(A4), leftMargin=12 * mm, rightMargin=12 * mm,
                            topMargin=12 * mm, bottomMargin=14 * mm, title=title, author="ocserv-sso")
    cell = ParagraphStyle("c", fontName="Helvetica", fontSize=7.4, leading=9.2)
    head = ParagraphStyle("h", fontName="Helvetica-Bold", fontSize=7.6, leading=9.4, textColor=colors.white)
    h1 = ParagraphStyle("t", fontName="Helvetica-Bold", fontSize=14, leading=18, textColor=colors.HexColor("#1f2937"))
    h2 = ParagraphStyle("t2", fontName="Helvetica-Bold", fontSize=10.5, leading=14, textColor=colors.HexColor("#2557d6"),
                        spaceBefore=10, spaceAfter=4, keepWithNext=1)
    sm = ParagraphStyle("s", fontName="Helvetica", fontSize=8, leading=11, textColor=colors.HexColor("#6b7280"))
    total_w = pw - 24 * mm
    story = [Paragraph(_txt(title), h1), Paragraph(_txt(sub), sm), Spacer(1, 4)]
    for sec in sections:
        rows, header = sec["rows"], sec["header"]
        cut = len(rows) > MAX_PDF_ROWS
        rows = rows[:MAX_PDF_ROWS]
        weights = sec.get("weights") or [1] * len(header)
        cw = [total_w * w / sum(weights) for w in weights]
        if sec["title"]:
            story.append(Paragraph(_txt(sec["title"]), h2))
        if not rows:
            story.append(Paragraph("Tidak ada data.", sm))
            continue
        nw = set(sec.get("nowrap") or ())
        # kolom nowrap: spasi diganti spasi tak terputus supaya isinya tetap satu baris
        data = [[Paragraph(_txt(h), head) for h in header]] + [
            [Paragraph(_txt(str(c).replace(" ", "\u00a0") if i in nw else c), cell) for i, c in enumerate(r)] for r in rows]
        t = Table(data, colWidths=cw, repeatRows=1)
        st = [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2557d6")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
              ("LINEBELOW", (0, 0), (-1, -1), 0.3, colors.HexColor("#d1d5db")), ("TOPPADDING", (0, 0), (-1, -1), 3),
              ("BOTTOMPADDING", (0, 0), (-1, -1), 3), ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4)]
        for i in range(2, len(data), 2):
            st.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#f3f4f6")))
        t.setStyle(TableStyle(st))
        story.append(t)
        if cut:
            story += [Spacer(1, 4), Paragraph(f"Dipotong: hanya {MAX_PDF_ROWS} baris pertama. Pakai CSV untuk data lengkap.", sm)]

    def foot(c, d):
        c.setFont("Helvetica", 7)
        c.setFillColor(colors.HexColor("#6b7280"))
        c.drawString(12 * mm, 8 * mm, "ocserv-sso: " + _txt(title))
        c.drawRightString(pw - 12 * mm, 8 * mm, "Hal. %d" % d.page)
    doc.build(story, onFirstPage=foot, onLaterPages=foot)
    return Response(buf.getvalue(), mimetype="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{filename}.pdf"', "Cache-Control": "no-store"})


def csv_multi(filename, sections):
    """Satu file CSV, tiap tabel diawali baris judul dan dipisah baris kosong."""
    buf = io.StringIO()
    w = csv.writer(buf)
    for i, sec in enumerate(sections):
        if i:
            w.writerow([])
        w.writerow([sec["title"]])
        w.writerow(sec["header"])
        for r in sec["rows"]:
            w.writerow([_safe(c) for c in r])
    return Response("\ufeff" + buf.getvalue(), mimetype="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{filename}.csv"', "Cache-Control": "no-store"})


def respond_multi(fmt, filename, title, sub, sections):
    if fmt == "csv":
        return csv_multi(filename, sections)
    return pdf_multi(filename, title, sub, sections)


def pdf_response(filename, title, sub, header, rows, weights=None, nowrap=None):
    return pdf_multi(filename, title, sub, [{"title": "", "header": header, "rows": rows, "weights": weights, "nowrap": nowrap}])


def respond(fmt, filename, title, sub, header, rows, weights=None, nowrap=None):
    if fmt == "csv":
        return csv_response(filename, header, rows)
    return pdf_response(filename, title, sub, header, rows, weights, nowrap)
