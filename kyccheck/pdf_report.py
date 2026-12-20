"""PDF report: the same content as the on-screen report, rendered for print.

Page 1 is the decision page: verdict band, risk score, the plain sentence on
why, the recommended action, coverage and the top findings. The pages behind
it carry every finding with its evidence, the claimed-versus-verified table,
the business section and the audit and integrity section, so an auditor can
check every claim.

Evidence images: for PDF cases the rendered document pages (meta['page_images'])
are embedded; for image cases the document image carries a red marker box
around the ELA-flagged region, and the ELA heatmap is embedded next to it.

Brand palette per the owner: paper #FAF9F5, ink #0F1A16, lead accent #7CC4F0,
gold #C9A24B. Fonts: Fraunces (display), Inter (body), JetBrains Mono (data),
embedded as TTF from kyccheck/fonts. No em dashes in any user-facing copy.
"""
from __future__ import annotations

import io
import os
import re

from PIL import Image, ImageDraw
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (Image as RLImage, PageBreak, Paragraph,
                                 SimpleDocTemplate, Spacer, Table, TableStyle)

from .report_data import build_report

_PALETTE = {
    "paper": "#FAF9F5", "ink": "#0F1A16", "accent": "#7CC4F0", "gold": "#C9A24B",
    "nav": "#0F1A16", "muted": "#4F5A54",
    "pass": "#2B7BB0", "warn": "#8A5A00", "fail": "#B3402A", "info": "#5B6470",
}
_BAND_COLOR = {"low": "#2B7BB0", "review": "#8A5A00", "high": "#B3402A"}
_STATUS_COLOR = {"pass": "pass", "warn": "warn", "fail": "fail", "info": "info"}
_BBOX_RE = re.compile(r"roughly (\d+)x(\d+)px at \((\d+),(\d+)\)")

_FONT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fonts")
_FONTS_READY = False


def _register_fonts():
    global _FONTS_READY
    if _FONTS_READY:
        return
    try:
        pdfmetrics.registerFont(TTFont("Fraunces", os.path.join(_FONT_DIR, "Fraunces-Regular.ttf")))
        pdfmetrics.registerFont(TTFont("Fraunces-SemiBold", os.path.join(_FONT_DIR, "Fraunces-SemiBold.ttf")))
        pdfmetrics.registerFont(TTFont("Inter", os.path.join(_FONT_DIR, "Inter-Regular.ttf")))
        pdfmetrics.registerFont(TTFont("Inter-SemiBold", os.path.join(_FONT_DIR, "Inter-SemiBold.ttf")))
        pdfmetrics.registerFont(TTFont("JetBrainsMono", os.path.join(_FONT_DIR, "JetBrainsMono-Regular.ttf")))
        # Tahoma covers the Arabic glyphs that the bilingual test documents carry.
        tahoma = "C:/Windows/Fonts/tahoma.ttf"
        if os.path.exists(tahoma):
            pdfmetrics.registerFont(TTFont("Tahoma", tahoma))
    except Exception:  # noqa: BLE001 - fall back to built-in fonts
        pass
    _FONTS_READY = True


def _font(name):
    try:
        pdfmetrics.getFont(name)
        return name
    except Exception:  # noqa: BLE001
        return "Helvetica"


def _pick_font(text):
    """Inter for Latin text, Tahoma when the string carries Arabic or other
    scripts Inter lacks, so the PDF never shows a run of black squares."""
    if any("\u0600" <= ch <= "\u06ff" or "\ufb50" <= ch <= "\ufdff" for ch in text):
        return _font("Tahoma")
    return _font("Inter")


def _c(name):
    return colors.HexColor(_PALETTE.get(name, "#4F5A54"))


def _pil_to_flowable(img, max_w, max_h):
    w, h = img.size
    scale = min(max_w / w, max_h / h, 1.0)
    buf = io.BytesIO()
    img.save(buf, "PNG")
    buf.seek(0)
    return RLImage(buf, width=w * scale, height=h * scale)


def _get_bbox(fr):
    bbox = (fr.get("meta") or {}).get("ela_band_bbox")
    if bbox and len(bbox) == 4:
        return [int(v) for v in bbox]
    for f in fr.get("findings", []):
        if f.get("check") == "Error Level Analysis" and f.get("status") == "warn":
            m = _BBOX_RE.search(f.get("detail", ""))
            if m:
                w, h, x, y = (int(g) for g in m.groups())
                return [x, y, x + w, y + h]
    return None


def _annotated_document(fr, max_w, max_h):
    """Return a flowable of the document image with the ELA region marked, or
    a flowable of the rendered first page for PDF cases, else None."""
    meta = fr.get("meta") or {}
    bbox = _get_bbox(fr)
    path = meta.get("path")
    if bbox and path and os.path.exists(path):
        try:
            img = Image.open(path).convert("RGB")
            x0, y0, x1, y1 = (max(0, int(v)) for v in bbox)
            x1, y1 = min(x1, img.width), min(y1, img.height)
            if x1 > x0 and y1 > y0:
                draw = ImageDraw.Draw(img)
                for t in range(3):
                    draw.rectangle([x0 - t, y0 - t, x1 + t, y1 + t], outline=(214, 48, 42))
            return _pil_to_flowable(img, max_w, max_h)
        except Exception:  # noqa: BLE001
            pass
    pages = meta.get("page_images") or []
    if pages and os.path.exists(pages[0]):
        try:
            return _pil_to_flowable(Image.open(pages[0]).convert("RGB"), max_w, max_h)
        except Exception:  # noqa: BLE001
            pass
    return None


def _crop_block(crops, cap_style):
    """Flowables for a finding's red-flag crops: images in a two-column grid,
    each with its caption underneath. Missing files are skipped."""
    cells = []
    for crop in crops:
        path = crop.get("path")
        if not path or not os.path.exists(path):
            continue
        try:
            img = _pil_to_flowable(Image.open(path).convert("RGB"), 84 * mm, 55 * mm)
        except Exception:  # noqa: BLE001
            continue
        cells.append([img, Paragraph(str(crop.get("caption", "")), cap_style)])
    if not cells:
        return []
    rows = []
    for i in range(0, len(cells), 2):
        row = cells[i:i + 2]
        if len(row) < 2:
            row.append("")
        rows.append(row)
    table = Table(rows, colWidths=[88 * mm, 88 * mm])
    table.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 2),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    return [Spacer(1, 3), table]


def render_pdf(case):
    """Build the case report PDF and return it as bytes."""
    _register_fonts()
    rep = build_report(case)
    dp = rep["decision_page"]
    band = dp["verdict_band"]
    band_color = _BAND_COLOR.get(band, "#8A5A00")

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4,
        leftMargin=16 * mm, rightMargin=16 * mm, topMargin=14 * mm, bottomMargin=14 * mm,
        title=f"Assay check report: {rep.get('label', '')}",
        author="Assay Check", subject="Document verification report")

    ink = _c("ink")
    muted = _c("muted")
    title_style = ParagraphStyle("t", fontName=_font("Fraunces-SemiBold"), fontSize=24,
                                 textColor=ink, leading=28, spaceAfter=2)
    h1_style = ParagraphStyle("h1", fontName=_font("Fraunces-SemiBold"), fontSize=15,
                              textColor=ink, leading=18, spaceBefore=4, spaceAfter=4)
    sub_style = ParagraphStyle("s", fontName=_font("Inter"), fontSize=9,
                               textColor=muted, leading=12.5)
    body = ParagraphStyle("b", fontName=_font("Inter"), fontSize=9,
                          textColor=ink, leading=12.5)
    small = ParagraphStyle("sm", fontName=_font("Inter"), fontSize=8,
                           textColor=muted, leading=11)
    mono = ParagraphStyle("m", fontName=_font("JetBrainsMono"), fontSize=7.5,
                          textColor=muted, leading=10)
    cap = ParagraphStyle("cap", fontName=_font("Inter"), fontSize=8,
                         textColor=muted, leading=10.5, spaceBefore=2)

    def P(text, style=body):
        st = ParagraphStyle("dyn", parent=style, fontName=_pick_font(str(text)))
        return Paragraph(str(text), st)

    story = []
    counts = dp["counts"]

    # ================= PAGE 1: THE DECISION PAGE =================
    brand_tbl = Table([[Paragraph("ASSAY", ParagraphStyle(
        "brand", fontName=_font("Fraunces-SemiBold"), fontSize=12,
        textColor=ink, leading=14))],
        [Paragraph("Check report", sub_style)]], colWidths=[178 * mm])
    brand_tbl.setStyle(TableStyle([
        ("LINEBELOW", (0, 0), (-1, -1), 1.2, _c("accent")),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 0),
    ]))
    story.append(brand_tbl)
    story.append(Spacer(1, 8))

    story.append(Paragraph(f"Checks / {rep.get('label', 'Untitled case')}", mono))
    story.append(Spacer(1, 4))
    story.append(Paragraph(dp["verdict_headline"], ParagraphStyle(
        "h1dyn", parent=title_style, fontName=_pick_font(dp["verdict_headline"]))))
    story.append(P(dp["why"], sub_style))
    story.append(Spacer(1, 6))

    action_label = {"approve": "Approve", "ask for the original": "Ask for the original",
                    "escalate": "Escalate"}.get(dp["recommended_action"], dp["recommended_action"])
    counts_line = (f"{counts.get('fail', 0)} failing checks, {counts.get('warn', 0)} warnings "
                   f"across {len(case.get('files', []))} file(s)")
    verdict_tbl = Table(
        [[f"{dp['risk_score']}",
          Paragraph(f"<b>{action_label}</b><br/>{counts_line}",
                    ParagraphStyle("v", fontName=_font("Inter"), fontSize=10,
                                   textColor=colors.white, leading=14))],
         [Paragraph("out of 100<br/>risk score", ParagraphStyle(
             "vs", fontName=_font("Inter"), fontSize=7.5,
             textColor=colors.white, leading=10)), ""]],
        colWidths=[42 * mm, 136 * mm])
    verdict_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(band_color)),
        ("FONTNAME", (0, 0), (0, 0), _font("Fraunces-SemiBold")),
        ("FONTSIZE", (0, 0), (0, 0), 30),
        ("TEXTCOLOR", (0, 0), (-1, -1), colors.white),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("SPAN", (0, 1), (1, 1)),
    ]))
    story.append(verdict_tbl)
    story.append(Spacer(1, 10))

    # Coverage on page 1, compact.
    story.append(P("Coverage: what ran and what could not", h1_style))
    cov_rows = []
    for c in dp["coverage"]:
        state = "ran" if c["state"] == "ran" else "couldn't check"
        cov_rows.append([P(c["layer"], small), P(state, small), P(c.get("detail", ""), small)])
    cov_tbl = Table([["Layer", "Status", "Detail"]] + cov_rows,
                    colWidths=[52 * mm, 26 * mm, 100 * mm], repeatRows=1)
    cov_styles = [
        ("FONTNAME", (0, 0), (-1, 0), _font("Inter-SemiBold")),
        ("FONTSIZE", (0, 0), (-1, -1), 7.5),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#DDD6C5")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EDE9DE")),
    ]
    for i, c in enumerate(dp["coverage"], start=1):
        if c["state"] != "ran":
            cov_styles.append(("TEXTCOLOR", (1, i), (1, i), colors.HexColor("#5B6470")))
    cov_tbl.setStyle(TableStyle(cov_styles))
    story.append(cov_tbl)
    story.append(Spacer(1, 10))

    # Top findings on page 1.
    if dp["top_findings"]:
        story.append(P("Top findings", h1_style))
        for f in dp["top_findings"]:
            status = f.get("status", "info")
            scol = _STATUS_COLOR.get(status, "info")
            row = Table([[P(f"<b>{f.get('check', '')}</b> [{status.upper()}]", body), ""],
                         [P(f"why it matters: {f.get('why', '')}", small),
                          P(f"resolve: {f.get('resolution', '')}", small)]],
                        colWidths=[89 * mm, 89 * mm])
            row.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), _c(scol)),
                ("TEXTCOLOR", (0, 0), (0, 0), colors.white),
                ("SPAN", (0, 0), (1, 0)),
                ("SPAN", (0, 1), (1, 1)),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LINEABOVE", (0, 0), (-1, 0), 0.4, colors.HexColor("#DDD6C5")),
            ]))
            story.append(row)
            story.append(Spacer(1, 3))

    story.append(Paragraph(
        f"Report ID {rep.get('report_id', '')} &middot; generated {rep.get('generated_utc', '')} "
        f"&middot; case received {rep.get('case_created_utc', '')}", mono))
    story.append(PageBreak())

    # ================= FINDINGS WITH EVIDENCE =================
    story.append(P("Findings, worst first", h1_style))
    story.append(P("Each finding states what was found, why it matters, the evidence, "
                   "the source and timestamp, the confidence level and what would "
                   "resolve it.", sub_style))
    story.append(Spacer(1, 6))

    for i, f in enumerate(rep["findings"], start=1):
        status = f.get("status", "info")
        scol = _STATUS_COLOR.get(status, "info")
        head = Table([[P(f"{i}. {f.get('check', '')}", body),
                       Paragraph(status.upper(), ParagraphStyle(
                           "st", fontName=_font("Inter-SemiBold"), fontSize=8,
                           textColor=colors.white, leading=10, alignment=2))]],
                     colWidths=[150 * mm, 28 * mm])
        head.setStyle(TableStyle([
            ("BACKGROUND", (1, 0), (1, 0), _c(scol)),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (-1, -1), 0),
            ("TOPPADDING", (0, 0), (-1, -1), 2),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
        ]))
        story.append(head)
        story.append(P(f"what: {f.get('what', '')}", body))
        story.append(P(f"why it matters: {f.get('why', '')}", small))
        ev = f.get("evidence") or {}
        if ev.get("raw_value"):
            story.append(P(f"evidence (raw value): {ev['raw_value']}", mono))
        if ev.get("note"):
            story.append(P(f"evidence: {ev['note']}", cap))
        story.extend(_crop_block(ev.get("crops") or [], cap))
        story.append(P(f"source: {f.get('source', '')} | {f.get('timestamp', '')} "
                       f"| confidence: {f.get('confidence', 'medium')}", mono))
        story.append(P(f"what would resolve it: {f.get('resolution', '')}", small))
        story.append(Spacer(1, 6))

    # ================= EVIDENCE IMAGES =================
    story.append(PageBreak())
    story.append(P("Document evidence", h1_style))
    for fr in case.get("files", []):
        meta = fr.get("meta") or {}
        story.append(P(meta.get("name", "file"), h1_style))
        story.append(P(f"SHA-256 {meta.get('sha256', 'n/a')}", mono))
        fl = _annotated_document(fr, 150 * mm, 120 * mm)
        if fl is not None:
            bbox = _get_bbox(fr)
            story.append(fl)
            caption = ("Red box: the region Error Level Analysis flagged as recompressing "
                       "differently. Scans and re-compression can also shift ELA, so treat it "
                       "as a strong hint, not proof." if bbox else
                       "Rendered page of the submitted document." if (meta.get("page_images") or [])
                       else "Document image as submitted.")
            story.append(Paragraph(caption, cap))
            story.append(Spacer(1, 4))
        # For PDF cases embed the remaining rendered pages too (capped at 3).
        pages = meta.get("page_images") or []
        for extra in pages[1:3]:
            if os.path.exists(extra):
                try:
                    story.append(_pil_to_flowable(Image.open(extra).convert("RGB"),
                                                  120 * mm, 95 * mm))
                    story.append(Spacer(1, 4))
                except Exception:  # noqa: BLE001
                    pass
        heat = meta.get("ela_evidence")
        if heat and os.path.exists(heat):
            try:
                story.append(Paragraph("Error Level Analysis heatmap (brighter = "
                                       "recompressed differently)", cap))
                story.append(_pil_to_flowable(Image.open(heat).convert("RGB"),
                                              150 * mm, 70 * mm))
            except Exception:  # noqa: BLE001
                pass
        story.append(Spacer(1, 8))

    story.append(PageBreak())

    # ================= CLAIMED VERSUS VERIFIED =================
    story.append(P("Claimed versus verified", h1_style))
    cv_rows = [["Claim", "What the document says", "Verdict", "What was found"]]
    cv_style = [
        ("FONTNAME", (0, 0), (-1, 0), _font("Inter-SemiBold")),
        ("FONTSIZE", (0, 0), (-1, -1), 7.5),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#DDD6C5")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EDE9DE")),
    ]
    verdict_color = {"match": "#2B7BB0", "mismatch": "#B3402A", "not found": "#8A5A00",
                     "possible match": "#8A5A00", "couldn't check": "#5B6470"}
    for r in rep["claimed_versus_verified"]:
        v = r.get("verdict", "couldn't check")
        cv_rows.append([P(r["item"], small),
                        P(str(r.get("claimed", "")), mono),
                        Paragraph(v, ParagraphStyle(
                            "cv", fontName=_font("Inter-SemiBold"), fontSize=7.5, leading=10,
                            textColor=colors.HexColor(verdict_color.get(v, "#5B6470")))),
                        P(r.get("verified", "") or r.get("detail", ""), small)])
    cv_tbl = Table(cv_rows, colWidths=[26 * mm, 46 * mm, 24 * mm, 82 * mm], repeatRows=1)
    cv_tbl.setStyle(TableStyle(cv_style))
    story.append(cv_tbl)
    story.append(Spacer(1, 10))

    # ================= BUSINESS =================
    biz = rep["business"]
    story.append(P("Business", h1_style))
    snap = biz["registry_snapshot"]
    sanc = biz["sanctions_screening"]
    names = biz["directors_owners"]["names"]
    snap_state = "checked" if snap["state"] == "checked" else "couldn't check"
    story.append(P(f"Registry snapshot: {snap_state}. {snap.get('detail', '')}", small))
    jur_block = biz.get("jurisdiction") or {}
    if jur_block.get("detected"):
        story.append(P(f"Jurisdiction: detected {jur_block.get('name')} "
                       f"({jur_block.get('confidence')} confidence). Signals: "
                       f"{'; '.join(jur_block.get('signals') or [])}. "
                       f"{jur_block.get('detail', '')}", small))
    else:
        story.append(P(f"Jurisdiction: undetermined. {jur_block.get('detail', '')}", small))
    story.append(P(f"Incorporation date: {biz['incorporation_date']}", small))
    story.append(P(f"Filings: {biz['filings']}", small))
    story.append(P(f"Directors and owners (extracted names): "
                   f"{', '.join(names) if names else 'none detected'}.", small))
    story.append(P(f"Ownership trace: {biz['directors_owners']['ownership_trace']}", small))
    story.append(P(f"Sanctions screening: list {sanc['list']}, {sanc['list_version']}. "
                   f"Names screened: {', '.join(sanc['names_screened']) or 'none detected'}.", small))
    for r in sanc["results"]:
        story.append(P(f"- [{r['status']}] {r['detail']}", small))
    if biz["possible_matches"]:
        story.append(P("Possible matches (shown, never silently accepted):", small))
        for p in biz["possible_matches"]:
            story.append(P(f"- {p['name']} vs SDN '{p['matched']}' at {p['similarity']} "
                           f"similarity. {p['reason']}", small))
    story.append(P(f"Adverse media: {biz['adverse_media']['state']}. "
                   f"{biz['adverse_media']['detail']}", small))
    story.append(Spacer(1, 10))

    # What this check did not verify (consolidated limits). The coverage table
    # on page 1 shows which layers ran; this is the single place a reader sees
    # the boundaries of the assessment and the step that resolves most of them.
    lim = rep.get("limitations") or {}
    lim_items = lim.get("items") or []
    if lim_items:
        story.append(P("What this check did not verify", h1_style))
        for x in lim_items:
            story.append(P(f"- {x}", small))
        story.append(P(lim.get("resolution", ""), small))
        story.append(Spacer(1, 10))

    # AI analyst opinion, if present.
    llm = rep.get("llm_analysis") or {}
    if llm.get("available"):
        story.append(P("AI analyst opinion", h1_style))
        story.append(P(f"Provider: {llm.get('provider', '')} | model: {llm.get('model', '')}. "
                       "It reads the extracted text, the findings and the document images; "
                       "it complements the rule-based score, it does not replace it.", small))
        story.append(P(llm.get("analysis", "").replace("\n", "<br/>"), small))
        story.append(Spacer(1, 8))

    # ================= AUDIT AND INTEGRITY =================
    audit = rep["audit"]
    story.append(P("Audit and integrity", h1_style))
    story.append(P(f"Report ID: {audit['report_id']}. Generated: {rep['generated_utc']}.", small))
    audit_rows = [["File", "SHA-256", "Received", "Received by"]]
    for f in audit["files"]:
        audit_rows.append([P(str(f["name"]), small), P(str(f["sha256"] or "n/a"), mono),
                           P(str(f.get("received_utc", "")), small),
                           P(str(f.get("received_by", "")), small)])
    audit_tbl = Table(audit_rows, colWidths=[40 * mm, 76 * mm, 34 * mm, 28 * mm], repeatRows=1)
    audit_tbl.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (-1, 0), _font("Inter-SemiBold")),
        ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#DDD6C5")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EDE9DE")),
    ]))
    story.append(audit_tbl)
    tools = audit["tools"]
    tools_str = ", ".join(f"{k} {v}" for k, v in tools.items())
    story.append(P(f"Counterparty: {audit['counterparty']}.", small))
    story.append(P(f"Tool versions: {tools_str}. Lists: OFAC SDN "
                   f"{audit['lists'].get('OFAC SDN', 'unknown')}.", small))
    dec = audit["decision"]
    recorded = ""
    if dec.get("recorded_decision"):
        recorded = (f" Recorded decision: {dec['recorded_decision']} by "
                    f"{dec['decided_by']} at {dec['decided_utc']}.")
    story.append(P(f"Decision: tool routing {dec['tool_routing_label']} "
                   f"({dec['tool_routing']}). {dec['note']}{recorded}", small))
    story.append(P(dec["reason"], small))
    story.append(Spacer(1, 10))

    story.append(Paragraph(
        "<b>How to read this.</b> " + rep["disclaimer"] + " Legitimate documents that "
        "were scanned, compressed or redacted can trip some checks, and skilled forgers "
        "can pass all of them. Every finding above is reproducible from the stored files "
        "and their SHA-256 hashes.",
        small))

    doc.build(story)
    return buf.getvalue()