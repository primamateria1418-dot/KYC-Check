"""The pipeline: intake, per-file forensics, OCR, validation, cross-file checks.

run_case() takes a label and a list of file paths that have already been saved
into the uploads directory, and returns the full case dict that gets stored.
"""
import os
import re
import time
import uuid

from . import intake, image_forensics, ocr, pdf_forensics, office_meta, region, red_flags
from .consistency import compare_across_files, extract_names
from .scoring import ROUTING_LABEL, ROUTING_NOTE, score_case
from .validators import validate_text

STATUS_ORDER = {"fail": 0, "warn": 1, "info": 2, "pass": 3}

# Editor signatures scanned for in the raw encoded bytes of an embedded image,
# before PIL re-encodes it and drops any software marker it carried.
_EDITOR_SIGNATURES = (b"Adobe", b"Photoshop", b"GIMP", b"Paint.NET", b"Affinity",
                      b"Corel", b"Inkscape", b"Snagit", b"Canva", b"Figma", b"Sketch")


def _extract_pdf_images(path, evidence_dir):
    """Pull the embedded raster images (a logo, a signature, a stamp) out of a
    PDF so the image tamper checks can inspect them. In an otherwise text-only
    document these are where edits hide, and the old pipeline skipped them.

    Returns a list of records: {path, page, index, width, height, editors}.
    Never raises: a PDF with no extractable images simply returns an empty list.
    """
    extracted = []
    try:
        from pypdf import PdfReader
        reader = PdfReader(path)
    except Exception:  # noqa: BLE001
        return extracted
    stem = os.path.splitext(os.path.basename(path))[0]
    try:
        os.makedirs(evidence_dir, exist_ok=True)
    except Exception:  # noqa: BLE001
        pass
    for page_idx, page in enumerate(reader.pages):
        try:
            images = list(page.images)
        except Exception:  # noqa: BLE001
            continue
        for img_idx, image_file in enumerate(images):
            try:
                pil = image_file.image
                if pil is None:
                    continue
                pil = pil.convert("RGB")
            except Exception:  # noqa: BLE001
                continue
            w, h = pil.size
            if w < 48 or h < 48:  # skip tiny masks and bullet glyphs
                continue
            out = os.path.join(evidence_dir, f"{stem}_embed_p{page_idx + 1}_{img_idx + 1}.png")
            try:
                pil.save(out, "PNG")
            except Exception:  # noqa: BLE001
                continue
            rec = {"path": out, "page": page_idx + 1, "index": img_idx + 1,
                   "width": w, "height": h, "editors": []}
            try:
                raw = image_file.data or b""
                rec["editors"] = [s.decode("latin-1") for s in _EDITOR_SIGNATURES if s in raw]
            except Exception:  # noqa: BLE001
                pass
            extracted.append(rec)
    return extracted


def _add_embedded_findings(findings, emb_records, signals):
    """Add honest findings for the embedded images pulled out of a PDF: one per
    real signal, plus a coverage summary so the report never implies the pixel
    layer was skipped when it actually ran on the embedded images."""
    n = len(emb_records)
    checked = (f"Checked {n} embedded image(s) inside the PDF (logos, signatures, "
               "stamps) for pasted regions, noise that does not match the rest of "
               "the image, and editing-software traces.")
    editors = sorted({ed for rec in emb_records for ed in rec.get("editors", [])})
    if signals or editors:
        for s in signals:
            findings.append(intake.Finding(
                "Embedded image tamper check", "warn",
                f"Embedded image on page {s['page']}: {s['detail']}"))
        if editors:
            findings.append(intake.Finding(
                "Embedded image tamper check", "warn",
                "An embedded image inside the PDF carries a marker for "
                + ", ".join(editors) + " in its encoded data, so it was likely "
                "produced or last saved by an editing tool rather than a scanner "
                "or a camera."))
        findings.append(intake.Finding("Embedded image review", "info", checked))
    else:
        findings.append(intake.Finding(
            "Embedded image review", "info",
            checked + " None of them showed a tamper signal."))


def _material_coverage_gaps(files):
    """Material layers that could not run on this batch. Fed to scoring so an
    incompletely examined document is never routed 'clean': saying nothing looks
    off would overstate how much was actually checked. Single-file cross-file
    comparison and the never-wired adverse media source are disclosed in the
    report's coverage section but are not treated as material gaps here."""
    gaps = []
    if files and not any((fr.get("ocr") or {}).get("available") for fr in files):
        gaps.append("text extraction")
    imageable = False
    pixel_ran = False
    for fr in files:
        meta = fr.get("meta") or {}
        kind = meta.get("detected_kind")
        if kind in ("jpeg", "png", "webp", "tiff", "bmp", "heic") or meta.get("embedded_images"):
            imageable = True
        for f in fr.get("findings", []):
            chk = f.get("check", "")
            if chk in ("Error Level Analysis", "Noise consistency") or chk.startswith("Embedded image"):
                pixel_ran = True
    if imageable and not pixel_ran:
        gaps.append("pixel tamper forensics")
    return gaps


def _run_single_file(path, evidence_dir):
    """Returns (file_report dict)."""
    meta, findings = intake.intake_file(path)
    kind = meta["detected_kind"]
    ocr_result = {"available": False, "text": "", "lines": [], "reason": "Not attempted."}

    if kind == "pdf":
        pdf_meta, pdf_findings = pdf_forensics.analyze_pdf(path)
        findings.extend(pdf_findings)
        meta.update({k: v for k, v in pdf_meta.items() if v is not None})
        # Extract embedded text and render page images with pdfplumber.
        # pypdf garbles bilingual (e.g. Arabic/English) PDFs into runs of
        # symbols, so it stays only as a fallback when pdfplumber fails.
        # Text is extracted from every page (jurisdiction detection and the
        # text validators need the whole document), but only the first three
        # pages are rendered as evidence images.
        text = ""
        page_images = []
        pdf_words = []
        try:
            import pdfplumber
            stem = os.path.splitext(os.path.basename(path))[0]
            os.makedirs(evidence_dir, exist_ok=True)
            with pdfplumber.open(path) as pdf:
                for i, page in enumerate(pdf.pages):
                    try:
                        page_text = page.extract_text() or ""
                    except Exception:  # noqa: BLE001
                        page_text = ""
                    if page_text.strip():
                        text += page_text + "\n"
                    if i < 3:
                        try:
                            out_path = os.path.join(evidence_dir, f"{stem}_page_{i + 1}.png")
                            page.to_image(resolution=120).original.save(out_path, "PNG")
                            page_images.append(out_path)
                        except Exception:  # noqa: BLE001
                            pass
                        # Word positions in the page image's pixel space, so the
                        # red-flag crops can find the values a finding quotes.
                        try:
                            scale = red_flags.RENDER_DPI / 72.0
                            for w in page.extract_words()[:1500]:
                                pdf_words.append({
                                    "text": w["text"], "page": i + 1,
                                    "box": [int(w["x0"] * scale), int(w["top"] * scale),
                                            int(w["x1"] * scale), int(w["bottom"] * scale)]})
                        except Exception:  # noqa: BLE001
                            pass
        except Exception:  # noqa: BLE001
            text = ""
        if not text.strip():
            try:
                from pypdf import PdfReader
                reader = PdfReader(path)
                text = "\n".join((page.extract_text() or "") for page in reader.pages)
            except Exception:  # noqa: BLE001
                pass
        if page_images:
            meta["page_images"] = page_images
        # Look inside the PDF: pull out the embedded raster images (a logo, a
        # signature, a stamp) and run the image tamper checks on each. In an
        # otherwise text-only document these are where edits hide.
        embedded = _extract_pdf_images(path, evidence_dir)
        if embedded:
            emb_records = []
            signals = []
            for e in embedded:
                rec = {"page": e["page"], "index": e["index"], "path": e["path"],
                       "size": f"{e['width']}x{e['height']}", "editors": e.get("editors", [])}
                try:
                    emb_meta, emb_findings = image_forensics.analyze_image(
                        e["path"], evidence_dir=evidence_dir, force_ela=True)
                except Exception:  # noqa: BLE001
                    emb_meta, emb_findings = {}, []
                if emb_meta.get("ela_evidence"):
                    rec["ela_evidence"] = emb_meta["ela_evidence"]
                if emb_meta.get("ela_band_bbox"):
                    rec["ela_band_bbox"] = emb_meta["ela_band_bbox"]
                rec_signals = []
                for f in emb_findings:
                    if f.status in ("warn", "fail") and f.check != "Image format":
                        signals.append({"page": e["page"], "check": f.check,
                                        "detail": f.detail})
                        rec_signals.append(f.detail)
                if rec_signals:
                    rec["signal"] = rec_signals[0]
                emb_records.append(rec)
            meta["embedded_images"] = emb_records
            _add_embedded_findings(findings, emb_records, signals)
        if text.strip():
            ocr_result = {"available": True, "text": text,
                          "lines": text.splitlines(), "reason": "Embedded PDF text."}
        elif page_images:
            # Scanned PDF (no text layer): OCR the rendered page images so the
            # text-dependent checks have something to read. Without this a scanned
            # document was completely blind: no names reached the sanctions screen,
            # no MRZ reached the validator, and no consistency check was possible.
            ocr_lines, ocr_parts, ocr_boxes = [], [], []
            for pi in page_images:
                try:
                    r = ocr.ocr_image(pi)
                except Exception:  # noqa: BLE001
                    continue
                if r.get("available") and r.get("text", "").strip():
                    ocr_parts.append(r["text"])
                    ocr_lines.extend(r.get("lines", []))
                    ocr_boxes.extend(r.get("boxes", []))
            if ocr_lines:
                ocr_result = {"available": True, "text": "\n".join(ocr_parts),
                              "lines": ocr_lines, "boxes": ocr_boxes,
                              "reason": "OCR of scanned PDF pages."}
    elif kind in ("jpeg", "png", "webp", "tiff", "bmp", "heic"):
        img_meta, img_findings = image_forensics.analyze_image(path, evidence_dir=evidence_dir)
        findings.extend(img_findings)
        meta.update({k: v for k, v in img_meta.items() if v is not None})
        ocr_result = ocr.ocr_image(path)
    elif kind in ("docx", "xlsx"):
        off_meta, off_findings = office_meta.analyze_office(path, kind)
        findings.extend(off_findings)
        meta.update(off_meta)
    else:
        findings.append(intake.Finding(
            "Specialised checks", "info",
            f"No forensics module for the '{kind}' type yet. Intake checks above still ran."))

    if ocr_result.get("available") and ocr_result.get("text", "").strip():
        findings.extend(validate_text(ocr_result["lines"]))
        names = extract_names(ocr_result["lines"])
    else:
        names = []
        if ocr_result.get("reason") and ocr_result["reason"] != "Not attempted.":
            findings.append(intake.Finding(
                "OCR", "info", "OCR skipped: " + ocr_result["reason"]))

    # Cut each red flag out of the document as its own image for the PDF report.
    try:
        crops = red_flags.extract(
            meta, findings, evidence_dir, kind,
            ocr_boxes=ocr_result.get("boxes") if kind in ("jpeg", "png", "webp", "tiff", "bmp", "heic") else None,
            pdf_words=pdf_words if kind == "pdf" else None)
        if crops:
            meta["red_flags"] = crops
    except Exception:  # noqa: BLE001 - evidence is best effort, never break the case
        pass

    # Surface the embedded images that fired a signal as evidence crops too, so
    # the report shows the actual logo, signature or stamp it is talking about,
    # not just the text of the finding.
    try:
        emb_crops = []
        for rec in (meta.get("embedded_images") or []):
            if rec.get("signal") or rec.get("ela_band_bbox"):
                crop_path = rec.get("ela_evidence") or rec.get("path")
                if crop_path and os.path.exists(crop_path):
                    emb_crops.append({
                        "check": "Embedded image tamper check", "status": "warn",
                        "path": crop_path,
                        "caption": f"Embedded image, page {rec.get('page')}: "
                                   + (rec.get("signal") or "ELA-flagged region")[:130],
                    })
        if emb_crops:
            meta["red_flags"] = (meta.get("red_flags") or []) + emb_crops
    except Exception:  # noqa: BLE001
        pass

    findings.sort(key=lambda f: STATUS_ORDER.get(f.status, 9))
    return {
        "meta": meta,
        "findings": [f.to_dict() for f in findings],
        "ocr": {
            "available": ocr_result.get("available", False),
            "text_preview": (ocr_result.get("text") or "")[:1200],
            "reason": ocr_result.get("reason"),
        },
        "names": names,
        "ocr_lines": ocr_result.get("lines", []),
    }


def run_case(label, saved_paths, case_id=None, online=False):
    """Run the whole pipeline over a batch of related files."""
    case_id = case_id or uuid.uuid4().hex[:12]
    base = os.path.dirname(saved_paths[0]) if saved_paths else "."
    evidence_dir = os.path.join(base, "evidence", case_id)
    os.makedirs(evidence_dir, exist_ok=True)

    files = []
    per_file_names = []
    for path in saved_paths:
        report = _run_single_file(path, evidence_dir)
        files.append(report)
        per_file_names.append((report["meta"]["name"], report["names"]))

    cross_findings = compare_across_files(per_file_names)

    # Jurisdiction detection runs on the case's combined extracted text. It is
    # offline and always runs, so the report can name the right regional
    # authority and skip the wrong one. UAE documents also get their
    # identifiers format-checked here (no live UAE registry API is wired).
    combined_text = "\n".join(ln for fr in files for ln in fr.get("ocr_lines", []))
    jurisdiction = region.detect_jurisdiction(combined_text)
    region_findings = []
    if jurisdiction and jurisdiction.get("code") == "AE":
        region_findings = [f.to_dict() for f in
                           region.validate_uae_identifiers(combined_text)]

    online_findings = []
    if online:
        from . import online as online_mod
        leis, vats, companies, people = _collect_online_inputs(files)
        region_ids = _collect_region_ids(files)
        online_findings = [f.to_dict() for f in
                           online_mod.run_online_checks(leis, vats, companies, people,
                                                        jurisdiction=jurisdiction,
                                                        region_ids=region_ids)]
        if not online_findings:
            online_findings.append(intake.Finding(
                "Online checks", "info",
                "Online registry checks were requested, but no LEI, VAT number, "
                "company name or person name was detected in the documents."
            ).to_dict())

    all_findings = [f for fr in files for f in fr["findings"]] + \
                   [f.to_dict() for f in cross_findings] + \
                   region_findings + online_findings
    material_gaps = _material_coverage_gaps(files)
    score, routing, counts = score_case(all_findings, material_gaps=material_gaps)

    return {
        "case_id": case_id,
        "label": label or "Untitled case",
        "created_utc": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "online_requested": bool(online),
        "jurisdiction": jurisdiction,
        "region_findings": region_findings,
        "files": files,
        "cross_findings": [f.to_dict() for f in cross_findings],
        "online_findings": online_findings,
        "risk_score": score,
        "routing": routing,
        "routing_label": ROUTING_LABEL[routing],
        "routing_note": ROUTING_NOTE[routing],
        "counts": counts,
        "ocr_engine": ocr.engine_name(),
    }


LEGAL_SUFFIX_RE = re.compile(
    r"\b(LTD|LIMITED|LLC|GMBH|S\.?\s?R\.?\s?L|S\.?\s?A\.?\s?(de\s?)?(c\.?\s?v)?|AG|NV|B\.?\s?V|PTY|PTE|INC|CORPORATION|COMPANY|PLC|LLP|EIRL|S\.?\s?C|Sp\.?\s?z\.?\s?o\.?\s?o\.?)\b",
    re.IGNORECASE)
LEI_RE = re.compile(r"\b([0-9A-Z]{20})\b")
VAT_RE = re.compile(r"\b([A-Z]{2})(\d{9,12})\b")

# Regional identifier shapes for the CH/HK/SG company registers. A Swiss UID is
# CHE + 9 digits (separators optional). An HK BRN is 8 alphanumeric characters
# (optionally with a -NNN branch suffix) or appears after a BRN/UBI label. A
# Singapore UEN is 8-9 digits plus a letter, or the letter+digits new format,
# or appears after a UEN label.
UID_RE = re.compile(r"\bCHE[-\s]?(\d{3})\.?(\d{3})\.?(\d{3})\b", re.IGNORECASE)
HK_BRN_LABEL_RE = re.compile(
    r"\b(?:brn|ubi|unique\s+business\s+identifier|business\s+registration\s+(?:number|no))"
    r"\s*[:#.\-]?\s*([0-9A-Z]{6,10}(?:-\d{3})?)", re.IGNORECASE)
HK_BRN_SHAPE_RE = re.compile(r"\b((?:\d{8}|[A-Z]\d{7})(?:-\d{3})?)\b")
HK_CONTEXT_RE = re.compile(
    r"\b(?:brn|ubi|hong\s+kong|hk|companies\s+registry|icris)\b", re.IGNORECASE)
SG_UEN_LABEL_RE = re.compile(
    r"\b(?:uen|unique\s+entity\s+number)\s*[:#.\-]?\s*([0-9A-Z]{8,10})", re.IGNORECASE)
SG_UEN_SHAPE_RE = re.compile(r"\b(?:\d{8,9}[A-Z]|[A-Z]\d{2}[A-Z]{2}\d{4}[A-Z])\b")
SG_CONTEXT_RE = re.compile(
    r"\b(?:uen|acra|bizfile|singapore|unique\s+entity\s+number)\b", re.IGNORECASE)


def _collect_online_inputs(files):
    """Pull LEI, VAT, company and person candidates out of the case text."""
    leis, vats, companies, people = set(), set(), set(), set()
    for fr in files:
        for ln in fr.get("ocr_lines", []):
            for m in LEI_RE.finditer(ln):
                leis.add(m.group(1))
            for m in VAT_RE.finditer(ln):
                vats.add((m.group(1), m.group(2)))
            if LEGAL_SUFFIX_RE.search(ln):
                cleaned = re.sub(r"^[A-Za-z ]{3,20}:\s*", "", ln.strip())
                if cleaned:
                    companies.add(cleaned)
        people.update(fr.get("names", []))
    return sorted(leis), sorted(vats), sorted(companies), sorted(people)


def _collect_region_ids(files):
    """Pull Swiss UID, HK BRN and Singapore UEN candidates out of the case text.

    These feed the jurisdiction-aware regional register lookups in online.py
    (Zefix, HK Companies Registry open data, ACRA via data.gov.sg). Identifiers
    are normalised to the form the registers expect: a Swiss UID becomes
    CHEXXXXXXXXX, an HK BRN loses any -NNN branch suffix. A bare 8-digit number
    only counts as an HK BRN on a line that also carries HK context, because
    8-digit runs are too common to trust anywhere else.
    """
    uids, brns, uens = set(), set(), set()
    for fr in files:
        for ln in fr.get("ocr_lines", []):
            for m in UID_RE.finditer(ln):
                uids.add("CHE" + "".join(m.groups()))
            labeled = False
            for m in HK_BRN_LABEL_RE.finditer(ln):
                brns.add(m.group(1).split("-")[0].upper())
                labeled = True
            if not labeled and HK_CONTEXT_RE.search(ln):
                for m in HK_BRN_SHAPE_RE.finditer(ln):
                    brns.add(m.group(1).split("-")[0].upper())
            for m in SG_UEN_LABEL_RE.finditer(ln):
                uens.add(m.group(1).upper())
            if SG_CONTEXT_RE.search(ln):
                for m in SG_UEN_SHAPE_RE.finditer(ln):
                    uens.add(m.group(0))
    return {"uids": sorted(uids), "brns": sorted(brns), "uens": sorted(uens)}


def finalize_case(case):
    """Recompute routing after extra findings (duplicate detection, the AI
    analyst's red flags) were attached."""
    all_findings = ([f for fr in case["files"] for f in fr["findings"]]
                    + case.get("cross_findings", [])
                    + case.get("region_findings", [])
                    + case.get("online_findings", [])
                    + case.get("llm_findings", []))
    material_gaps = _material_coverage_gaps(case.get("files", []))
    score, routing, counts = score_case(all_findings, material_gaps=material_gaps)
    case["risk_score"], case["routing"], case["counts"] = score, routing, counts
    case["routing_label"] = ROUTING_LABEL[routing]
    case["routing_note"] = ROUTING_NOTE[routing]


_KIND_MIME = {"pdf": "application/pdf", "jpeg": "image/jpeg", "png": "image/png",
              "webp": "image/webp", "tiff": "image/tiff", "bmp": "image/bmp",
              "heic": "image/heic", "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
              "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"}


def record_case_to_supabase(case, saved_paths, submitter_email="", counterparty_name="",
                            contact_id=None, source="assay-check-local"):
    """Optionally write a finished case to OUP Studio's Supabase.

    Silently inert when Supabase is not configured, so the standalone local
    tool keeps working with no setup. Returns a small status dict that the
    caller can surface in the report.
    """
    from .supabase_store import SupabaseRecorder
    rec = SupabaseRecorder()
    if not rec.enabled:
        return {"enabled": False, "reason": "supabase not configured"}
    files = []
    for fr, path in zip(case.get("files", []), saved_paths):
        meta = fr.get("meta", {})
        kind = meta.get("detected_kind") or ""
        files.append({
            "path": path,
            "filename": meta.get("name"),
            "detected_type": kind,
            "mime": _KIND_MIME.get(kind, "application/octet-stream"),
            "sha256": meta.get("sha256"),
            "size_bytes": meta.get("size"),
            "findings": fr.get("findings"),
        })
    result = rec.record_case(case, files, submitter_email=submitter_email,
                             counterparty_name=counterparty_name,
                             contact_id=contact_id, source=source)
    case["supabase"] = result
    return result


def add_llm_analysis(case):
    """Attach the swappable LLM analyst opinion to a finished case and fold its
    red flags into the findings and the routing.

    Provider comes from llm_config.json (gufo by default, groq on swap).
    Never blocks the run: on failure the case just carries available=False.
    The analyst is corroborating opinion, so its flags are added as findings
    and can move the routing toward review, but they never override a hard
    forensic fail on their own and never erase one.
    """
    from . import llm
    case["llm_analysis"] = llm.analyze_case(case)
    analysis = (case.get("llm_analysis") or {}).get("analysis") or ""
    case["llm_findings"] = []
    case["llm_overall"] = ""
    if (case.get("llm_analysis") or {}).get("available") and analysis:
        overall, flags = llm.parse_overall_and_flags(analysis)
        case["llm_overall"] = overall
        for flag in flags:
            case["llm_findings"].append(intake.Finding(
                "AI analyst", "warn", flag[:400]).to_dict())
        # Re-score with the analyst's findings folded in, then apply its own
        # overall verdict: if it says review or escalate and the rule-based
        # routing came out cleaner than that, lift it to review.
        finalize_case(case)
        if overall in ("review", "escalate") and case.get("routing") == "clean":
            case["routing"] = "review"
            case["routing_label"] = ROUTING_LABEL["review"]
            case["routing_note"] = ROUTING_NOTE["review"]
    return case["llm_analysis"]