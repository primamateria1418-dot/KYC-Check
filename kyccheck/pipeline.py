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
        if text.strip():
            ocr_result = {"available": True, "text": text,
                          "lines": text.splitlines(), "reason": "Embedded PDF text."}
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
    score, routing, counts = score_case(all_findings)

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
    """Recompute routing after extra findings (duplicate detection) were attached."""
    all_findings = ([f for fr in case["files"] for f in fr["findings"]]
                    + case.get("cross_findings", [])
                    + case.get("region_findings", [])
                    + case.get("online_findings", []))
    score, routing, counts = score_case(all_findings)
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
    """Attach the swappable LLM analyst opinion to a finished case.

    Provider comes from llm_config.json (gufo by default, groq on swap).
    Never blocks the run: on failure the case just carries available=False.
    """
    from . import llm
    case["llm_analysis"] = llm.analyze_case(case)
    return case["llm_analysis"]