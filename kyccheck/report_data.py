"""The report data layer: one enriched structure that all three report
formats (on-screen HTML, downloadable PDF, JSON) render from.

build_report(case) turns a stored case into the shape the product spec asks
for: a decision page (verdict band, score, one plain sentence on why, the
recommended action, layer coverage with honest three-state statuses), the
findings worst first with evidence, source, confidence and a resolution for
each, a claimed-versus-verified table, a business section and an audit and
integrity section.

Three states stay distinct everywhere: 'clear' (a check ran and passed),
'not found' (a check ran and found nothing / a mismatch) and 'couldn't
check' (the check could not run, with the reason stated). A check that could
not run never looks like a pass.
"""
from __future__ import annotations

import importlib.metadata
import os
import re
import sys
import time

BAND_BY_ROUTING = {"clean": "low", "review": "review", "escalate": "high"}

_HEADLINE = {
    "clean": "No red flags found",
    "review": "Review recommended",
    "escalate": "Escalate, likely problems",
}

_ACTION_BY_ROUTING = {
    "clean": "approve",
    "review": "ask for the original",
    "escalate": "escalate",
}

_SEVERITY = {"fail": 0, "warn": 1, "info": 2, "pass": 3}

_BBOX_RE = re.compile(r"roughly (\d+)x(\d+)px at \((\d+),(\d+)\)")

# The regional company registers wired for CH/HK/SG documents. These check
# names must match the strings online.py reports so the report layer can name
# which register was actually used for a document.
_REGIONAL_CHECK_BY_CODE = {
    "CH": "Zefix (Swiss commercial register)",
    "HK": "HK Companies Registry open data",
    "SG": "ACRA via data.gov.sg",
}
_REGIONAL_CHECK_NAMES = set(_REGIONAL_CHECK_BY_CODE.values())

# Per-check enrichment: why it matters in plain words, a confidence level and
# what would resolve it. The detail string carries the raw evidence.
_CHECK_META = {
    "PEP and sanctions cross-check": dict(
        why="The name is screened against OpenSanctions, an aggregate of politically "
            "exposed person, sanctions, crime and disqualification records from many "
            "official and open sources. A close match is a possible hit to review, "
            "not proof, because fuzzy name matching produces false positives.",
        confidence="medium",
        resolution="Verify the matched person or company manually against the cited "
                   "source, and confirm it is the same individual, before acting.",
        source="OpenSanctions /match API"),
    "Adverse media": dict(
        why="Public news is searched for adverse mentions of each extracted "
            "principal. The search matches on the name string, so for a common "
            "name the hits can be different people. Every hit is a lead to "
            "verify, shown with its link, and is never silently accepted or "
            "dropped.",
        confidence="low",
        resolution="Open each linked headline and confirm it is about the same "
                   "person before treating it as adverse.",
        source="Google News RSS search (keyless)"),
    "Error Level Analysis": dict(
        why="A contiguous region recompresses differently from the rest of the image. "
            "That is the signature of a pasted or edited area, though scans and "
            "re-compression can also shift ELA.",
        confidence="medium",
        resolution="Request the original file from the issuer, or compare against a "
                   "known-clean copy of the same document.",
        source="Error Level Analysis (this tool)"),
    "Authoring software": dict(
        why="The file's metadata names the software that produced it. The check "
            "categorises what it finds: a genuine image, PDF or design editor is a "
            "strong signal of editing, an office suite is moderate context, and a "
            "system export or library is weak context and is not called an editor. "
            "The finding names the specific tool and how strongly it weighs.",
        confidence="high",
        resolution="Ask the issuer for the file exactly as their system produced it.",
        source="PDF Producer / Creator metadata"),
    "Editing software": dict(
        why="The image's EXIF Software field names the software that touched it. The "
            "check categorises what it finds and names the specific tool: a genuine "
            "image editor is a strong signal of editing, a camera or system string is "
            "weak context, not proof of tampering.",
        confidence="high",
        resolution="Ask for the original file as captured or scanned.",
        source="EXIF Software metadata"),
    "PDF revisions": dict(
        why="Each extra generation marker means the file was re-saved after it was "
            "first written. Fine for a form, suspicious for a certificate.",
        confidence="medium",
        resolution="Ask for the original file from the issuer.",
        source="PDF byte structure (%%EOF generations)"),
    "Document dates": dict(
        why="The file's own creation and modification dates disagree, or look "
            "implausible. Editors often strip or rewrite these dates.",
        confidence="medium",
        resolution="Ask the issuer when and how the file was produced.",
        source="PDF metadata dates"),
    "MRZ check digits": dict(
        why="The machine readable zone carries check digits. Typed or regenerated "
            "MRZs almost always fail them, so a failure here means the zone was "
            "rewritten or the document reissued.",
        confidence="high",
        resolution="Request a fresh scan of the document and re-check.",
        source="OCR of the machine readable zone"),
    "MRZ vs visual zone": dict(
        why="The document number printed in the visual zone does not match the "
            "machine readable zone, so one of the two was regenerated or swapped.",
        confidence="high",
        resolution="Request the original document from the issuer.",
        source="OCR text comparison"),
    "IBAN": dict(
        why="IBANs carry a mod-97 checksum. Typos and fabricated numbers fail it, "
            "so a failure means the number as written is not a valid IBAN.",
        confidence="high",
        resolution="Re-check the number against the source account document.",
        source="IBAN checksum (mod-97)"),
    "Date sanity": dict(
        why="The text contains calendar dates that are impossible or in the future. "
            "Future dates are often expiry dates, impossible ones are typos or edits.",
        confidence="medium",
        resolution="Confirm the dates with the issuer.",
        source="Date extraction from document text"),
    "Arithmetic": dict(
        why="The stated figures do not add up: gross minus deductions does not equal "
            "the stated net. Edited numbers break this.",
        confidence="high",
        resolution="Recompute from the issuer's own statement and compare.",
        source="Arithmetic check on extracted amounts"),
    "Cross-file consistency": dict(
        why="Documents submitted as one set should name the same people. A mismatch "
            "means either OCR misread something or the files belong to different "
            "people.",
        confidence="medium",
        resolution="Confirm with the submitter that these files belong together.",
        source="Name comparison across the case files"),
    "Duplicate detection": dict(
        why="This file is byte for byte identical to one from an earlier case, so "
            "the same document was submitted more than once.",
        confidence="high",
        resolution="Confirm with the submitter whether a resubmission is expected.",
        source="SHA-256 comparison against stored cases"),
    "Embedded image tamper check": dict(
        why="A raster image embedded inside the PDF (a logo, a signature, a "
            "stamp) was checked for pasted regions, noise that does not match "
            "the rest of the image, and editing-software traces. In a text-only "
            "document these images are where edits hide.",
        confidence="medium",
        resolution="Request the original file from the issuer, or a clean scan "
                   "of the page the image sits on.",
        source="Embedded image forensics (this tool)"),
    "Embedded image review": dict(
        why="The PDF carried embedded raster images, so the pixel-level checks "
            "were run on them rather than skipped. This records that they were "
            "examined.",
        confidence="high",
        resolution="No action needed; this is a coverage note.",
        source="Embedded image forensics (this tool)"),
    "AI analyst": dict(
        why="The AI analyst reviewed the document and raised this as a concern. "
            "It is corroborating opinion layered on top of the deterministic "
            "checks, never a substitute for them.",
        confidence="medium",
        resolution="Weigh this against the deterministic findings and decide "
                   "whether to ask the issuer for the original.",
        source="AI analyst opinion (LLM)"),
    "File type": dict(
        why="The file's content does not match what its extension claims. Renamed "
            "files are a common way to disguise formats.",
        confidence="high",
        resolution="Ask for the file in its original format.",
        source="Magic byte signature check"),
    "File integrity": dict(
        why="The file is empty or far too small for its type, so it may be "
            "truncated or a placeholder.",
        confidence="high",
        resolution="Ask for the file to be sent again.",
        source="File size check"),
    "GLEIF LEI": dict(
        why="The LEI on the document is checked against the global LEI registry. A "
            "number that does not resolve, or resolves to a different entity, is a "
            "direct mismatch.",
        confidence="high",
        resolution="Ask the issuer to confirm the legal entity name and LEI.",
        source="GLEIF LEI registry (live)"),
    "VIES VAT": dict(
        why="The VAT number is checked against the EU VIES register. An invalid "
            "number is malformed or not registered in any EU member state system.",
        confidence="high",
        resolution="Ask for the VAT registration certificate from the issuer.",
        source="EU VIES register (live)"),
    "OFAC sanctions": dict(
        why="Names on the document are screened against the U.S. OFAC SDN list. A "
            "close match means the contact may be sanctioned; fuzzy matching also "
            "produces false positives, so a near miss is a hint, not a verdict.",
        confidence="medium",
        resolution="Review the match manually; if it stands, stop and escalate.",
        source="OFAC SDN list (cached)"),
    "Companies House": dict(
        why="The company name is checked against the UK register of companies. This "
            "check only runs when the document is a UK record, or when the "
            "jurisdiction could not be determined (then it runs as a labelled "
            "default). For a clearly non-UK document it is skipped with the reason "
            "stated, never presented as a pass.",
        confidence="high",
        resolution="Confirm the company number and status with Companies House.",
        source="Companies House (UK register)"),
    "Zefix (Swiss commercial register)": dict(
        why="The Swiss UID or company name is checked against Zefix, the index of "
            "the 26 cantonal commercial registers. A UID or name that does not "
            "resolve is a direct mismatch; a resolved entity is reported with its "
            "register status so an inactive entity is not read as active.",
        confidence="high",
        resolution="Confirm the entity and UID against the Zefix entry or the "
                   "cantonal commercial register extract.",
        source="Zefix, Swiss federal commercial register (live, keyless)"),
    "HK Companies Registry open data": dict(
        why="The BRN/UBI or company name is checked against the HK Companies "
            "Registry open data, first the live local register then the register "
            "of non-HK companies. It is updated daily, so a number that resolves "
            "in neither register is a mismatch.",
        confidence="high",
        resolution="Confirm the BRN and company status on the Companies Registry "
                   "e-Registry services (ICRIS).",
        source="HK Companies Registry open data (live, keyless)"),
    "ACRA via data.gov.sg": dict(
        why="The UEN or entity name is checked against ACRA corporate entity "
            "information published on data.gov.sg. This is a monthly snapshot, "
            "not a real-time register, so a miss carries that caveat rather than "
            "proving absence; a resolved entity is reported with its ACRA status.",
        confidence="medium",
        resolution="Confirm the UEN and entity status on BizFile (real-time) or "
                   "with ACRA directly.",
        source="ACRA Information on Corporate Entities via data.gov.sg (monthly)"),
    "UAE identifiers": dict(
        why="UAE trade licence documents carry identifiers with known shapes "
            "(Unified Registration No., Economic Licence No., Registry No.). Format "
            "and consistency checks catch typos and fabricated numbers, but they "
            "are not a live registry lookup.",
        confidence="medium",
        resolution="Confirm the numbers against the issuer's licence or the UAE "
                   "National Economic Register.",
        source="UAE identifier format checks (this tool)"),
    "UAE registry lookup": dict(
        why="A live UAE trade-licence lookup would confirm the licence is genuinely "
            "issued and active. No keyless UAE registry API exists, so this tool "
            "says so plainly rather than faking a result.",
        confidence="high",
        resolution="Wire the Dubai Pulse DED licence API (free key at "
                   "dubaipulse.gov.ae) or check the Dubai DED eServices licence "
                   "search manually.",
        source="No live UAE registry is wired (stated honestly)"),
    "Noise consistency": dict(
        why="Noise levels vary between image regions. Pasted or generated areas "
            "often carry a different noise signature.",
        confidence="medium",
        resolution="Compare against a known-clean copy of the same document.",
        source="Noise variance check (this tool)"),
    "Screenshot hint": dict(
        why="The dimensions match a common screen resolution and there is no camera "
            "metadata, so this looks like a screenshot rather than a scan or photo.",
        confidence="medium",
        resolution="Ask for a scan or photo of the physical document.",
        source="Dimension and EXIF analysis"),
    "Embedded JavaScript": dict(
        why="The PDF carries JavaScript. Scanned IDs and statements never need it; "
            "interactive forms sometimes do.",
        confidence="low",
        resolution="Ask what the form or tool does with the script.",
        source="PDF byte scan"),
    "Open action": dict(
        why="The PDF runs an action when opened. Unremarkable for forms, unusual "
            "for certificates.",
        confidence="low",
        resolution="No action needed unless the document type expects none.",
        source="PDF byte scan"),
    "Embedded files": dict(
        why="The PDF contains attachments, which can hide a second version of the "
            "document.",
        confidence="low",
        resolution="Open the attachments and check them separately.",
        source="PDF byte scan"),
    "Digital signature": dict(
        why="A signature field is present. Its presence alone does not prove "
            "validity; the certificate chain must be verified separately.",
        confidence="low",
        resolution="Verify the signature certificate with the issuer.",
        source="PDF byte scan"),
    "PDF structure": dict(
        why="The parser could not fully read the file structure, so some structural "
            "checks could not complete.",
        confidence="medium",
        resolution="Ask for the file to be re-exported or re-sent.",
        source="PDF structure parse"),
    "Audit hash": dict(
        why="The file's SHA-256 is recorded so the exact bytes reviewed can be "
            "re-verified later.",
        confidence="high",
        resolution="No action needed.",
        source="SHA-256 of the stored file"),
    "File type check": dict(
        why="Intake recorded what the file actually is.",
        confidence="high",
        resolution="No action needed.",
        source="Magic byte signature check"),
}

_DEFAULT_META = dict(
    why="See the finding detail for the raw evidence.",
    confidence="medium",
    resolution="Review the evidence and decide whether to ask the issuer for the "
               "original document.",
    source="Document forensics (this tool)",
)


def _version(dist_name):
    try:
        return importlib.metadata.version(dist_name)
    except Exception:  # noqa: BLE001
        return "unknown"


def _tool_versions(case):
    return {
        "python": sys.version.split()[0],
        "pdfplumber": _version("pdfplumber"),
        "pypdf": _version("pypdf"),
        "Pillow": _version("Pillow"),
        "reportlab": _version("reportlab"),
        "ocr_engine": case.get("ocr_engine") or "unknown",
    }


def _ofac_list_date():
    """Date of the cached OFAC SDN list, so the screening can be reproduced."""
    base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    path = os.path.join(base, "cache", "ofac_sdn.csv")
    if os.path.exists(path):
        return time.strftime("%Y-%m-%d", time.gmtime(os.path.getmtime(path)))
    return None


def _ela_bbox(fr):
    """Marker box for an ELA finding: stored meta, or parsed from the detail
    so cases generated before the bbox was stored still get a marker."""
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


def _evidence_for(fr, finding):
    """Evidence payload for one finding: an image reference where there is
    one (ELA heatmap, marked document, rendered PDF page), else the raw
    metadata value or the raw detail text."""
    meta = fr.get("meta") or {}
    check = finding.get("check", "")
    ev = {
        "image": None,
        "bbox": None,
        "raw_value": None,
        "note": None,
        # Cropped images of the red flag itself, made by red_flags.extract().
        "crops": [c for c in (meta.get("red_flags") or [])
                  if c.get("check") == check and c.get("path")],
    }
    if check == "Error Level Analysis":
        ev["image"] = meta.get("ela_evidence")
        ev["bbox"] = _ela_bbox(fr)
        ev["note"] = "ELA heatmap, brighter means the region recompressed differently"
    elif check == "Embedded image tamper check":
        embs = meta.get("embedded_images") or []
        pick = next((e for e in embs if e.get("ela_band_bbox") or e.get("ela_evidence")),
                    embs[0] if embs else None)
        if pick:
            ev["image"] = pick.get("ela_evidence") or pick.get("path")
            ev["bbox"] = pick.get("ela_band_bbox")
            ev["note"] = ("An embedded image from the PDF and its Error Level "
                          "Analysis heatmap; brighter means the region recompressed "
                          "differently")
    elif check in ("Authoring software",):
        val = meta.get("pdf_producer") or meta.get("pdf_creator")
        ev["raw_value"] = str(val) if val else None
        ev["note"] = "PDF Producer / Creator metadata value"
    elif check in ("Editing software",):
        exif = meta.get("exif") or {}
        ev["raw_value"] = exif.get("Software")
        ev["note"] = "EXIF Software metadata value"
    elif check == "Document dates":
        ev["raw_value"] = (str(meta.get("pdf_creator") or "") or None)
        ev["note"] = "PDF metadata dates"
    if ev["image"] is None and check in ("Authoring software", "Editing software",
                                          "Error Level Analysis", "PDF revisions",
                                          "Document dates"):
        pages = meta.get("page_images") or []
        if pages:
            ev["image"] = pages[0]
            ev["note"] = "Rendered first page of the document"
    if ev["image"] is None:
        pages = meta.get("page_images") or []
        if pages and finding.get("status") in ("fail", "warn"):
            ev["image"] = pages[0]
            ev["note"] = "Rendered first page of the document"
    if ev["crops"] and (ev["note"] or "").startswith("Rendered first page"):
        ev["note"] = None  # the crops below are the evidence, not the whole page
    return ev


def _enrich_finding(fr, finding):
    check = finding.get("check", "")
    meta = _CHECK_META.get(check, _DEFAULT_META)
    status = finding.get("status", "info")
    detail = finding.get("detail", "")
    # 'what was found' in one plain line: the first sentence of the detail.
    what = re.split(r"(?<=\.)\s", detail.strip(), maxsplit=1)[0].strip()
    out = {
        "check": check,
        "status": status,
        "what": what or detail,
        "detail": detail,
        "why": meta["why"],
        "source": meta["source"],
        "timestamp": "",  # filled by the caller from the case
        "confidence": meta["confidence"],
        "resolution": meta["resolution"],
        "file": (fr.get("meta") or {}).get("name") if fr else None,
        "evidence": _evidence_for(fr, finding) if fr else {},
    }
    return out


def _coverage(case):
    """Which layers ran, which could not, and why. Three honest states."""
    files = case.get("files", [])
    kinds = {(fr.get("meta") or {}).get("detected_kind") for fr in files}
    ocr_avail = any((fr.get("ocr") or {}).get("available") for fr in files)
    online_ran = bool(case.get("online_findings")) or bool(case.get("online_requested"))
    llm = case.get("llm_analysis") or {}
    cov = []

    def add(layer, state, detail=""):
        cov.append({"layer": layer, "state": state, "detail": detail})

    add("File integrity and metadata forensics", "ran",
        f"{len(files)} file(s) hashed and type-checked.")
    if "pdf" in kinds:
        add("PDF structure forensics", "ran", "Byte structure, revisions and metadata checked.")
    else:
        add("PDF structure forensics", "couldn't run", "No PDF in this batch.")
    has_embedded = any((fr.get("meta") or {}).get("embedded_images") for fr in files)
    if kinds & {"jpeg", "png", "webp", "tiff", "bmp", "heic"}:
        add("Pixel tamper forensics (ELA, noise)", "ran",
            "Error Level Analysis and noise checks ran on the image files.")
    elif has_embedded:
        n_emb = sum(len((fr.get("meta") or {}).get("embedded_images") or []) for fr in files)
        add("Pixel tamper forensics (ELA, noise)", "ran",
            f"Ran on the {n_emb} embedded image(s) inside the PDF (logos, "
            "signatures, stamps), which is where edits hide in a text-only "
            "document.")
    else:
        add("Pixel tamper forensics (ELA, noise)", "couldn't run",
            "Error Level Analysis needs a JPEG or PNG original or embedded "
            "images; this batch has neither.")
    if ocr_avail:
        add("Text extraction (OCR or embedded text)", "ran",
            "Text was extracted from the documents and fed to the validators.")
    else:
        add("Text extraction (OCR or embedded text)", "couldn't run",
            "No text could be extracted from any file in this batch.")
    if ocr_avail:
        add("Content validators (IBAN, MRZ, dates, arithmetic)", "ran",
            "Checksum and consistency validators ran on the extracted text.")
    else:
        add("Content validators (IBAN, MRZ, dates, arithmetic)", "couldn't run",
            "Nothing to validate: no text was extracted.")
    jur = case.get("jurisdiction")
    if ocr_avail and jur:
        add("Jurisdiction detection", "ran",
            f"Detected {jur.get('name')} ({jur.get('confidence')} confidence) from "
            "the document text: " + "; ".join(jur.get("signals", [])[:8]) + ".")
    elif ocr_avail:
        add("Jurisdiction detection", "ran",
            "The text was scanned for regional signals but none was strong enough, "
            "so the jurisdiction is undetermined and UK registry queries run as a "
            "labelled default.")
    else:
        add("Jurisdiction detection", "couldn't run",
            "No text was extracted, so no jurisdiction could be detected.")
    if len(files) >= 2:
        add("Cross-file consistency", "ran", "Names were compared across the case files.")
    else:
        add("Cross-file consistency", "couldn't run", "Only one file, nothing to compare.")
    if online_ran:
        jur_code = (jur or {}).get("code")
        if jur_code and jur_code != "GB":
            detail = ("GLEIF LEI, VIES VAT and OFAC SDN were queried. Companies House "
                      f"was skipped: the document is a {jur.get('name')} record and "
                      "the UK register is the wrong authority for it.")
            regional_ran = sorted({f.get("check") for f in case.get("online_findings", [])
                                   if f.get("check") in _REGIONAL_CHECK_NAMES})
            if regional_ran:
                detail += (" The matching regional register (" + ", ".join(regional_ran)
                           + ") was run for this document; its finding states the "
                           "outcome.")
            add("Online registry checks", "ran", detail)
        else:
            add("Online registry checks", "ran",
                "GLEIF LEI, VIES VAT, OFAC SDN and Companies House (if keyed) were "
                "queried.")
    else:
        add("Online registry checks", "couldn't run",
            "Not requested for this case, or no LEI, VAT number or company name was found.")
    ofac_ran = any(f.get("check") == "OFAC sanctions" for f in case.get("online_findings", []))
    if ofac_ran:
        add("Sanctions screening", "ran", "Names screened against the cached OFAC SDN list.")
    else:
        add("Sanctions screening", "couldn't run",
            "Online checks did not run, or no person names were detected.")
    os_findings = [f for f in case.get("online_findings", [])
                   if f.get("check") == "PEP and sanctions cross-check"]
    os_ran = any(
        not ("no API key" in f.get("detail", "")
             or "could not be reached" in f.get("detail", "")
             or "No principals or companies were extracted" in f.get("detail", ""))
        for f in os_findings)
    if os_ran:
        add("PEP and sanctions cross-check", "ran",
            "Extracted principals and companies were screened against OpenSanctions "
            "(politically exposed persons, sanctions, crime and disqualification "
            "records). Possible matches are listed with the reason, never silently "
            "accepted.")
    else:
        add("PEP and sanctions cross-check", "couldn't run",
            "The OpenSanctions PEP and sanctions cross-check did not produce results "
            "for this case (no API key, service unreachable, or nothing to screen). "
            "This is not a pass.")
    if llm.get("available"):
        add("AI analyst", "ran", f"Analyst opinion from {llm.get('provider')}/{llm.get('model')}.")
    else:
        add("AI analyst", "couldn't run",
            (llm.get("reason") or "No AI analyst opinion is attached to this case."))
    am_findings = [f for f in case.get("online_findings", [])
                   if f.get("check") == "Adverse media"]
    am_ran_cov = any(
        not ("could not be reached" in f.get("detail", "")
             or "No principals were extracted" in f.get("detail", ""))
        for f in am_findings)
    if am_ran_cov:
        add("Adverse media", "ran",
            "Public news was searched for adverse mentions of each extracted "
            "principal. Hits are presented as leads to verify, with their links, "
            "never silently accepted or dropped.")
    else:
        add("Adverse media", "couldn't run",
            "The adverse media news search did not produce results for this case "
            "(news service unreachable, or no principals to screen). This is not "
            "a pass.")
    return cov


def _claimed_versus_verified(case, names, companies, leis, vats, region_ids=None):
    """What the documents claim beside what the registries verified."""
    online = case.get("online_findings", [])
    online_ran = bool(online) or bool(case.get("online_requested"))
    jur = case.get("jurisdiction")
    jur_code = (jur or {}).get("code")

    def _verdict_for(identifier, checks):
        hits = [f for f in online if f.get("check") in checks and identifier and
                identifier.lower() in f.get("detail", "").lower()]
        if not hits:
            return "couldn't check", "No registry result for this value in this run."
        statuses = {f.get("status") for f in hits}
        detail = hits[0].get("detail", "")
        if "pass" in statuses:
            return "match", detail
        if "fail" in statuses:
            if "does not resolve" in detail or "No UK company found" in detail \
                    or "NOT valid" in detail:
                return "not found", detail
            return "mismatch", detail
        return "couldn't check", detail

    rows = []
    if jur:
        rows.append({
            "item": "Document jurisdiction",
            "claimed": jur.get("name"),
            "verified": ("Detected from the document text: "
                         + "; ".join(jur.get("signals", [])[:8]) + "."),
            "verdict": "match" if jur.get("confidence") == "high" else "possible match",
        })
    for lei in leis[:3]:
        v, d = _verdict_for(lei, {"GLEIF LEI"})
        rows.append({"item": "LEI", "claimed": lei, "verified": d, "verdict": v})
    for cc, vat in vats[:3]:
        full = cc + vat
        v, d = _verdict_for(full, {"VIES VAT"})
        rows.append({"item": "VAT number", "claimed": full, "verified": d, "verdict": v})
    for comp in companies[:3]:
        if jur_code and jur_code != "GB":
            regional_check = _REGIONAL_CHECK_BY_CODE.get(jur_code)
            if regional_check:
                v, d = _verdict_for(comp, {regional_check})
                if v == "couldn't check":
                    d = (f"The regional register for this document "
                         f"({regional_check}) was queried, but this exact company "
                         "name string produced no matching result; the lookup may "
                         "have used the document's identifier, or the name is "
                         "spelled differently in the register.")
                rows.append({"item": "Company name", "claimed": comp,
                             "verified": d, "verdict": v})
            else:
                rows.append({
                    "item": "Company name",
                    "claimed": comp,
                    "verified": (f"Companies House (UK register) not run: the document is a "
                                 f"{jur.get('name')} record, the UK register is the wrong "
                                 "authority for it. The correct regional registry was not "
                                 "queried, so this name is unverified."),
                    "verdict": "couldn't check",
                })
            continue
        v, d = _verdict_for(comp, {"Companies House"})
        rows.append({"item": "Company name", "claimed": comp, "verified": d, "verdict": v})
    # Regional identifier claims, matched against the register wired for the
    # detected jurisdiction (Swiss UID via Zefix, HK BRN via the Companies
    # Registry open data, Singapore UEN via the ACRA open data).
    regional_id_row = {
        "CH": ("uids", "Swiss UID (CHE)", _REGIONAL_CHECK_BY_CODE["CH"]),
        "HK": ("brns", "HK BRN / UBI", _REGIONAL_CHECK_BY_CODE["HK"]),
        "SG": ("uens", "Singapore UEN", _REGIONAL_CHECK_BY_CODE["SG"]),
    }
    if jur_code in regional_id_row:
        key, label, check = regional_id_row[jur_code]
        for ident in (region_ids or {}).get(key, [])[:2]:
            v, d = _verdict_for(ident, {check})
            rows.append({"item": label, "claimed": ident, "verified": d, "verdict": v})
    if names:
        screened = [f for f in online if f.get("check") == "OFAC sanctions"]
        if screened:
            fails = [f for f in screened if f.get("status") == "fail"]
            warns = [f for f in screened if f.get("status") == "warn"]
            if fails:
                verdict, note = "mismatch", fails[0].get("detail", "")
            elif warns:
                verdict, note = "possible match", warns[0].get("detail", "")
            else:
                verdict, note = "match", "Screened against the OFAC SDN list, no close match."
        else:
            verdict, note = "couldn't check", "Sanctions screening did not run for this case."
        rows.append({"item": "Directors / owners", "claimed": ", ".join(names[:6]),
                     "verified": note, "verdict": verdict})
    if not rows:
        rows.append({"item": "Identity claims", "claimed": "None detected in the documents",
                     "verified": "", "verdict": "couldn't check",
                     "detail": "No LEI, VAT number, company name or person name was "
                               "extracted, so there was nothing to verify."})
    if not online_ran:
        for r in rows:
            if r["verdict"] == "couldn't check" and not r.get("detail"):
                r["detail"] = "Online registry checks were not run for this case."
    return rows


def build_report(case):
    """Enrich a stored case into the full report structure. Never raises."""
    files = case.get("files", [])
    routing = case.get("routing", "review")
    band = BAND_BY_ROUTING.get(routing, "review")
    created = case.get("created_utc", "")

    # Collect the identifiers and names the online layer would have used.
    from .pipeline import _collect_online_inputs, _collect_region_ids
    leis, vats, companies, names = _collect_online_inputs(files)
    region_ids = _collect_region_ids(files)

    # Findings worst first, each enriched with evidence, source, confidence
    # and a resolution.
    enriched = []
    for fr in files:
        for f in fr.get("findings", []):
            item = _enrich_finding(fr, f)
            item["timestamp"] = created
            enriched.append(item)
    for f in case.get("cross_findings", []):
        item = _enrich_finding(None, f)
        item["timestamp"] = created
        item["source"] = _CHECK_META.get(f.get("check"), _DEFAULT_META)["source"] + ", cross-file"
        enriched.append(item)
    for f in case.get("region_findings", []):
        item = _enrich_finding(None, f)
        item["timestamp"] = created
        enriched.append(item)
    for f in case.get("online_findings", []):
        item = _enrich_finding(None, f)
        item["timestamp"] = created
        enriched.append(item)
    for f in case.get("llm_findings", []):
        item = _enrich_finding(None, f)
        item["timestamp"] = created
        enriched.append(item)
    enriched.sort(key=lambda x: (_SEVERITY.get(x["status"], 9), x["check"]))

    flagged = [e for e in enriched if e["status"] in ("fail", "warn")]
    if flagged:
        why = "; ".join(e["what"] for e in flagged[:3])
        why = why[:300]
    else:
        why = ("Every check that could run came back clean or informational. This is "
               "not proof of authenticity, only that nothing here looks off.")

    top = flagged[:3]

    # Evidence images for the decision page: rendered PDF pages or the marked
    # document image plus the ELA heatmap.
    evidence_images = []
    for fr in files:
        meta = fr.get("meta") or {}
        for p in (meta.get("page_images") or [])[:1]:
            evidence_images.append({"path": p, "file": meta.get("name"),
                                    "kind": "page", "bbox": None})
        if meta.get("ela_evidence"):
            evidence_images.append({"path": meta["ela_evidence"], "file": meta.get("name"),
                                    "kind": "ela", "bbox": _ela_bbox(fr)})

    # ---- business section ----
    sdn_date = _ofac_list_date()
    jur = case.get("jurisdiction")
    jur_code = (jur or {}).get("code")
    gleif = [f for f in case.get("online_findings", []) if f.get("check") == "GLEIF LEI"]
    regional_check_name = _REGIONAL_CHECK_BY_CODE.get(jur_code)
    regional_real = [f for f in case.get("online_findings", [])
                     if regional_check_name and f.get("check") == regional_check_name
                     and f.get("status") in ("pass", "warn", "fail")]
    registry = {"state": "couldn't check", "detail": ""}
    if regional_real:
        # The document's own regional register is the right authority for the
        # snapshot, so it takes precedence over the global GLEIF result.
        registry = {"state": "checked",
                    "detail": " ".join(f.get("detail", "") for f in regional_real[:2])}
    elif gleif:
        registry = {"state": "checked", "detail": gleif[0].get("detail", "")}
    else:
        registry["detail"] = ("No LEI was resolved in this run, so the registry "
                              "snapshot could not be built.")
        if jur_code and jur_code != "GB":
            if regional_check_name:
                registry["detail"] += (
                    f" The document is a {jur.get('name')} record, so the UK register "
                    "is not the right authority for it. The matching regional register "
                    f"({regional_check_name}) is wired for live lookup but produced no "
                    "registry result for this case.")
            else:
                registry["detail"] += (
                    f" The document is a {jur.get('name')} record, so the UK register is "
                    "not the right authority for it; the matching regional authority "
                    "(for the UAE, the National Economic Register or the Dubai DED "
                    "licence search) is not wired for live lookup, so no regional "
                    "registry snapshot exists for this case.")
    ofac_findings = [f for f in case.get("online_findings", []) if f.get("check") == "OFAC sanctions"]
    am_findings = [f for f in case.get("online_findings", [])
                   if f.get("check") == "Adverse media"]
    am_ran = any(
        not ("could not be reached" in f.get("detail", "")
             or "No principals were extracted" in f.get("detail", ""))
        for f in am_findings)
    am_flagged = sum(1 for f in am_findings if f.get("status") == "warn")
    if not am_ran:
        am_detail = ("The adverse media news search did not produce results for "
                     "this case (news service unreachable, or no principals to "
                     "screen). This is not a pass.")
    elif am_flagged:
        am_detail = (f"Public news was searched for each extracted principal. "
                     f"{am_flagged} of them have adverse-signal leads to verify; "
                     "the links are in the findings above. The search matches on "
                     "the name only, so confirm each lead is the same person.")
    else:
        am_detail = ("Public news was searched for each extracted principal; no "
                     "adverse signals were found in the results.")
    fuzzy = []
    for f in ofac_findings:
        if f.get("status") in ("warn", "fail"):
            m = re.search(r"'(.+?)' (?:matches|is close to) SDN entry '(.+?)'(?: at | \()(\d+)%",
                          f.get("detail", ""))
            if m:
                fuzzy.append({
                    "name": m.group(1), "matched": m.group(2),
                    "similarity": m.group(3) + "%",
                    "reason": ("Close string match on the normalized name. Fuzzy "
                               "matching produces false positives, so this is shown "
                               "as a possible match, never silently accepted.")
                              if f.get("status") == "warn" else
                              "Strong match on the normalized name against the SDN list.",
                    "status": f.get("status"),
                })
    if jur:
        if jur_code in _REGIONAL_CHECK_BY_CODE:
            reg_note = (f" The matching regional register for this document is "
                        f"{_REGIONAL_CHECK_BY_CODE[jur_code]}.")
        else:
            reg_note = (" Regional registry checks were matched to this jurisdiction "
                        "where the tool supports one.")
        jurisdiction_block = {
            "detected": True,
            "code": jur.get("code"),
            "name": jur.get("name"),
            "confidence": jur.get("confidence"),
            "signals": jur.get("signals", []),
            "detail": (f"Detected {jur.get('name')} ({jur.get('confidence')} confidence) "
                       "from the document text." + reg_note),
        }
    else:
        jurisdiction_block = {
            "detected": False,
            "code": None,
            "name": None,
            "confidence": None,
            "signals": [],
            "detail": ("No strong regional signal was found in the document text, so "
                       "the jurisdiction is undetermined. UK registry queries ran as a "
                       "labelled default where a company name was extracted."),
        }
    business = {
        "registry_snapshot": registry,
        "jurisdiction": jurisdiction_block,
        "incorporation_date": "couldn't check: not present in the extracted documents "
                              "or the registries queried for this case.",
        "filings": "couldn't check: no filings source is configured for this tool.",
        "directors_owners": {
            "names": names,
            "ownership_trace": "Not available: no ownership or shareholder data was "
                               "extracted, and no ownership registry was queried.",
        },
        "sanctions_screening": {
            "list": "OFAC SDN (U.S. Treasury)",
            "list_version": ("Cached copy dated " + sdn_date) if sdn_date
                            else "Cache unavailable or never downloaded",
            "names_screened": names[:6] if names else [],
            "results": [{"name": (re.search(r"'(.+?)'", f.get("detail", "")) or [None, ""])[1]
                         if re.search(r"'(.+?)'", f.get("detail", "")) else "",
                         "status": f.get("status"), "detail": f.get("detail", "")}
                        for f in ofac_findings],
        },
        "adverse_media": {
            "state": "checked" if am_ran else "couldn't check",
            "detail": am_detail,
        },
        "possible_matches": fuzzy,
    }

    # ---- audit and integrity ----
    decision_record = case.get("decision") or {}
    audit = {
        "report_id": case.get("case_id", ""),
        "label": case.get("label", ""),
        "files": [{
            "name": (fr.get("meta") or {}).get("name"),
            "sha256": (fr.get("meta") or {}).get("sha256"),
            "size_bytes": (fr.get("meta") or {}).get("size"),
            "received_utc": created,
            "received_by": case.get("submitted_by") or "not recorded",
        } for fr in files],
        "counterparty": case.get("counterparty") or "not recorded",
        "tools": _tool_versions(case),
        "lists": {"OFAC SDN": business["sanctions_screening"]["list_version"]},
        "decision": {
            "tool_routing": routing,
            "tool_routing_label": case.get("routing_label", ""),
            "reason": case.get("routing_note", ""),
            "recorded_decision": decision_record.get("action") if decision_record else None,
            "decided_by": decision_record.get("decided_by") if decision_record else None,
            "decided_utc": decision_record.get("decided_utc") if decision_record else None,
            "note": ("A human decision is recorded below once it is made on the "
                     "report page." if not decision_record else
                     "The human decision was recorded and saved to the case."),
        },
    }

    # ---- what this check did not verify (consolidated, candid) ----
    # The coverage table above shows which layers ran; this is the reader's
    # single place to see the boundaries of the assessment, plus the one step
    # that resolves most of them. A check that could not run must never read
    # like a pass, so the gaps are listed here in plain words.
    not_verified = []
    for row in _coverage(case):
        if row.get("state") == "couldn't run":
            not_verified.append(row["layer"] + " did not run for this case.")
    if business["registry_snapshot"]["state"] != "checked":
        not_verified.append("A registry snapshot could not be built for this case.")
    if business["incorporation_date"].startswith("couldn't check"):
        not_verified.append("Incorporation date was not verified.")
    if business["filings"].startswith("couldn't check"):
        not_verified.append("Filings were not verified.")
    if business["directors_owners"]["ownership_trace"].startswith("Not available"):
        not_verified.append("Ownership was not traced to the people at the top.")
    if business["adverse_media"]["state"] != "checked":
        not_verified.append("Adverse media was not searched for this case; that is not a pass.")
    limitations = {
        "items": not_verified,
        "resolution": ("Request the original document from the submitter and confirm "
                       "the details with the issuing authority. This report is a risk "
                       "assessment, not proof of authenticity."),
    }

    return {
        "report_id": case.get("case_id", ""),
        "generated_utc": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "label": case.get("label", "Untitled case"),
        "case_created_utc": created,
        "decision_page": {
            "verdict_band": band,
            "verdict_headline": _HEADLINE.get(routing, routing),
            "risk_score": case.get("risk_score", 0),
            "why": why,
            "recommended_action": _ACTION_BY_ROUTING.get(routing, "review"),
            "counts": case.get("counts", {"fail": 0, "warn": 0}),
            "coverage": _coverage(case),
            "top_findings": top,
        },
        "findings": enriched,
        "evidence_images": evidence_images,
        "claimed_versus_verified": _claimed_versus_verified(case, names, companies, leis, vats, region_ids),
        "business": business,
        "audit": audit,
        "llm_analysis": case.get("llm_analysis") or {"available": False},
        "limitations": limitations,
        "disclaimer": ("This report is a risk assessment, not a guarantee of "
                       "authenticity. Forensic checks give probabilities, not proof."),
    }