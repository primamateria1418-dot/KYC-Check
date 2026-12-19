"""PDF forensics: structure, incremental updates, embedded scripts, metadata."""
import os
import re

from .authoring import describe_authoring_software
from .intake import Finding

# Authoring software is categorised in kyccheck.authoring: a genuine editor
# (Photoshop, Foxit, ...) leans warn, while an OS export or library (macOS,
# Ghostscript, ...) is honest weak context and never called an 'editor'.

PDF_DATE_RE = re.compile(r"^D?(?:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?)")


def _parse_pdf_date(raw):
    """Parse a PDF date string (D:YYYYMMDDHHmmSS) into a comparable int or None."""
    if not raw:
        return None
    m = PDF_DATE_RE.match(str(raw).strip())
    if not m:
        return None
    year, month, day = m.group(1), m.group(2), m.group(3)
    if not year or not month or not day:
        return None
    try:
        return int(year) * 10000 + int(month) * 100 + int(day)
    except ValueError:
        return None


def _raw_scan(path):
    """Cheap byte level scan that works even when pypdf chokes."""
    out = {"eof_count": 0, "js": False, "openaction": False, "embedded_file": False,
           "xfa": False, "signature": False, "acroform": False, "producer": None,
           "creator": None}
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return out
    out["eof_count"] = data.count(b"%%EOF")
    out["js"] = bool(re.search(rb"/(JS|JavaScript)\b", data))
    out["openaction"] = bool(re.search(rb"/OpenAction\b", data))
    out["embedded_file"] = bool(re.search(rb"/EmbeddedFile\b", data))
    out["xfa"] = bool(re.search(rb"/XFA\b", data))
    out["signature"] = bool(re.search(rb"/Type\s*/Sig\b|/Sig\b", data))
    out["acroform"] = bool(re.search(rb"/AcroForm\b", data))
    m = re.search(rb"/Producer\s*\(([^)]{0,200})\)", data)
    if m:
        out["producer"] = m.group(1).decode("latin-1", "replace").strip()
    m = re.search(rb"/Creator\s*\(([^)]{0,200})\)", data)
    if m:
        out["creator"] = m.group(1).decode("latin-1", "replace").strip()
    return out


def analyze_pdf(path, evidence_dir=None):
    """Run PDF structural and metadata checks. Returns (meta, findings)."""
    findings = []
    meta = {}
    raw = _raw_scan(path)

    # Incremental updates: each save-as or edit appends a new generation.
    if raw["eof_count"] > 1:
        findings.append(Finding(
            "PDF revisions", "warn",
            f"File contains {raw['eof_count']} generations (%%EOF markers), meaning it "
            "was re-saved or edited after it was first created. Fine for a form, "
            "suspicious for a certificate or statement."))
    else:
        findings.append(Finding(
            "PDF revisions", "pass",
            "Single generation, no evidence of post-creation editing at the file level."))

    if raw["js"]:
        findings.append(Finding(
            "Embedded JavaScript", "warn",
            "PDF carries JavaScript. Scanned IDs and statements never need it; "
            "interactive forms sometimes do."))
    if raw["openaction"]:
        findings.append(Finding(
            "Open action", "info", "PDF has an OpenAction, it does something when opened."))
    if raw["embedded_file"]:
        findings.append(Finding(
            "Embedded files", "info", "PDF contains embedded attachments."))
    if raw["signature"]:
        findings.append(Finding(
            "Digital signature", "info",
            "PDF contains a signature field. Verify the certificate chain separately; "
            "presence alone does not prove validity."))

    # Metadata via pypdf when it can read the file.
    producer = raw["producer"]
    creator = raw["creator"]
    created = modified = None
    try:
        from pypdf import PdfReader
        reader = PdfReader(path)
        md = reader.metadata or {}
        producer = producer or md.get("/Producer")
        creator = creator or md.get("/Creator")
        created = md.get("/CreationDate")
        modified = md.get("/ModDate")
        meta["pages"] = len(reader.pages)
        meta["pdf_producer"] = str(producer) if producer else None
        meta["pdf_creator"] = str(creator) if creator else None
    except Exception as exc:  # noqa: BLE001 - forensics must never crash the pipeline
        findings.append(Finding(
            "PDF structure", "warn",
            f"pypdf could not fully parse the file ({type(exc).__name__}). "
            "Byte level checks above still apply."))

    for field_name, value in (("Producer", producer), ("Creator", creator)):
        if not value:
            continue
        described = describe_authoring_software(str(value), f"PDF {field_name}")
        if described:
            status, detail = described
            findings.append(Finding("Authoring software", status, detail))

    c_date = _parse_pdf_date(str(created) if created else "")
    m_date = _parse_pdf_date(str(modified) if modified else "")
    if c_date and m_date and m_date - c_date > 100:
        findings.append(Finding(
            "Document dates", "warn",
            "Modified date is much later than creation date, the file was edited "
            "after the day it was made."))
    if c_date:
        year = c_date // 10000
        if year > 2100 or year < 1990:
            findings.append(Finding(
                "Document dates", "warn",
                f"Creation date year ({year}) looks implausible."))
    if not created and not modified:
        findings.append(Finding(
            "Document dates", "info",
            "No creation or modification dates in the file. Dates are often stripped "
            "by editors, treat as a mild signal, not proof."))

    return meta, findings