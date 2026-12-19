"""Office document metadata (docx/xlsx) via the OOXML parts, no dependencies."""
import re
import zipfile

from .intake import Finding

TOOL_RE = re.compile(
    r"(canva|adobe|word|excel|powerpoint|libreoffice|openoffice|google docs|"
    r"aspose|wps|onlyoffice|pdf24|smallpdf|nitro|foxit)", re.IGNORECASE)


def _read_part(zf, name):
    try:
        return zf.read(name).decode("utf-8", "replace")
    except KeyError:
        return ""


def analyze_office(path, kind):
    """kind is docx or xlsx. Returns (meta, findings)."""
    findings = []
    meta = {}
    try:
        with zipfile.ZipFile(path) as zf:
            core = _read_part(zf, "docProps/core.xml")
            app = _read_part(zf, "docProps/app.xml")
    except zipfile.BadZipFile:
        findings.append(Finding("Office structure", "fail", "OOXML container is corrupt."))
        return meta, findings

    if not core and not app:
        findings.append(Finding(
            "Office metadata", "info",
            "No document properties found. Some generators strip them."))
        return meta, findings

    creator = re.search(r"<dc:creator>([^<]*)</dc:creator>", core)
    last_by = re.search(r"<cp:lastModifiedBy>([^<]*)</cp:lastModifiedBy>", core)
    created = re.search(r"<dcterms:created[^>]*>([^<]*)<", core)
    modified = re.search(r"<dcterms:modified[^>]*>([^<]*)<", core)
    application = re.search(r"<Application>([^<]*)</Application>", app)

    meta["office_creator"] = creator.group(1) if creator else None
    meta["office_application"] = application.group(1) if application else None

    if creator and creator.group(1).strip():
        findings.append(Finding(
            "Office author", "info", f"dc:creator is '{creator.group(1)[:80]}'."))
    if last_by and last_by.group(1) and last_by.group(1) != (creator.group(1) if creator else ""):
        findings.append(Finding(
            "Office author", "info",
            f"Last modified by '{last_by.group(1)[:80]}', different from the creator."))
    tool_source = (application.group(1) if application else "") + " " + \
                  (creator.group(1) if creator else "")
    if TOOL_RE.search(tool_source):
        findings.append(Finding(
            "Authoring software", "warn",
            f"Document properties name a desktop or online tool: {tool_source.strip()[:100]}. "
            "A document exported from an editor rather than issued by the institution "
            "is worth a second look."))
    if created and modified and created.group(1) != modified.group(1):
        findings.append(Finding(
            "Office dates", "info",
            f"Created {created.group(1)[:19]}, modified {modified.group(1)[:19]}."))
    return meta, findings