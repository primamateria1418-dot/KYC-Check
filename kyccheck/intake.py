"""Intake layer: real file type detection from magic bytes, hashing, integrity notes.

Every check in this project returns a Finding via Finding.make() so results stay
uniform for scoring and report rendering.
"""
import hashlib
import os
import zipfile

FINDINGS_SCHEMA = ("check", "status", "detail", "evidence")

# Magic byte signatures, checked in order.
_SIGNATURES = [
    (b"%PDF", "pdf", "PDF document"),
    (b"\xff\xd8\xff", "jpeg", "JPEG image"),
    (b"\x89PNG\r\n\x1a\n", "png", "PNG image"),
    (b"GIF8", "gif", "GIF image"),
    (b"BM", "bmp", "BMP image"),
    (b"II*\x00", "tiff", "TIFF image (little endian)"),
    (b"MM\x00*", "tiff", "TIFF image (big endian)"),
]

_EXT_KIND = {
    "pdf": "pdf",
    "jpg": "jpeg",
    "jpeg": "jpeg",
    "png": "png",
    "gif": "gif",
    "bmp": "bmp",
    "tif": "tiff",
    "tiff": "tiff",
    "webp": "webp",
    "heic": "heic",
    "heif": "heic",
    "docx": "docx",
    "xlsx": "xlsx",
}


class Finding:
    """A single check result. status is one of pass, warn, fail, info."""

    def __init__(self, check, status, detail, evidence=None):
        self.check = check
        self.status = status
        self.detail = detail
        self.evidence = evidence  # optional file path (e.g. ELA heatmap)

    def to_dict(self):
        return {
            "check": self.check,
            "status": self.status,
            "detail": self.detail,
            "evidence": self.evidence,
        }


def sniff_type(path):
    """Return (kind, label) based on file content, never the extension."""
    try:
        with open(path, "rb") as f:
            head = f.read(16)
    except OSError:
        return "unreadable", "File could not be read"

    for sig, kind, label in _SIGNATURES:
        if head.startswith(sig):
            return kind, label

    if head.startswith(b"RIFF") and len(head) >= 12:
        try:
            with open(path, "rb") as f:
                if f.read(12)[8:12] == b"WEBP":
                    return "webp", "WebP image"
        except OSError:
            pass
        return "riff", "RIFF container"

    if head.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(path) as z:
                names = set(z.namelist())
            if "word/document.xml" in names:
                return "docx", "Word document (OOXML)"
            if "xl/workbook.xml" in names:
                return "xlsx", "Excel workbook (OOXML)"
            return "zip", "ZIP archive"
        except zipfile.BadZipFile:
            return "zip-broken", "Corrupt ZIP container"

    if b"ftyp" in head[:12]:
        try:
            with open(path, "rb") as f:
                brand = f.read(12)[8:12].decode("ascii", "replace")
            if brand.startswith(("heic", "heix", "heim", "hevc", "mif1", "msf1")):
                return "heic", "HEIF/HEIC image"
            return "mp4", "MP4/MOV video container"
        except OSError:
            pass

    return "unknown", "Unrecognised format"


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def intake_file(path):
    """Run the intake checks on one file. Returns (meta dict, list of Finding)."""
    findings = []
    kind, label = sniff_type(path)
    ext = os.path.splitext(path)[1].lstrip(".").lower()
    expected = _EXT_KIND.get(ext)
    size = os.path.getsize(path) if os.path.exists(path) else 0

    meta = {
        "path": path,
        "name": os.path.basename(path),
        "size": size,
        "sha256": sha256_of(path) if size else None,
        "detected_kind": kind,
        "detected_label": label,
        "extension": ext,
    }

    if kind == "unknown":
        findings.append(Finding(
            "File type", "warn",
            "Content does not match any known document or image signature. "
            "Could be an unusual format or a corrupted file."))
    elif expected and expected != kind and not (expected == "heic" and kind == "mp4"):
        findings.append(Finding(
            "File type", "warn",
            f"Extension claims .{ext} but the content is {label}. "
            "Renamed files are a common way to disguise formats."))
    else:
        findings.append(Finding(
            "File type", "pass",
            f"Content matches a {label}."))

    if size == 0:
        findings.append(Finding("File integrity", "fail", "File is empty (0 bytes)."))
    elif size < 512:
        findings.append(Finding(
            "File integrity", "warn",
            f"Very small for its type ({size} bytes). Could be a thumbnail or a truncated file."))

    if meta["sha256"]:
        findings.append(Finding(
            "Audit hash", "info",
            "SHA-256 " + meta["sha256"][:32] + "... recorded for the audit trail."))

    return meta, findings