"""Authoring software categorisation for PDF and image metadata.

The old single regex lumped a genuine image editor (Photoshop) together with
the OS PDF export (macOS) and office suites (Word), and called all of them
'an editing tool'. That made a macOS Producer look like tampering evidence.
This module categorises what it finds into honest buckets and builds a
finding detail that names the specific tool, the bucket and how strongly the
signal weighs. No em dashes in any user-facing string.
"""
import re

# Bucket labels used in the finding text so the report says which category
# the tool fell into, not just that 'some software' was named.
_BUCKET_LABELS = {
    "image_editor": "image and photo editor",
    "pdf_editor": "PDF editor, merger or compression tool",
    "vector_design": "vector design tool",
    "office_suite": "office suite or word processor",
    "system_export": "system export or library software",
}

# (bucket, pattern, display name, plain description used in the finding).
# Order decides precedence: specific editors are checked before the generic
# system and office categories, so 'Adobe Photoshop' lands in image_editor
# and 'macOS' lands in system_export.
_TOOLS = [
    # Image and photo editors: strong 'edited as an image' signal.
    ("image_editor", r"\bphotoshop\b", "Adobe Photoshop",
     "Adobe Photoshop is an image and photo editing tool"),
    ("image_editor", r"\bgimp\b", "GIMP", "GIMP is an image and photo editing tool"),
    ("image_editor", r"\bcanva\b", "Canva", "Canva is an online image and design editor"),
    ("image_editor", r"\baffinity\b", "Affinity",
     "Affinity is an image and photo editing tool"),
    ("image_editor", r"\blightroom\b", "Adobe Lightroom",
     "Adobe Lightroom is a photo editing tool"),
    ("image_editor", r"\bsnapseed\b", "Snapseed", "Snapseed is a mobile photo editor"),
    ("image_editor", r"\bpicsart\b", "PicsArt", "PicsArt is a mobile photo editor"),
    ("image_editor", r"\bphotopea\b", "Photopea", "Photopea is a browser image editor"),
    ("image_editor", r"\bpixelmator\b", "Pixelmator",
     "Pixelmator is an image and photo editing tool"),
    ("image_editor", r"\bpixlr\b", "Pixlr", "Pixlr is a browser image editor"),
    ("image_editor", r"remove\.?bg", "remove.bg",
     "remove.bg is a background removal tool"),
    ("image_editor", r"\bmeitu\b", "Meitu", "Meitu is a mobile beauty and photo editor"),
    ("image_editor", r"\bfacetune\b", "Facetune", "Facetune is a mobile photo retoucher"),
    ("image_editor", r"\bpicsay\b", "Picsay", "Picsay is a mobile photo editor"),
    ("image_editor", r"\bairbrush\b", "Airbrush",
     "Airbrush is a photo retouching tool"),
    ("image_editor", r"\bbeauticam\b", "Beauticam",
     "Beauticam is a mobile camera and photo editor"),
    ("image_editor", r"paint\.?net", "Paint.NET", "Paint.NET is an image editor"),
    # PDF editors and compressors: strong 'edited or processed as a PDF' signal.
    ("pdf_editor", r"\bfoxit\b", "Foxit", "Foxit is a PDF editor"),
    ("pdf_editor", r"\bnitro\b", "Nitro", "Nitro is a PDF editor"),
    ("pdf_editor", r"\bsejda\b", "Sejda", "Sejda is an online PDF editor"),
    ("pdf_editor", r"ilovepdf", "iLovePDF", "iLovePDF is an online PDF tool"),
    ("pdf_editor", r"small ?pdf", "Smallpdf", "Smallpdf is an online PDF tool"),
    ("pdf_editor", r"\bpdf24\b", "PDF24", "PDF24 is a PDF tool"),
    ("pdf_editor", r"\bstirling\b", "Stirling PDF",
     "Stirling PDF is a self-hosted PDF tool"),
    ("pdf_editor", r"docx2pdf", "docx2pdf",
     "docx2pdf converts word documents to PDF"),
    ("pdf_editor", r"wondershare", "Wondershare",
     "Wondershare makes PDF and video editing tools"),
    ("pdf_editor", r"\bacrobat\b", "Adobe Acrobat",
     "Adobe Acrobat is a PDF editor"),
    # Vector and design tools: strong 'designed, not scanned' signal.
    ("vector_design", r"\billustrator\b", "Adobe Illustrator",
     "Adobe Illustrator is a vector design tool"),
    ("vector_design", r"\bfigma\b", "Figma", "Figma is a design tool"),
    ("vector_design", r"\bsketch\b", "Sketch", "Sketch is a vector design tool"),
    ("vector_design", r"\bxd\b", "Adobe XD", "Adobe XD is a design tool"),
    ("vector_design", r"\bcorel\w*", "CorelDRAW",
     "CorelDRAW is a vector design tool"),
    # Office suites: moderate 'assembled in an office suite' signal.
    ("office_suite", r"\bword\b", "Microsoft Word",
     "Microsoft Word is a word processor"),
    ("office_suite", r"\bexcel\b", "Microsoft Excel",
     "Microsoft Excel is a spreadsheet"),
    ("office_suite", r"powerpoint", "Microsoft PowerPoint",
     "Microsoft PowerPoint is a presentation tool"),
    ("office_suite", r"libreoffice", "LibreOffice", "LibreOffice is an office suite"),
    ("office_suite", r"openoffice", "OpenOffice", "OpenOffice is an office suite"),
    ("office_suite", r"google docs", "Google Docs", "Google Docs is an online word processor"),
    # OS exports and libraries: weak, and not editors at all.
    ("system_export", r"\bmacos\b|\bos ?x\b", "macOS",
     "macOS is the macOS system PDF export, so the file was created or converted on a Mac rather than scanned"),
    ("system_export", r"\bpreview\b", "Preview",
     "Preview is the macOS Preview viewer's PDF export, a system tool rather than an editor"),
    ("system_export", r"\bwindows\b", "Windows",
     "Windows is a Windows system export or print path"),
    ("system_export", r"print to pdf", "Microsoft Print to PDF",
     "Microsoft Print to PDF is a Windows virtual printer export"),
    ("system_export", r"ghostscript", "Ghostscript",
     "Ghostscript is a rendering and conversion library often used to re-process PDFs"),
    ("system_export", r"reportlab", "ReportLab",
     "ReportLab is a Python PDF generation library"),
    ("system_export", r"itext", "iText", "iText is a Java PDF library"),
    ("system_export", r"aspose", "Aspose", "Aspose is a document conversion library"),
    ("system_export", r"pdfsharp", "PDFsharp", "PDFsharp is a .NET PDF library"),
    ("system_export", r"opencv", "OpenCV", "OpenCV is an image processing library"),
    ("system_export", r"quicken", "Quicken",
     "Quicken is personal finance software that exports PDFs"),
    ("system_export", r"\bskia\b", "Skia",
     "Skia is the rendering engine behind Chrome and Android PDF output"),
    ("system_export", r"\bchrome\b|\bchromium\b", "Chrome or Chromium",
     "Chrome or Chromium saved or printed this PDF"),
    ("system_export", r"wkhtmltopdf", "wkhtmltopdf",
     "wkhtmltopdf converted HTML to PDF"),
    ("system_export", r"weasyprint", "WeasyPrint",
     "WeasyPrint converted HTML to PDF"),
]

_COMPILED = [(bucket, re.compile(pattern, re.IGNORECASE), name, desc)
             for bucket, pattern, name, desc in _TOOLS]


def classify_authoring_software(value):
    """Categorise a Producer, Creator or EXIF Software string.

    Returns (bucket_key, display_name, description) for the first category
    whose pattern matches, or None when nothing known is named.
    """
    if not value:
        return None
    text = str(value)
    for bucket, pattern, name, desc in _COMPILED:
        if pattern.search(text):
            return bucket, name, desc
    return None


def describe_authoring_software(value, field_label):
    """Build (status, detail) for one metadata field value.

    field_label is how the field is named in the report, for example
    'PDF Producer' or 'EXIF Software field'. Returns None when the value
    names nothing this module knows about.
    """
    result = classify_authoring_software(value)
    if result is None:
        return None
    bucket, name, desc = result
    raw = str(value)[:120]
    if bucket == "image_editor":
        status = "warn"
        detail = (f"{field_label} names {name}, an image and photo editor. Weight: strong, "
                  f"this is the signature of a file edited as an image. Raw value: {raw}. "
                  "A bank statement or ID scan produced straight from a scanner or camera "
                  "should not carry an image editor in its metadata.")
    elif bucket == "pdf_editor":
        status = "warn"
        detail = (f"{field_label} names {name}, a PDF editor or compression tool. Weight: "
                  f"strong, this is the signature of a file edited, merged or compressed as "
                  f"a PDF. Raw value: {raw}. A bank statement or ID scan produced straight "
                  "from a scanner should not carry a PDF tool in its metadata.")
    elif bucket == "vector_design":
        status = "warn"
        detail = (f"{field_label} names {name}, a vector design tool. Weight: strong, this "
                  f"is the signature of a file designed or re-drawn rather than scanned. "
                  f"Raw value: {raw}. A scanned document should not carry a design tool in "
                  "its metadata.")
    elif bucket == "office_suite":
        status = "warn"
        detail = (f"{field_label} names {name}, an office suite or word processor. Weight: "
                  f"moderate, the file was assembled or exported from an office suite rather "
                  f"than produced by a scanner. Raw value: {raw}. This is common for "
                  "generated documents, so treat it as context, not proof of editing.")
    else:  # system_export
        status = "info"
        detail = (f"{field_label} is {name}, not an editor. Weight: weak. {desc}. Raw value: "
                  f"{raw}. System or library software produced or converted this file, and "
                  "that alone does not mean the content was edited.")
    return status, detail