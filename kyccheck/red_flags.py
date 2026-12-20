"""Red-flag evidence crops.

Cuts each flagged area out of the submitted document as its own image so the PDF
report can show the reader exactly what tripped a check, not just describe it.

Three sources of crops, each built only from evidence the checks really found:

1. Error Level Analysis: the flagged region, cut from the document and from the
   ELA heatmap at the same coordinates.
2. Text findings (MRZ mismatch, bad checksum, figures that do not add up and so
   on): any value the finding quotes is located in the OCR boxes (images) or the
   embedded PDF words (PDFs) and cut out with a red outline around it.
3. PDF revisions: the previous revision is rendered next to the final one and the
   areas that changed between them are cut out as a before and after pair. If the
   two renders are identical nothing is produced, never a guess.

Nothing here raises: a crop that cannot be made is simply left out.
"""
import io
import os
import re

import numpy as np
from PIL import Image, ImageChops, ImageDraw

RENDER_DPI = 120  # must match the page renders made in pipeline.py

_IMAGE_KINDS = ("jpeg", "png", "webp", "tiff", "bmp", "heic")
_MAX_PER_FINDING = 3
_RED = (214, 48, 42)

# Findings that never point at a place in the document.
_SKIP_CHECKS = {
    "Audit hash", "Duplicate detection", "Error Level Analysis", "PDF revisions",
    "File type", "Image format", "Camera metadata", "Cross-file consistency",
    "Online registry checks", "Sanctions screening", "OCR",
}

_TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9,.<\-/]{3,}")
_HEX_RE = re.compile(r"^[0-9a-fA-F]{24,}$")
_DIMENSIONS_RE = re.compile(r"^\d+x\d+(px)?$", re.I)


def _norm(text):
    return re.sub(r"\s+", "", str(text)).upper()


def _tokens(detail):
    """Values a finding quotes that are worth looking for in the document."""
    found, seen = [], set()
    for m in _TOKEN_RE.finditer(detail or ""):
        tok = m.group().rstrip(".,;:-/")
        if len(tok) < 5 or not any(c.isdigit() for c in tok):
            continue
        if _HEX_RE.match(tok) or _DIMENSIONS_RE.match(tok):
            continue
        key = _norm(tok)
        if key not in seen:
            seen.add(key)
            found.append(tok)
    return found[:6]


def _locate(tokens, boxes):
    """Boxes whose text contains a token (or is contained in it). boxes are
    {"text", "box": [x0, y0, x1, y1], "page"?}. Returns [(token, entry)]."""
    hits, used = [], set()
    for tok in tokens:
        nt = _norm(tok)
        for idx, entry in enumerate(boxes):
            nb = _norm(entry.get("text", ""))
            if idx in used or not nb:
                continue
            if nt in nb or (len(nb) >= 5 and nb in nt):
                used.add(idx)
                hits.append((tok, entry))
    return hits


def _crop_marked(img, marks, pad_x=70, pad_y=28, min_w=260, min_h=110):
    """Crop the union of the marks with padding and draw a red outline around
    each mark. marks are [x0, y0, x1, y1] in the image's pixel space."""
    x0 = min(m[0] for m in marks)
    y0 = min(m[1] for m in marks)
    x1 = max(m[2] for m in marks)
    y1 = max(m[3] for m in marks)
    px = max(pad_x, (min_w - (x1 - x0)) // 2)
    py = max(pad_y, (min_h - (y1 - y0)) // 2)
    cx0, cy0 = max(0, int(x0 - px)), max(0, int(y0 - py))
    cx1, cy1 = min(img.width, int(x1 + px)), min(img.height, int(y1 + py))
    crop = img.crop((cx0, cy0, cx1, cy1)).convert("RGB")
    draw = ImageDraw.Draw(crop)
    for m in marks:
        rect = [int(m[0]) - cx0, int(m[1]) - cy0, int(m[2]) - cx0, int(m[3]) - cy0]
        for t in range(3):
            draw.rectangle([rect[0] - t, rect[1] - t, rect[2] + t, rect[3] + t], outline=_RED)
    return crop


def _changed_regions(before, after, cell=16, min_px=6, reach_x=3, reach_y=1):
    """Bounding boxes of the areas that differ between two renders of the same
    page, largest first. Cells close together merge, so the digits of one edited
    number come out as one region."""
    diff = np.asarray(ImageChops.difference(before, after)).max(axis=2) > 40
    h, w = diff.shape
    gh, gw = -(-h // cell), -(-w // cell)
    padded = np.zeros((gh * cell, gw * cell), dtype=bool)
    padded[:h, :w] = diff
    counts = padded.reshape(gh, cell, gw, cell).sum(axis=(1, 3))
    hot = counts >= min_px
    seen = np.zeros_like(hot)
    regions = []
    for gy in range(gh):
        for gx in range(gw):
            if not hot[gy, gx] or seen[gy, gx]:
                continue
            stack, cells = [(gy, gx)], []
            seen[gy, gx] = True
            while stack:
                cy, cx = stack.pop()
                cells.append((cy, cx))
                for dy in range(-reach_y, reach_y + 1):
                    for dx in range(-reach_x, reach_x + 1):
                        ny, nx = cy + dy, cx + dx
                        if 0 <= ny < gh and 0 <= nx < gw and hot[ny, nx] and not seen[ny, nx]:
                            seen[ny, nx] = True
                            stack.append((ny, nx))
            ys = [c[0] for c in cells]
            xs = [c[1] for c in cells]
            regions.append((len(cells), [min(xs) * cell, min(ys) * cell,
                                         min(w, (max(xs) + 1) * cell),
                                         min(h, (max(ys) + 1) * cell)]))
    regions.sort(key=lambda r: -r[0])
    return [r[1] for r in regions]


def _revision_pairs(path, name, evidence_dir, stem, start_index):
    """Before and after crops of what changed between the last two revisions."""
    out = []
    try:
        import pdfplumber
        with open(path, "rb") as f:
            data = f.read()
        ends = [m.end() for m in re.finditer(rb"%%EOF", data)]
        if len(ends) < 2:
            return out
        previous = data[:ends[-2]] + b"\n"
        n = start_index
        with pdfplumber.open(io.BytesIO(previous)) as old, pdfplumber.open(io.BytesIO(data)) as new:
            for i in range(min(len(old.pages), len(new.pages), 3)):
                img_old = old.pages[i].to_image(resolution=RENDER_DPI).original.convert("RGB")
                img_new = new.pages[i].to_image(resolution=RENDER_DPI).original.convert("RGB")
                if img_old.size != img_new.size:
                    continue
                for region in _changed_regions(img_old, img_new)[:_MAX_PER_FINDING]:
                    # Breathing room so the outline does not sit on the glyphs.
                    region = [region[0] - 4, region[1] - 4, region[2] + 4, region[3] + 4]
                    for tag, img, label in (
                            ("before", img_old, "Before: previous revision"),
                            ("after", img_new, "After: final revision")):
                        n += 1
                        crop_path = os.path.join(evidence_dir, f"{stem}_flag_{n}.png")
                        _crop_marked(img, [region], pad_x=90, pad_y=40).save(crop_path, "PNG")
                        out.append({
                            "check": "PDF revisions", "status": "warn", "file": name,
                            "kind": f"revision-{tag}", "page": i + 1, "path": crop_path,
                            "caption": f"{label}, page {i + 1}. The outlined area changed "
                                       "between the two revisions."})
    except Exception:  # noqa: BLE001 - evidence is best effort
        pass
    return out


def extract(meta, findings, evidence_dir, kind, ocr_boxes=None, pdf_words=None):
    """Return a list of crop dicts: check, status, file, kind, path, caption.

    findings are the Finding objects of one file; meta is that file's meta dict.
    """
    crops = []
    if not evidence_dir:
        return crops
    try:
        os.makedirs(evidence_dir, exist_ok=True)
    except OSError:
        return crops
    path = meta.get("path")
    name = meta.get("name") or (os.path.basename(path) if path else "file")
    stem = re.sub(r"[^A-Za-z0-9_.-]", "_", os.path.splitext(name)[0]) or "file"
    counter = [0]

    def add(check, status, crop_kind, img, caption, page=None):
        counter[0] += 1
        crop_path = os.path.join(evidence_dir, f"{stem}_flag_{counter[0]}.png")
        img.save(crop_path, "PNG")
        crops.append({"check": check, "status": status, "file": name, "kind": crop_kind,
                      "page": page, "path": crop_path, "caption": caption})

    # ---------- images ----------
    doc_img = None
    if kind in _IMAGE_KINDS and path and os.path.exists(path):
        try:
            doc_img = Image.open(path).convert("RGB")
        except Exception:  # noqa: BLE001
            doc_img = None

    if doc_img is not None:
        bbox = meta.get("ela_band_bbox")
        if bbox and len(bbox) == 4:
            try:
                bb = [int(v) for v in bbox]
                add("Error Level Analysis", "warn", "ela-document", _crop_marked(doc_img, [bb], 60, 40),
                    "The region Error Level Analysis flagged, cut from the submitted document.")
                heat_path = meta.get("ela_evidence")
                if heat_path and os.path.exists(heat_path):
                    heat = Image.open(heat_path).convert("RGB")
                    if heat.size != doc_img.size:
                        heat = heat.resize(doc_img.size)
                    add("Error Level Analysis", "warn", "ela-heatmap", _crop_marked(heat, [bb], 60, 40),
                        "The same region in the ELA heatmap. Brighter means it recompressed "
                        "differently from the rest of the image.")
            except Exception:  # noqa: BLE001
                pass

    # ---------- findings that quote a value ----------
    page_imgs = {}
    if kind == "pdf":
        for idx, p in enumerate(meta.get("page_images") or [], start=1):
            try:
                if os.path.exists(p):
                    page_imgs[idx] = Image.open(p).convert("RGB")
            except Exception:  # noqa: BLE001
                continue

    if doc_img is not None:
        boxes = [{"text": b.get("text", ""), "box": b.get("box"), "page": 1} for b in (ocr_boxes or [])
                 if b.get("box")]
    else:
        boxes = [dict(w) for w in (pdf_words or []) if w.get("box")]

    if boxes and (doc_img is not None or page_imgs):
        for f in findings:
            if f.status not in ("warn", "fail") or f.check in _SKIP_CHECKS:
                continue
            made = 0
            for tok, entry in _locate(_tokens(f.detail), boxes):
                if made >= _MAX_PER_FINDING:
                    break
                page = entry.get("page", 1)
                img = doc_img if doc_img is not None else page_imgs.get(page)
                if img is None:
                    continue
                try:
                    where = f", page {page}" if doc_img is None else ""
                    add(f.check, f.status, "value", _crop_marked(img, [entry["box"]]),
                        f"'{tok}' as it appears in the document{where}.", page=page)
                    made += 1
                except Exception:  # noqa: BLE001
                    continue

    # ---------- PDF revisions ----------
    if kind == "pdf" and path and any(
            f.check == "PDF revisions" and f.status in ("warn", "fail") for f in findings):
        for crop in _revision_pairs(path, name, evidence_dir, stem, counter[0]):
            counter[0] += 1
            crops.append(crop)
    return crops
