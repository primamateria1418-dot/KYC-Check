"""Image forensics: EXIF metadata, Error Level Analysis, noise consistency."""
import io
import os

import numpy as np
from PIL import Image, ImageChops

from .authoring import describe_authoring_software
from .intake import Finding

# Editing software is categorised in kyccheck.authoring, same as the PDF
# Producer/Creator check: a genuine editor leans warn, a system or camera
# string is honest weak context and never called an 'editor'.

COMMON_SCREEN_SIZES = {
    (1366, 768), (1920, 1080), (2560, 1440), (1280, 720), (3840, 2160),
    (1440, 900), (1680, 1050), (2880, 1800), (1600, 900), (1280, 800),
}


def _exif_summary(img):
    exif = img.getexif()
    if not exif:
        return {}
    # Map the interesting tags by id.
    wanted = {
        259: "Compression", 262: "PhotometricInterpretation", 271: "Make",
        272: "Model", 305: "Software", 306: "DateTime", 315: "Artist",
        34665: "ExifOffset", 36867: "DateTimeOriginal", 36868: "DateTimeDigitized",
    }
    out = {}
    for tag_id, name in wanted.items():
        try:
            val = exif.get(tag_id)
            if val is not None:
                out[name] = str(val)
        except Exception:  # noqa: BLE001
            pass
    try:
        gps = exif.get_ifd(34853)
        if gps:
            out["GPS"] = "yes"
    except Exception:  # noqa: BLE001
        pass
    return out


def _ela(path, evidence_path, quality=75, threshold=8, cell=32):
    """Error Level Analysis at a lower recompression quality, which amplifies
    differences in compression history.

    Returns a dict with hot_ratio and, when a contiguous band of cells
    recompresses differently from its surroundings, a 'band' descriptor.
    A sustained band is the signature of a pasted or edited region; isolated
    hot cells are just text edges and sharp corners.
    """
    img = Image.open(path).convert("RGB")
    buf = io.BytesIO()
    img.save(buf, "JPEG", quality=quality)
    buf.seek(0)
    recompressed = Image.open(buf).convert("RGB")
    if recompressed.size != img.size:
        return None
    diff = np.asarray(ImageChops.difference(img, recompressed), dtype=np.float32)
    amp = np.clip(diff.max(axis=2) * 20, 0, 255).astype(np.uint8)
    if evidence_path:
        try:
            os.makedirs(os.path.dirname(evidence_path), exist_ok=True)
            Image.fromarray(amp).save(evidence_path)
        except OSError:
            pass
    hot = diff.max(axis=2) > threshold
    hot_ratio = float(hot.mean())

    h, w = hot.shape
    rows = h // cell
    cols = w // cell
    if rows < 3 or cols < 3:
        return {"hot_ratio": hot_ratio, "band": None}
    ratios = np.array([
        [float(hot[r * cell:(r + 1) * cell, c * cell:(c + 1) * cell].mean())
         for c in range(cols)]
        for r in range(rows)
    ])
    floor = 0.05
    # A component is a candidate pasted region when it is a substantial 2D area
    # (at least MIN_AREA cells, roughly a 110px square or larger) but NOT dense
    # text or graphics (mean hot share under DENSE_CEILING). Thin text lines,
    # box borders and ruling lines are either too small or too dense, so they
    # drop out here. This is a heuristic; ELA never proves anything on its own.
    MIN_AREA = 12
    DENSE_CEILING = 0.12

    grid = ratios >= floor
    seen = np.zeros_like(grid, dtype=bool)
    band = None
    for r in range(rows):
        for c in range(cols):
            if not grid[r, c] or seen[r, c]:
                continue
            # Flood fill the connected component of hot cells.
            stack = [(r, c)]
            seen[r, c] = True
            cells = []
            while stack:
                rr, cc = stack.pop()
                cells.append((rr, cc))
                for dr, dc in ((1, 0), (-1, 0), (0, 1), (0, -1)):
                    nr, nc = rr + dr, cc + dc
                    if 0 <= nr < rows and 0 <= nc < cols and grid[nr, nc] and not seen[nr, nc]:
                        seen[nr, nc] = True
                        stack.append((nr, nc))
            area = len(cells)
            mean = float(np.mean([ratios[rr, cc] for rr, cc in cells]))
            if area < MIN_AREA or mean >= DENSE_CEILING:
                continue
            if band is None or area > band["area"]:
                # Tighten the reported box to the above-average cells of the
                # component, so stray merged text does not inflate it.
                core = [(rr, cc) for rr, cc in cells if ratios[rr, cc] >= mean]
                if not core:
                    core = cells
                xs = [cc for _, cc in core]
                ys = [rr for rr, _ in core]
                band = {
                    "area": area,
                    "mean": mean,
                    "bbox": (min(xs) * cell, min(ys) * cell,
                             (max(xs) + 1) * cell, (max(ys) + 1) * cell),
                }
    return {"hot_ratio": hot_ratio, "band": band}


def _noise_consistency(gray):
    """PRNU-like check for photographic images: pasted regions carry different noise.

    Returns None when the image is mostly flat (document renders and synthetic
    images), because there the metric measures layout, not tampering.
    """
    hp = gray.astype(np.float32)
    # High pass: pixel minus its 3x3 neighbourhood mean.
    from numpy.lib.stride_tricks import sliding_window_view
    padded = np.pad(hp, 1, mode="edge")
    win = sliding_window_view(padded, (3, 3))
    hp = hp - win.mean(axis=(2, 3))
    var = hp * hp
    h, w = var.shape
    block = 16
    rows = h // block
    cols = w // block
    if rows < 2 or cols < 2:
        return None
    block_vars = np.array([
        var[r * block:(r + 1) * block, c * block:(c + 1) * block].mean()
        for r in range(rows) for c in range(cols)
    ])
    flat_ratio = float((block_vars < 4.0).mean())
    if flat_ratio > 0.5:
        return None  # Mostly flat image, noise metric is meaningless here.
    textured = block_vars[block_vars >= 4.0]
    if len(textured) < 8 or textured.mean() <= 0:
        return None
    cv = float(textured.std() / textured.mean())
    return cv


def analyze_image(path, evidence_dir=None, force_ela=False):
    """Run image metadata and tamper checks. Returns (meta, findings).

    force_ela runs Error Level Analysis even on a lossless original. It is used
    for images extracted from inside a PDF, where a pasted signature or stamp
    hides even when the container itself is not a JPEG.
    """
    findings = []
    meta = {}
    try:
        img = Image.open(path)
        img.load()
    except Exception as exc:  # noqa: BLE001
        findings.append(Finding(
            "Image readability", "fail",
            f"Image could not be opened ({type(exc).__name__})."))
        return meta, findings

    fmt = (img.format or "").upper()
    w, h = img.size
    meta["image_format"] = fmt
    meta["image_size"] = f"{w}x{h}"
    findings.append(Finding(
        "Image format", "info", f"{fmt} image, {w}x{h} pixels."))

    exif = _exif_summary(img)
    meta["exif"] = exif

    software = exif.get("Software")
    if software:
        described = describe_authoring_software(software, "EXIF Software field")
        if described:
            status, detail = described
            findings.append(Finding("Editing software", status, detail))
        else:
            findings.append(Finding(
                "Editing software", "info", f"Software field: {software[:80]}"))

    if not exif:
        findings.append(Finding(
            "Camera metadata", "info",
            "No EXIF metadata at all. Normal for screenshots and processed images, "
            "but a phone or scanner photo of a real document usually carries some."))
    else:
        for key in ("Make", "Model", "DateTimeOriginal", "DateTimeDigitized", "GPS"):
            if key in exif:
                findings.append(Finding(
                    "EXIF " + key, "info", str(exif[key])[:120]))

    if (w, h) in COMMON_SCREEN_SIZES and not exif:
        findings.append(Finding(
            "Screenshot hint", "warn",
            "Dimensions match a common screen resolution and there is no camera "
            "metadata. This looks like a screenshot rather than a scan or photo."))

    # Error Level Analysis only makes sense for JPEG-ish originals, unless the
    # caller forces it for an image pulled out of a PDF.
    if fmt in ("JPEG", "MPO") or force_ela:
        evidence_path = None
        if evidence_dir:
            stem = os.path.splitext(os.path.basename(path))[0]
            evidence_path = os.path.join(evidence_dir, f"{stem}_ela.png")
        result = None
        try:
            result = _ela(path, evidence_path) if evidence_path else _ela(path, None)
        except Exception:  # noqa: BLE001
            result = None
        if result is not None:
            hot_ratio = result["hot_ratio"]
            band = result.get("band")
            meta["ela_hot_ratio"] = round(hot_ratio, 4)
            if evidence_path:
                meta["ela_evidence"] = evidence_path
            if band:
                x0, y0, x1, y1 = band["bbox"]
                # Store the marker box so the PDF report can draw it on the image.
                meta["ela_band_bbox"] = [x0, y0, x1, y1]
                findings.append(Finding(
                    "Error Level Analysis", "warn",
                    f"A contiguous region roughly {x1 - x0}x{y1 - y0}px at ({x0},{y0}) "
                    "recompresses differently from the rest of the image. That is the "
                    "signature of a pasted or edited area. Scans and compressions can "
                    "also shift ELA, so treat this as a strong hint, not proof."))
            else:
                findings.append(Finding(
                    "Error Level Analysis", "pass",
                    f"No contiguous region recompresses differently "
                    f"(overall hot pixel share {hot_ratio * 100:.1f}%)."))

    # Noise consistency across blocks (works for any format).
    try:
        gray = np.asarray(img.convert("L"))
        cv = _noise_consistency(gray)
        if cv is not None:
            meta["noise_cv"] = round(cv, 3)
            if cv > 0.85:
                findings.append(Finding(
                    "Noise consistency", "warn",
                    "Noise levels vary strongly between image regions. Pasted or "
                    "generated areas often carry a different noise signature."))
    except Exception:  # noqa: BLE001
        pass

    return meta, findings