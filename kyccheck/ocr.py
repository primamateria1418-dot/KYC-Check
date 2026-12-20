"""OCR adapter. Tries RapidOCR (bundled ONNX models, offline), then tesseract.

If neither is installed the pipeline continues and the report says OCR was skipped.
"""

_ENGINE = None


def _get_engine():
    global _ENGINE
    if _ENGINE is not None:
        return _ENGINE
    try:
        from rapidocr_onnxruntime import RapidOCR
        _ENGINE = ("rapid", RapidOCR())
        return _ENGINE
    except Exception:  # noqa: BLE001
        pass
    try:
        import shutil
        import pytesseract
        if shutil.which("tesseract"):
            _ENGINE = ("tess", pytesseract)
            return _ENGINE
    except Exception:  # noqa: BLE001
        pass
    _ENGINE = ("none", None)
    return _ENGINE


def engine_name():
    kind, _ = _get_engine()
    return kind


def ocr_image(path):
    """Return dict with available, text, lines. Never raises."""
    kind, engine = _get_engine()
    if engine is None:
        return {"available": False, "text": "", "lines": [],
                "reason": "No OCR engine installed (rapidocr-onnxruntime or tesseract)."}
    try:
        if kind == "rapid":
            result, _elapsed = engine(path)
            if not result:
                return {"available": True, "text": "", "lines": [], "reason": "No text found."}
            lines = [str(item[1]) for item in result]
            boxes = []
            for item in result:
                try:
                    xs = [float(p[0]) for p in item[0]]
                    ys = [float(p[1]) for p in item[0]]
                    boxes.append({"text": str(item[1]),
                                  "box": [int(min(xs)), int(min(ys)), int(max(xs)), int(max(ys))]})
                except Exception:  # noqa: BLE001
                    continue
            return {"available": True, "text": "\n".join(lines), "lines": lines,
                    "boxes": boxes, "reason": None}
        text = engine.image_to_string(path)
        lines = [ln for ln in text.splitlines() if ln.strip()]
        return {"available": True, "text": text, "lines": lines, "reason": None}
    except Exception as exc:  # noqa: BLE001
        return {"available": False, "text": "", "lines": [],
                "reason": f"OCR failed: {type(exc).__name__}"}