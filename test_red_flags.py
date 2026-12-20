"""Red-flag evidence crops: found from real findings, embedded in the PDF report."""
import os
import shutil

from PIL import Image

from kyccheck import pipeline, red_flags
from kyccheck.pdf_report import render_pdf

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "samples")


def _run(tmp_path, sample):
    dest = tmp_path / sample
    shutil.copy(os.path.join(SAMPLES, sample), dest)
    return pipeline.run_case("red flag test", [str(dest)])


def _crops(case, check=None):
    out = []
    for fr in case["files"]:
        for c in (fr["meta"].get("red_flags") or []):
            if check is None or c["check"] == check:
                out.append(c)
    return out


def test_tokens_skip_hashes_and_dimensions():
    toks = red_flags._tokens(
        "The document number (TP1234567) does not match TP8888888. "
        "SHA-256 7f1f646c47031e01cee22e1fa0a40a3c5424eb93e2d04b7bd3ca788490bb6815, "
        "image 1050x742 pixels, ok.")
    assert "TP1234567" in toks and "TP8888888" in toks
    assert not any(t.startswith("7f1f") or t == "1050x742" for t in toks)


def test_locate_matches_inside_longer_ocr_lines():
    boxes = [{"text": "PASSPORT NO TP1234567", "box": [1, 2, 3, 4]},
             {"text": "unrelated", "box": [5, 6, 7, 8]}]
    hits = red_flags._locate(["TP1234567"], boxes)
    assert len(hits) == 1 and hits[0][1]["box"] == [1, 2, 3, 4]


def test_tampered_passport_gets_ela_and_mrz_crops(tmp_path):
    case = _run(tmp_path, "passport_tampered.jpg")
    ela = _crops(case, "Error Level Analysis")
    assert {c["kind"] for c in ela} == {"ela-document", "ela-heatmap"}
    mrz = _crops(case, "MRZ vs visual zone")
    assert mrz, "the failing MRZ finding should be cut out of the document"
    for c in ela + mrz:
        assert os.path.exists(c["path"])
        assert Image.open(c["path"]).width > 50


def test_clean_documents_make_no_crops(tmp_path):
    assert _crops(_run(tmp_path, "passport_clean.jpg")) == []


def test_visible_pdf_edit_gets_before_and_after(tmp_path):
    case = _run(tmp_path, "statement_edited_visible.pdf")
    pairs = _crops(case, "PDF revisions")
    assert {c["kind"] for c in pairs} == {"revision-before", "revision-after"}
    assert len(pairs) % 2 == 0 and all(os.path.exists(c["path"]) for c in pairs)


def test_invisible_pdf_edit_makes_no_fake_crops(tmp_path):
    # statement_edited.pdf was re-saved but renders identically: say nothing visual.
    case = _run(tmp_path, "statement_edited.pdf")
    assert _crops(case, "PDF revisions") == []


def test_crops_are_embedded_in_the_pdf_report(tmp_path):
    plain = _run(tmp_path, "passport_clean.jpg")
    flagged = _run(tmp_path, "passport_tampered.jpg")
    pdf_plain, pdf_flagged = render_pdf(plain), render_pdf(flagged)
    assert pdf_plain.startswith(b"%PDF") and pdf_flagged.startswith(b"%PDF")
    # Crops add embedded images, so the flagged report is clearly larger.
    assert len(pdf_flagged) > len(pdf_plain) + 20_000
