"""End-to-end test for the rebuilt report layer.

1. Re-runs the pipeline on uploads/a8ec41488a12/Nowa Amani Holding CIS.pdf
   (bilingual PDF), overwriting case a8ec41488a12 so the stored case gains
   page images and clean pdfplumber text. Online checks re-run (degrade
   honestly if the network fails).
2. Runs a fresh case on samples/passport_tampered.jpg (ELA marker case).
3. Renders HTML + PDF + JSON for both cases into reports/ and verifies the
   acceptance points.
"""
import json
import os
import shutil
import sys
import uuid

from kyccheck import cases, pipeline, report as report_mod, pdf_report, report_data

BASE = os.path.dirname(os.path.abspath(__file__))
REPORTS = os.path.join(BASE, "reports")
os.makedirs(REPORTS, exist_ok=True)


def run_case_on(src_paths, label, case_id=None, online=True):
    case_id = case_id or uuid.uuid4().hex[:12]
    upload_dir = os.path.join(cases.UPLOADS_DIR, case_id)
    os.makedirs(upload_dir, exist_ok=True)
    saved = []
    for src in src_paths:
        dest = os.path.join(upload_dir, os.path.basename(src))
        if os.path.abspath(src) != os.path.abspath(dest):
            shutil.copy2(src, dest)
        saved.append(dest)
    old = cases.load_case(case_id) or {}
    case = pipeline.run_case(cases.safe_label(label), saved, case_id=case_id, online=online)
    case["submitted_by"] = old.get("submitted_by", "")
    case["counterparty"] = old.get("counterparty", "")
    # Preserve a recorded human decision across re-runs of the same case.
    if old.get("decision"):
        case["decision"] = old["decision"]
    # Duplicate detection, skipping this case's own prior copy.
    index = cases.known_hashes()
    from kyccheck.intake import Finding
    dups = []
    for fr in case["files"]:
        sha = fr["meta"].get("sha256")
        if sha and sha in index and index[sha][0] != case_id:
            dups.append(Finding(
                "Duplicate detection", "warn",
                f"'{fr['meta']['name']}' is byte for byte identical to "
                f"'{index[sha][1]}' from case {index[sha][0]}."))
    case["cross_findings"].extend(f.to_dict() for f in dups)
    pipeline.finalize_case(case)
    # Keep the stored LLM opinion if the refresh fails (never blocks the run).
    old_llm = old.get("llm_analysis") or {}
    llm = pipeline.add_llm_analysis(case)
    if not llm.get("available") and old_llm.get("available"):
        case["llm_analysis"] = old_llm
    cases.save_case(case)
    return case


def render_all(case, tag):
    cid = case["case_id"]
    html_path = os.path.join(REPORTS, f"assay_report_{tag}_{cid}.html")
    pdf_path = os.path.join(REPORTS, f"assay_report_{tag}_{cid}.pdf")
    json_path = os.path.join(REPORTS, f"assay_report_{tag}_{cid}.json")
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(report_mod.render_report(case))
    with open(pdf_path, "wb") as f:
        f.write(pdf_report.render_pdf(case))
    rep = report_data.build_report(case)
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(rep, f, indent=2, ensure_ascii=False)
    return html_path, pdf_path, json_path


def main():
    pdf_src = os.path.join(BASE, "uploads", "a8ec41488a12", "Nowa Amani Holding CIS.pdf")
    passport_src = os.path.join(BASE, "samples", "passport_tampered.jpg")

    print("== rerunning PDF case a8ec41488a12 ==")
    case_pdf = run_case_on([pdf_src], "Nowa Amani Holding CIS", case_id="a8ec41488a12")
    meta = case_pdf["files"][0]["meta"]
    print("page_images:", meta.get("page_images"))
    print("ocr available:", case_pdf["files"][0]["ocr"]["available"])
    preview = case_pdf["files"][0]["ocr"].get("text_preview", "")
    print("text preview head:", preview[:200].replace("\n", " | "))
    # Garble check: pypdf-style runs of symbols should be gone. Look for the
    # clean brand tokens pdfplumber produces.
    assert "Nowa Amani Holding" in preview or "NOWA AMANI" in preview.upper(), \
        "pdfplumber text did not produce clean brand tokens"
    assert meta.get("page_images"), "no page images were rendered"
    for p in meta["page_images"]:
        assert os.path.exists(p) and os.path.getsize(p) > 20_000, f"page image missing/tiny: {p}"
    print("risk:", case_pdf["risk_score"], case_pdf["routing"])

    print("== running passport case ==")
    case_img = run_case_on([passport_src], "Passport tamper test")
    imeta = case_img["files"][0]["meta"]
    print("ela bbox:", imeta.get("ela_band_bbox"), "ela evidence:", bool(imeta.get("ela_evidence")))
    print("risk:", case_img["risk_score"], case_img["routing"])

    print("== rendering all three formats ==")
    paths_pdf = render_all(case_pdf, "pdfcase")
    paths_img = render_all(case_img, "imgcase")
    for p in paths_pdf + paths_img:
        print("wrote", p, os.path.getsize(p), "bytes")

    # ---- acceptance checks ----
    print("== acceptance ==")
    # (a) no garbled symbols in report text
    html_text = open(paths_pdf[0], encoding="utf-8").read()
    assert "Nowa Amani Holding" in html_text
    bad = [ch for ch in html_text if ch in "\ufffd\u25a1" ]
    print("(a) html contains clean brand text, replacement chars:", len(bad))

    # (b) PDF report contains rendered page images
    pdf_bytes = open(paths_pdf[1], "rb").read()
    img_count = pdf_bytes.count(b"/Image")
    print(f"(b) pdf size {len(pdf_bytes)} bytes, /Image objects: {img_count}")
    assert img_count >= 2 and len(pdf_bytes) > 100_000

    # (c)+(d)+(e) via build_report structure
    rep = report_data.build_report(case_pdf)
    dp = rep["decision_page"]
    print("(c) page1 decision fields:", dp["verdict_headline"], dp["risk_score"],
          dp["recommended_action"], "coverage entries:", len(dp["coverage"]))
    f0 = rep["findings"][0]
    print("(d) worst finding:", f0["check"], "| evidence keys:", sorted(f0["evidence"].keys()),
          "| source:", f0["source"], "| confidence:", f0["confidence"],
          "| resolution:", f0["resolution"][:60])
    assert all(k in f0 for k in ("what", "why", "evidence", "source", "timestamp",
                                 "confidence", "resolution"))
    print("(e) cv rows:", len(rep["claimed_versus_verified"]),
          "| business sections:", sorted(rep["business"].keys()),
          "| audit fields:", sorted(rep["audit"].keys()))

    # JSON validity
    rep2 = json.load(open(paths_pdf[2], encoding="utf-8"))
    print("(f) json reloads, report_id:", rep2["report_id"])

    # em-dash check on rendered artifacts
    for path in (paths_pdf[0], paths_pdf[2], paths_img[0], paths_img[2]):
        t = open(path, encoding="utf-8").read()
        assert "\u2014" not in t, f"em dash found in {path}"
    print("no em dashes in html/json artifacts")

    print("DONE")
    print("PDFCASE_HTML=" + paths_pdf[0])
    print("PDFCASE_PDF=" + paths_pdf[1])
    print("PDFCASE_JSON=" + paths_pdf[2])
    print("IMGCASE_HTML=" + paths_img[0])
    print("IMGCASE_PDF=" + paths_img[1])
    print("IMGCASE_JSON=" + paths_img[2])


if __name__ == "__main__":
    sys.exit(main())