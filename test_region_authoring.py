"""End-to-end verification for jurisdiction detection, region-aware registry
gating, UAE identifier validation and categorised authoring-software detection.

1. Unit-tests detect_jurisdiction on a UAE sample, a UK sample and an
   ambiguous sample with no signals.
2. Unit-tests the authoring categorisation (macOS Producer must be honest
   weak context, Photoshop must be a named strong signal).
3. Sanity-checks that a UK-flavoured input still reaches Companies House and
   that an undetermined jurisdiction labels the UK query as a default.
4. Re-runs the pipeline on uploads/a8ec41488a12/Nowa Amani Holding CIS.pdf
   (the real UAE case), preserving the recorded human decision and the LLM
   opinion, then verifies: jurisdiction detected as United Arab Emirates with
   signals, Companies House NOT run with an honest wrong-authority finding,
   UAE identifier format findings present, and the report showing the
   jurisdiction.
5. Regenerates the report in all three formats and checks for em dashes.

Run: .venv/Scripts/python.exe test_region_authoring.py
"""
import json
import os
import sys
import uuid

BASE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE)
os.chdir(BASE)

from kyccheck import cases, online, pipeline, pdf_report, report as report_mod, report_data
from kyccheck.authoring import classify_authoring_software, describe_authoring_software
from kyccheck.region import detect_jurisdiction

REPORTS = os.path.join(BASE, "reports")
os.makedirs(REPORTS, exist_ok=True)

UAE_SAMPLE = (
    "Trade Name NOWA AMANI HOLDING - L.L.C - S.P.C\n"
    "Licence Type Business\n"
    "Unified Registration No. 101-2026-200122944\n"
    "Economic Licence No. CN-6730613\n"
    "Registry No. 6730613\n"
    "Customs Registration No.\n"
    "One Hundred Fifty Thousand Emirati Dirhams\n"
    "Emirates ID of the authorised signatory\n"
    "Dubai\n"
)
UK_SAMPLE = (
    "ACME Trading Ltd, 10 High Street, London EC1A 1AA, United Kingdom.\n"
    "Company registration number 12345678, Companies House.\n"
    "VAT registration GB123456789.\n"
)
AMBIGUOUS_SAMPLE = "ACME Trading LLC, 123 Main Street, Anytown, total 1,500.00"


def test_detect_jurisdiction():
    print("== detect_jurisdiction unit tests ==")
    ae = detect_jurisdiction(UAE_SAMPLE)
    print("UAE sample ->", json.dumps(ae, ensure_ascii=False))
    assert ae and ae["code"] == "AE" and ae["name"] == "United Arab Emirates"
    assert any("Emirates ID" in s for s in ae["signals"]), ae["signals"]
    assert any("Unified Registration" in s for s in ae["signals"])
    assert ae["confidence"] == "high"

    gb = detect_jurisdiction(UK_SAMPLE)
    print("UK sample  ->", json.dumps(gb, ensure_ascii=False))
    assert gb and gb["code"] == "GB" and gb["name"] == "United Kingdom"
    assert any("Companies House" in s for s in gb["signals"])

    amb = detect_jurisdiction(AMBIGUOUS_SAMPLE)
    print("Ambiguous LLC-only ->", amb)
    assert amb is None, "a bare LLC must never decide a jurisdiction"

    none = detect_jurisdiction("Invoice 42, amount 250.00, no regional wording.")
    print("No signals ->", none)
    assert none is None
    print("PASS")


def test_authoring():
    print("== authoring categorisation unit tests ==")
    assert classify_authoring_software("Adobe Photoshop 26.1")[0] == "image_editor"
    assert classify_authoring_software("Foxit Editor")[0] == "pdf_editor"
    assert classify_authoring_software("Adobe Illustrator")[0] == "vector_design"
    assert classify_authoring_software("Microsoft Word")[0] == "office_suite"
    assert classify_authoring_software("Totally Unknown Tool 9.9") is None

    st, det = describe_authoring_software("macOS Version 15.3.1 (Build 24D70)", "PDF Producer")
    print("macOS Producer ->", st, "|", det[:120])
    assert st == "info" and "not an editor" in det and "macOS" in det
    st2, det2 = describe_authoring_software("Adobe Photoshop 26.1", "PDF Producer")
    print("Photoshop      ->", st2, "|", det2[:120])
    assert st2 == "warn" and "Adobe Photoshop" in det2
    print("PASS")


def test_region_aware_gating():
    print("== region-aware online gating (no network: no CH key is used) ==")
    key_path = os.path.expanduser("~/.secrets/companies-house.key")
    print("Companies House key configured:", os.path.exists(key_path)
          or bool(os.environ.get("COMPANIES_HOUSE_API_KEY")))
    gb = detect_jurisdiction(UK_SAMPLE)
    ae = detect_jurisdiction(UAE_SAMPLE)

    # UK jurisdiction: Companies House must still be queried.
    uk_findings = online.run_online_checks([], [], ["ACME Trading Ltd"], [], jurisdiction=gb)
    ch = [f for f in uk_findings if f.check == "Companies House"]
    print("UK jurisdiction -> Companies House findings:", [(f.status, f.detail[:80]) for f in ch])
    assert ch, "UK-flavoured input must still trigger the Companies House check"

    # Undetermined jurisdiction: UK register runs as a labelled default.
    none_findings = online.run_online_checks([], [], ["ACME Trading"], [], jurisdiction=None)
    ch_none = [f for f in none_findings if f.check == "Companies House"]
    assert ch_none and "jurisdiction could not be determined" in ch_none[0].detail
    print("Undetermined    -> Companies House finding says jurisdiction not determined: OK")

    # UAE jurisdiction: Companies House must NOT run, honest wrong-authority finding.
    ae_findings = online.run_online_checks([], [], ["Nowa Amani Holding LLC SPC"], [], jurisdiction=ae)
    ch_ae = [f for f in ae_findings if f.check == "Companies House"]
    assert len(ch_ae) == 1 and ch_ae[0].status == "info"
    assert "not run" in ch_ae[0].detail and "United Arab Emirates" in ch_ae[0].detail
    assert "skipped: no API key" not in ch_ae[0].detail
    print("UAE jurisdiction->", ch_ae[0].status, "|", ch_ae[0].detail[:140])
    print("PASS")


def rerun_uae_case():
    print("== rerunning the real UAE case a8ec41488a12 ==")
    pdf_src = os.path.join(BASE, "uploads", "a8ec41488a12", "Nowa Amani Holding CIS.pdf")
    assert os.path.exists(pdf_src), f"missing {pdf_src}"
    old = cases.load_case("a8ec41488a12") or {}
    old_decision = old.get("decision")
    old_llm = old.get("llm_analysis") or {}

    case = pipeline.run_case(cases.safe_label("Nowa Amani Holding CIS"), [pdf_src],
                             case_id="a8ec41488a12", online=True)
    # Preserve the recorded human decision and audit fields.
    if old_decision:
        case["decision"] = old_decision
    case["submitted_by"] = old.get("submitted_by", "")
    case["counterparty"] = old.get("counterparty", "")

    # Duplicate detection against earlier cases, skipping this case's own copy.
    index = cases.known_hashes()
    from kyccheck.intake import Finding
    dups = []
    for fr in case["files"]:
        sha = fr["meta"].get("sha256")
        if sha and sha in index and index[sha][0] != case["case_id"]:
            dups.append(Finding(
                "Duplicate detection", "warn",
                f"'{fr['meta']['name']}' is byte for byte identical to "
                f"'{index[sha][1]}' from case {index[sha][0]}."))
    case["cross_findings"].extend(f.to_dict() for f in dups)
    pipeline.finalize_case(case)

    # LLM opinion: refresh it, but keep the stored one if the call fails.
    llm = pipeline.add_llm_analysis(case)
    if not llm.get("available") and old_llm.get("available"):
        case["llm_analysis"] = old_llm
        print("LLM refresh unavailable; keeping the stored opinion from",
              old_llm.get("provider"), old_llm.get("model"))
    cases.save_case(case)

    # ---- assertions ----
    jur = case.get("jurisdiction")
    print("jurisdiction:", json.dumps(jur, ensure_ascii=False))
    assert jur and jur["code"] == "AE", f"expected AE, got {jur}"
    joined_signals = "; ".join(jur["signals"])
    for want in ("Emirates ID", "Unified Registration", "Economic Licence",
                 "Customs Registration", "Trade Name", "Arabic"):
        assert want in joined_signals, f"missing UAE signal {want!r} in {joined_signals}"

    ch_findings = [f for f in case["online_findings"] if f["check"] == "Companies House"]
    print("Companies House findings:", [(f["status"], f["detail"][:100]) for f in ch_findings])
    assert ch_findings, "an honest Companies House finding must appear"
    assert all("not run" in f["detail"] for f in ch_findings), \
        "Companies House must NOT have been run for a UAE document"
    assert all("United Arab Emirates" in f["detail"] for f in ch_findings)
    assert not any(f["status"] in ("pass", "fail", "warn") for f in ch_findings), \
        "a skipped check must never look like a pass"

    uf = case.get("region_findings", [])
    print("region findings:")
    for f in uf:
        print(f"  [{f['status']}] {f['check']}: {f['detail'][:130]}")
    assert uf, "UAE identifier validation findings must appear"
    checks = {f["check"] for f in uf}
    assert "UAE identifiers" in checks and "UAE registry lookup" in checks
    assert any(f["status"] == "pass" and "Unified Registration No." in f["detail"] for f in uf)
    assert any("dubaipulse.gov.ae" in f["detail"] for f in uf), \
        "the honest 'no live UAE registry' finding must name the real options"

    # Authoring software on the real file: macOS Producer must be honest info.
    af = [f for fr in case["files"] for f in fr["findings"] if f["check"] == "Authoring software"]
    print("authoring findings:", [(f["status"], f["detail"][:100]) for f in af])
    assert af and all(f["status"] == "info" for f in af), \
        "the macOS Producer must not be flagged as an editor warn"
    assert any("macOS" in f["detail"] and "not an editor" in f["detail"] for f in af)

    print("risk:", case["risk_score"], case["routing"], case["counts"])

    # ---- report in all three formats ----
    print("== rendering all three report formats ==")
    cid = case["case_id"]
    html_path = os.path.join(REPORTS, f"assay_report_regioncheck_{cid}.html")
    pdf_path = os.path.join(REPORTS, f"assay_report_regioncheck_{cid}.pdf")
    json_path = os.path.join(REPORTS, f"assay_report_regioncheck_{cid}.json")
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(report_mod.render_report(case))
    with open(pdf_path, "wb") as f:
        f.write(pdf_report.render_pdf(case))
    rep = report_data.build_report(case)
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(rep, f, indent=2, ensure_ascii=False)
    for p in (html_path, pdf_path, json_path):
        print("wrote", p, os.path.getsize(p), "bytes")

    # The report must show the detected jurisdiction.
    assert rep["business"]["jurisdiction"]["detected"] is True
    assert rep["business"]["jurisdiction"]["name"] == "United Arab Emirates"
    cov_layers = {c["layer"]: c for c in rep["decision_page"]["coverage"]}
    assert "Jurisdiction detection" in cov_layers
    print("coverage[Jurisdiction detection]:", cov_layers["Jurisdiction detection"]["state"],
          "|", cov_layers["Jurisdiction detection"]["detail"][:120])
    cv_items = [r["item"] for r in rep["claimed_versus_verified"]]
    assert "Document jurisdiction" in cv_items
    comp_rows = [r for r in rep["claimed_versus_verified"] if r["item"] == "Company name"]
    assert comp_rows and all(r["verdict"] == "couldn't check" for r in comp_rows), \
        "company rows must stay honestly unverified for a UAE document"
    html_text = open(html_path, encoding="utf-8").read()
    assert "United Arab Emirates" in html_text
    assert "detected: United Arab Emirates" in html_text

    # No em dashes in the rendered artifacts or in any source we touched.
    for path in (html_path, json_path):
        t = open(path, encoding="utf-8").read()
        assert "\u2014" not in t, f"em dash found in {path}"
    src_files = ["kyccheck/region.py", "kyccheck/authoring.py", "kyccheck/online.py",
                 "kyccheck/pipeline.py", "kyccheck/report_data.py", "kyccheck/report.py",
                 "kyccheck/pdf_report.py", "kyccheck/pdf_forensics.py",
                 "kyccheck/image_forensics.py", "kyccheck/cli.py", __file__]
    for rel in src_files:
        t = open(os.path.join(BASE, rel), encoding="utf-8").read()
        assert "\u2014" not in t and "\u2013" not in t, f"dash found in {rel}"
    print("no em dashes in artifacts or touched sources")
    print("PDF report size:", os.path.getsize(pdf_path), "bytes; /Image objects:",
          open(pdf_path, "rb").read().count(b"/Image"))
    print("DONE")
    return case


def main():
    test_detect_jurisdiction()
    test_authoring()
    test_region_aware_gating()
    rerun_uae_case()
    print("ALL TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())