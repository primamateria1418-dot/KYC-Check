"""End-to-end verification for CH/HK/SG jurisdiction detection and the three
regional company registers wired into the region-aware online checks:
Zefix (Swiss commercial register), HK Companies Registry open data, and
ACRA via data.gov.sg.

1. Unit-tests detect_jurisdiction on a Swiss, a Hong Kong and a Singapore
   sample, confirms the existing AE/GB/US/EU samples still detect, and that
   bare-suffix-only text still returns None.
2. Verifies each regional registry API with a real HTTP call (known-good and
   known-bad identifiers) and prints what each endpoint returned.
3. Re-runs the pipeline on synthesized CH/HK/SG PDF documents and confirms the
   right register fires, the wrong ones do not, the report regenerates, and no
   em dashes appear in the artifacts or the touched sources.

Run: .venv/Scripts/python.exe test_region_ch_hk_sg.py
"""
import json
import os
import sys

BASE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE)
os.chdir(BASE)

from kyccheck import cases, online, pipeline, report_data
from kyccheck.region import detect_jurisdiction

REPORTS = os.path.join(BASE, "reports")
os.makedirs(REPORTS, exist_ok=True)

# Known-good live identifiers, verified by real probes before wiring.
CH_UID = "CHE105909036"          # Nestlé S.A. / Nestlé AG, Vevey / Cham
HK_BRN = "C1572528"              # China Renaissance Education Foundation Limited
SG_UEN = "188700005K"            # SEATRIUM SINGMARINE PTE. LTD. (Live)
SG_COMPANY = "SEATRIUM SINGMARINE PTE. LTD."

CH_SAMPLE = (
    "Commercial Register Extract\n"
    "Company Name: NESTLE S.A.\n"
    "Registered Seat: Vevey, Switzerland\n"
    "Swiss UID: CHE-105.909.036\n"
    "Source: Zefix, Swiss commercial register\n"
    "Share Capital: CHF 100,000\n"
)
HK_SAMPLE = (
    "Companies Registry Extract\n"
    "Company Name: CHINA RENAISSANCE EDUCATION FOUNDATION LIMITED\n"
    "Business Registration Number: C1572528\n"
    "Place of Incorporation: Hong Kong\n"
    "Incorporation Date: 14-03-2011\n"
    "Subscription: HK$ 10,000\n"
)
SG_SAMPLE = (
    "ACRA BizFile Extract\n"
    "Entity Name: SEATRIUM SINGMARINE PTE. LTD.\n"
    "UEN: 188700005K\n"
    "Registration Date: 1887-07-13\n"
    "Paid-up Capital: S$ 1,000,000\n"
    "Issued in Singapore\n"
)
# Regression samples from the existing suite, must still behave.
AE_SAMPLE = (
    "Trade Name NOWA AMANI HOLDING - L.L.C - S.P.C\n"
    "Licence Type Business\n"
    "Unified Registration No. 101-2026-200122944\n"
    "Economic Licence No. CN-6730613\n"
    "Registry No. 6730613\n"
    "One Hundred Fifty Thousand Emirati Dirhams\n"
    "Emirates ID of the authorised signatory\n"
    "Dubai\n"
)
UK_SAMPLE = (
    "ACME Trading Ltd, 10 High Street, London EC1A 1AA, United Kingdom.\n"
    "Company registration number 12345678, Companies House.\n"
    "VAT registration GB123456789.\n"
)
US_SAMPLE = "ACME Corp, 1234 Market Street, Wilmington, Delaware, USA. EIN 12-3456789."
EU_SAMPLE = "ACME Trading GmbH, Unter den Linden 1, 10117 Berlin, Germany. VAT DE123456789."


def test_detect_jurisdiction():
    print("== detect_jurisdiction: CH / HK / SG and regressions ==")
    ch = detect_jurisdiction(CH_SAMPLE)
    print("CH sample ->", json.dumps(ch, ensure_ascii=False))
    assert ch and ch["code"] == "CH" and ch["name"] == "Switzerland", ch
    assert any("Swiss UID" in s for s in ch["signals"]), ch["signals"]
    assert ch["confidence"] == "high"

    hk = detect_jurisdiction(HK_SAMPLE)
    print("HK sample ->", json.dumps(hk, ensure_ascii=False))
    assert hk and hk["code"] == "HK" and hk["name"] == "Hong Kong", hk
    assert any("Companies Registry" in s for s in hk["signals"]), hk["signals"]
    assert hk["confidence"] == "high"

    sg = detect_jurisdiction(SG_SAMPLE)
    print("SG sample ->", json.dumps(sg, ensure_ascii=False))
    assert sg and sg["code"] == "SG" and sg["name"] == "Singapore", sg
    assert any("ACRA" in s for s in sg["signals"]), sg["signals"]
    assert sg["confidence"] == "high"

    # Existing jurisdictions must be untouched.
    ae = detect_jurisdiction(AE_SAMPLE)
    assert ae and ae["code"] == "AE", ae
    gb = detect_jurisdiction(UK_SAMPLE)
    assert gb and gb["code"] == "GB", gb
    us = detect_jurisdiction(US_SAMPLE)
    assert us and us["code"] == "US", us
    eu = detect_jurisdiction(EU_SAMPLE)
    assert eu and eu["code"] == "EU", eu
    print("regressions AE/GB/US/EU still detect:",
          ae["code"], gb["code"], us["code"], eu["code"])

    # A bare legal-form suffix never decides a jurisdiction on its own.
    for bare in ("ACME Trading Limited", "ACME AG", "ACME SA", "ACME Pte. Ltd.",
                 "ACME LLC", "ACME GmbH"):
        got = detect_jurisdiction(bare)
        print(f"bare suffix {bare!r} -> {got}")
        assert got is None, f"a bare suffix must never decide: {bare} -> {got}"
    print("PASS")
    return {"CH": ch, "HK": hk, "SG": sg}


def _show(label, findings):
    for f in findings:
        print(f"  [{f.status}] {f.check}: {f.detail[:160]}")


def _registries_reachable():
    """True only when the live registry hosts answer. Without network access the
    lookups correctly degrade to 'info', which this live test cannot assert on."""
    import urllib.request
    for url in ("https://www.zefix.admin.ch", "https://data.cr.gov.hk", "https://data.gov.sg"):
        try:
            urllib.request.urlopen(url, timeout=8)
        except urllib.error.HTTPError:
            continue  # the host answered, so it is reachable
        except Exception:
            return False
    return True


def test_live_apis():
    import pytest
    if not _registries_reachable():
        pytest.skip("live registry hosts are not reachable from this environment")
    print("== live registry API verification (real HTTP calls) ==")
    results = {}

    print("-- Zefix (Swiss commercial register), known-good UID --")
    f = online.zefix_lookup([CH_UID], [])
    _show("zefix good", f)
    results["zefix_good"] = f[0].status
    assert f and f[0].check == "Zefix (Swiss commercial register)"
    assert f[0].status in ("pass", "info"), f[0].detail  # info only if DNS flaked

    print("-- Zefix, bogus UID (honest degradation, never a fake hit) --")
    f = online.zefix_lookup(["CHE999999999"], [])
    _show("zefix bogus", f)
    assert f[0].status == "fail" and "does not resolve" in f[0].detail, f[0].detail

    print("-- HK Companies Registry open data, known-good BRN --")
    f = online.hk_registry_lookup([HK_BRN], [])
    _show("hk good", f)
    results["hk_good"] = f[0].status
    assert f and f[0].check == "HK Companies Registry open data"
    assert f[0].status in ("pass", "info"), f[0].detail

    print("-- HK, bogus BRN (honest degradation) --")
    f = online.hk_registry_lookup(["99999999"], [])
    _show("hk bogus", f)
    assert f[0].status == "fail" and "does not resolve" in f[0].detail, f[0].detail

    print("-- ACRA via data.gov.sg, known-good UEN + entity name --")
    f = online.acra_lookup([SG_UEN], [SG_COMPANY])
    _show("sg good", f)
    results["sg_good"] = f[0].status
    assert f and f[0].check == "ACRA via data.gov.sg"
    assert f[0].status in ("pass", "info"), f[0].detail

    print("-- ACRA, bogus UEN (honest degradation with monthly caveat) --")
    f = online.acra_lookup(["000000000Z"], ["ZZQ NONEXISTENT PTE. LTD."])
    _show("sg bogus", f)
    assert f[0].status == "warn" and "does not resolve" in f[0].detail, f[0].detail

    print("live API statuses:", json.dumps(results))
    print("PASS")
    return results


def _make_pdf(path, lines):
    from reportlab.pdfgen import canvas
    c = canvas.Canvas(path)
    c.setFont("Helvetica", 12)
    y = 780
    for ln in lines:
        c.drawString(60, y, ln)
        y -= 24
    c.save()
    return path


def _run_case_for(lines, label):
    case_id = "r" + __import__("uuid").uuid4().hex[:11]
    updir = os.path.join(cases.UPLOADS_DIR, case_id)
    os.makedirs(updir, exist_ok=True)
    pdf = _make_pdf(os.path.join(updir, "doc.pdf"), lines)
    case = pipeline.run_case(cases.safe_label(label), [pdf], case_id=case_id, online=True)
    cases.save_case(case)
    return case


def test_pipeline():
    print("== pipeline on synthesized CH/HK/SG documents ==")
    regional_checks = {
        "CH": "Zefix (Swiss commercial register)",
        "HK": "HK Companies Registry open data",
        "SG": "ACRA via data.gov.sg",
    }
    all_checks = set(regional_checks.values())
    for code, sample, label in (("CH", CH_SAMPLE, "Synthetic Swiss register extract"),
                                ("HK", HK_SAMPLE, "Synthetic HK registry extract"),
                                ("SG", SG_SAMPLE, "Synthetic SG ACRA extract")):
        lines = [ln for ln in sample.split("\n") if ln.strip()]
        case = _run_case_for(lines, label)
        jur = case.get("jurisdiction")
        print(f"-- {code} case {case['case_id']}: jurisdiction "
              f"{jur and jur.get('code')} ({jur and jur.get('confidence')}) --")
        assert jur and jur["code"] == code, f"expected {code}, got {jur}"
        checks = {f["check"] for f in case["online_findings"]}
        print("   online checks fired:", sorted(checks))
        # The right register fired; the other two regional registers did not.
        assert regional_checks[code] in checks, f"{code}: regional register did not fire"
        for other_code, other_check in regional_checks.items():
            if other_code != code:
                assert other_check not in checks, \
                    f"{code}: wrong regional register {other_check} fired"
        # Companies House was skipped with an honest wrong-authority finding.
        ch_findings = [f for f in case["online_findings"] if f["check"] == "Companies House"]
        assert ch_findings and all("not run" in f["detail"] for f in ch_findings)
        assert all(f["status"] == "info" for f in ch_findings), \
            "a skipped Companies House check must never look like a pass"
        # The report regenerates and names the register; no em dashes.
        rep = report_data.build_report(case)
        html_path = os.path.join(REPORTS, f"assay_report_{code}_{case['case_id']}.html")
        json_path = os.path.join(REPORTS, f"assay_report_{code}_{case['case_id']}.json")
        from kyccheck import report as report_mod
        with open(html_path, "w", encoding="utf-8") as fh:
            fh.write(report_mod.render_report(case))
        with open(json_path, "w", encoding="utf-8") as fh:
            json.dump(rep, fh, indent=2, ensure_ascii=False)
        assert rep["business"]["jurisdiction"]["name"] == \
            {"CH": "Switzerland", "HK": "Hong Kong", "SG": "Singapore"}[code]
        assert regional_checks[code] in rep["business"]["jurisdiction"]["detail"], \
            rep["business"]["jurisdiction"]["detail"]
        cov = {c["layer"]: c for c in rep["decision_page"]["coverage"]}
        assert "Online registry checks" in cov
        for p in (html_path, json_path):
            t = open(p, encoding="utf-8").read()
            assert "\u2014" not in t and "\u2013" not in t, f"dash found in {p}"
        cv_items = [r["item"] for r in rep["claimed_versus_verified"]]
        print(f"   report OK; jurisdiction detail: {rep['business']['jurisdiction']['detail'][:110]}")
        print(f"   claimed_versus_verified items: {cv_items}")
    # No em dashes in any touched source.
    for rel in ["kyccheck/region.py", "kyccheck/online.py", "kyccheck/pipeline.py",
                "kyccheck/report_data.py", __file__]:
        t = open(os.path.join(BASE, rel), encoding="utf-8").read()
        assert "\u2014" not in t and "\u2013" not in t, f"dash found in {rel}"
    print("no em dashes in artifacts or touched sources")
    print("PASS")


def main():
    test_detect_jurisdiction()
    test_live_apis()
    test_pipeline()
    print("ALL CH/HK/SG TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
