"""CLI entry point for headless use, including on the CRM machine later.

Usage:
  .venv/Scripts/python.exe -m kyccheck.cli "My case label" file1 file2 ...
"""
import argparse
import os
import shutil
import sys
import uuid

from . import cases, pipeline, report as report_mod


def main(argv=None):
    parser = argparse.ArgumentParser(description="KYC Check: verify a batch of related documents.")
    parser.add_argument("label", nargs="?", default="CLI batch", help="case label")
    parser.add_argument("files", nargs="+", help="files belonging to one KYC submission")
    parser.add_argument("--online", action="store_true",
                        help="run online registry checks (GLEIF LEI, VIES VAT, OFAC sanctions, Companies House)")
    args = parser.parse_args(argv)

    missing = [f for f in args.files if not os.path.exists(f)]
    if missing:
        print("Missing files:", ", ".join(missing))
        return 1

    case_id = uuid.uuid4().hex[:12]
    upload_dir = os.path.join(cases.UPLOADS_DIR, case_id)
    os.makedirs(upload_dir, exist_ok=True)
    saved = []
    for src in args.files:
        dest = os.path.join(upload_dir, os.path.basename(src))
        shutil.copy2(src, dest)
        saved.append(dest)

    case = pipeline.run_case(cases.safe_label(args.label), saved, case_id=case_id, online=args.online)

    # Duplicate detection against earlier cases.
    index = cases.known_hashes()
    from .intake import Finding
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

    cases.save_case(case)

    print(f"Case {case['case_id']}: {case['label']}")
    print(f"Risk score {case['risk_score']}/100, routing: {case['routing_label']}")
    for fr in case["files"]:
        print(f"\n  {fr['meta']['name']} ({fr['meta'].get('detected_label', '?')})")
        for f in fr["findings"]:
            mark = {"fail": "FAIL", "warn": "WARN", "pass": " ok ", "info": "info"}[f["status"]]
            print(f"    [{mark}] {f['check']}: {f['detail']}")
    if case["cross_findings"]:
        print("\n  Cross-file checks:")
        for f in case["cross_findings"]:
            mark = {"fail": "FAIL", "warn": "WARN", "pass": " ok ", "info": "info"}[f["status"]]
            print(f"    [{mark}] {f['check']}: {f['detail']}")
    jur = case.get("jurisdiction")
    if jur:
        print(f"\n  Jurisdiction: {jur['name']} ({jur.get('confidence')} confidence)")
        print(f"    signals: {', '.join(jur.get('signals', []))}")
    else:
        print("\n  Jurisdiction: undetermined from the document text")
    if case.get("region_findings"):
        print("\n  Regional checks:")
        for f in case["region_findings"]:
            mark = {"fail": "FAIL", "warn": "WARN", "pass": " ok ", "info": "info"}[f["status"]]
            print(f"    [{mark}] {f['check']}: {f['detail']}")

    report_path = os.path.join(cases.BASE_DIR, "reports", f"kyc_report_{case_id}.html")
    os.makedirs(os.path.dirname(report_path), exist_ok=True)
    with open(report_path, "w", encoding="utf-8") as fh:
        fh.write(report_mod.render_report(case))
    print(f"\nHTML report written to {report_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())