"""Case storage and the CRM handoff shape.

Cases live as JSON under cases/, originals under uploads/. The CRM bridge is
deliberately thin for now: crm_payload() produces exactly the shape Datawealth
needs so wiring it later is a one-function job.
"""
import json
import os
import re

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CASES_DIR = os.path.join(BASE_DIR, "cases")
UPLOADS_DIR = os.path.join(BASE_DIR, "uploads")

os.makedirs(CASES_DIR, exist_ok=True)
os.makedirs(UPLOADS_DIR, exist_ok=True)

_SAFE_LABEL = re.compile(r"[^A-Za-z0-9 _.-]+")


def safe_label(label):
    return _SAFE_LABEL.sub("", label).strip()[:80] or "Untitled case"


def save_case(case):
    path = os.path.join(CASES_DIR, case["case_id"] + ".json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(case, f, indent=2, ensure_ascii=False)
    return path


def load_case(case_id):
    path = os.path.join(CASES_DIR, case_id + ".json")
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def list_cases():
    out = []
    for name in os.listdir(CASES_DIR):
        if not name.endswith(".json"):
            continue
        try:
            with open(os.path.join(CASES_DIR, name), encoding="utf-8") as f:
                case = json.load(f)
            out.append({
                "case_id": case["case_id"],
                "label": case["label"],
                "created_utc": case.get("created_utc", ""),
                "risk_score": case.get("risk_score", 0),
                "routing": case.get("routing", "review"),
                "file_count": len(case.get("files", [])),
            })
        except (json.JSONDecodeError, KeyError, OSError):
            continue
    out.sort(key=lambda c: c.get("created_utc", ""), reverse=True)
    return out


def known_hashes():
    """Map sha256 -> (case_id, file_name) across every stored case, for duplicate hits."""
    index = {}
    for case in list_cases():
        full = load_case(case["case_id"])
        if not full:
            continue
        for fr in full.get("files", []):
            sha = fr.get("meta", {}).get("sha256")
            if sha:
                index[sha] = (full["case_id"], fr["meta"]["name"])
    return index


def crm_payload(case, contact_id=None):
    """The shape the CRM integration will consume. contact_id fills in later."""
    return {
        "contact_id": contact_id,
        "case_id": case["case_id"],
        "label": case["label"],
        "verified_utc": case["created_utc"],
        "verdict": case["routing"],
        "risk_score": case["risk_score"],
        "documents": [
            {
                "name": fr["meta"]["name"],
                "type": fr["meta"].get("detected_label"),
                "sha256": fr["meta"].get("sha256"),
            }
            for fr in case.get("files", [])
        ],
        "summary": {
            "fails": case["counts"]["fail"],
            "warns": case["counts"]["warn"],
        },
    }