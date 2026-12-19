"""Record a completed Assay Check case to OUP Studio's Supabase.

Ties each submission back to the CRM contacts table and stores the uploaded
files in the private kyc-documents bucket, so OUP Studio can show exactly what
was submitted and the verdict that came back.

Config is read from environment variables or a supabase_config.json next to the
package. When neither is present the recorder stays inert and the tool keeps
running locally, which is how the standalone test build behaves.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
import uuid
from pathlib import Path

_REST_HEADERS_BASE = {"Content-Type": "application/json"}
BUCKET = "kyc-documents"


class SupabaseRecorder:
    def __init__(self, url: str | None = None, service_key: str | None = None):
        self.url = (url or os.environ.get("SUPABASE_URL") or "").rstrip("/")
        self.key = service_key or os.environ.get("SUPABASE_SERVICE_ROLE_KEY") or ""
        if not self.url or not self.key:
            cfg = Path(__file__).resolve().parent.parent / "supabase_config.json"
            if not cfg.exists():
                cfg = Path.home() / ".secrets" / "oup-supabase.json"
            if cfg.exists():
                try:
                    data = json.loads(cfg.read_text(encoding="utf-8"))
                    self.url = (data.get("url") or "").rstrip("/")
                    self.key = data.get("service_key") or ""
                except Exception:
                    pass

    @property
    def enabled(self) -> bool:
        return bool(self.url and self.key)

    def _headers(self, extra: dict | None = None) -> dict:
        h = {"apikey": self.key, "Authorization": f"Bearer {self.key}"}
        if extra:
            h.update(extra)
        return h

    def _post(self, path: str, body: bytes, headers: dict) -> tuple[int, str]:
        req = urllib.request.Request(f"{self.url}{path}", data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.status, resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", "replace")
        except Exception as e:  # network/DNS flakiness should not kill the run
            return 0, str(e)

    def _insert(self, table: str, row: dict) -> dict | None:
        body = json.dumps(row).encode("utf-8")
        headers = self._headers({**_REST_HEADERS_BASE, "Prefer": "return=representation"})
        status, text = self._post(f"/rest/v1/{table}", body, headers)
        if status in (200, 201):
            try:
                rows = json.loads(text)
                return rows[0] if isinstance(rows, list) and rows else (rows if isinstance(rows, dict) else None)
            except Exception:
                return {}
        return {"_error": f"{table} insert {status}: {text[:200]}"}

    def _upload(self, path: str, data: bytes, mime: str) -> dict | None:
        headers = self._headers({"Content-Type": mime or "application/octet-stream"})
        status, text = self._post(f"/storage/v1/object/{BUCKET}/{path}", data, headers)
        if status in (200, 201, 204):
            return {"path": path}
        return {"_error": f"storage upload {path} {status}: {text[:200]}"}

    def record_case(self, case: dict, files: list[dict], submitter_email: str = "",
                    counterparty_name: str = "", contact_id: str | None = None,
                    source: str = "assay-check-local") -> dict:
        """files: list of {'path': <local file>, 'filename':..., 'detected_type':...,
        'mime':..., 'sha256':..., 'size_bytes':..., 'findings': [...]}"""
        if not self.enabled:
            return {"enabled": False, "reason": "supabase not configured"}

        routing = case.get("routing") or case.get("verdict") or ""
        sub = self._insert("kyc_submissions", {
            "contact_id": contact_id,
            "counterparty_name": counterparty_name or None,
            "submitter_email": submitter_email or None,
            "source": source,
            "risk_score": case.get("risk_score"),
            "routing": routing or None,
            "status": "received",
            "report_json": case,
        })
        if not sub or "_error" in (sub or {}):
            return {"enabled": True, "error": (sub or {}).get("_error", "submission insert failed"), "submission": None}

        sub_id = sub.get("id") or str(uuid.uuid4())
        stored, errors = [], []
        for f in files:
            local = f.get("path")
            try:
                blob = Path(local).read_bytes()
            except Exception as e:
                errors.append(f"read {local}: {e}")
                continue
            name = f.get("filename") or Path(local).name
            obj_path = f"{sub_id}/{f.get('sha256', 'file')}_{name}"
            up = self._upload(obj_path, blob, f.get("mime", ""))
            if up and "_error" not in up:
                stored.append(up["path"])
            else:
                errors.append((up or {}).get("_error", "upload failed"))
            frow = self._insert("kyc_files", {
                "submission_id": sub_id,
                "filename": name,
                "detected_type": f.get("detected_type"),
                "mime": f.get("mime"),
                "sha256": f.get("sha256"),
                "size_bytes": f.get("size_bytes"),
                "storage_path": up.get("path") if up and "_error" not in up else None,
                "findings_json": f.get("findings"),
            })
            if frow and "_error" in frow:
                errors.append(frow["_error"])

        return {"enabled": True, "submission_id": sub_id, "stored": stored, "errors": errors}