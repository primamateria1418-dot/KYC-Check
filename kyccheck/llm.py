"""Swappable LLM analysis layer for Assay Check.

Reads llm_config.json (a provider selector plus one profile per provider). The
default provider is "gufo", the local OpenAI-compatible server serving
Qwen4-OBLITERATED. Flip "provider" to "groq" in that file (or set
LLM_PROVIDER=groq) to run the same analysis through the Groq API with
openai/gpt-oss-120b, the model OUP Studio uses. Both speak the OpenAI chat
completions API, so the swap is a config change, not a code change.

The LLM never replaces the deterministic forensic score. It reads the extracted
document text and the forensic findings and returns a plain-language assessment
that is stored alongside the rule-based verdict.
"""
from __future__ import annotations

import base64
import http.client
import io
import json
import os
import re
import time
from pathlib import Path
from urllib.parse import urlparse

_CONFIG_PATH = Path(__file__).resolve().parent.parent / "llm_config.json"

# Groq sits behind Cloudflare, which rejects the default python user-agent with
# a 403. A browser UA is harmless against the local server and required for Groq.
_BROWSER_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
               "(KHTML, like Gecko) Chrome/120.0 Safari/537.36")

_SYSTEM = (
    "You are the KYC document analyst inside Assay Check, a document and business "
    "verification tool. You may be given the actual document images alongside the "
    "text extracted from them and the results of deterministic forensic checks. If "
    "images are provided, inspect them directly for layout, typography, security "
    "features and signs of editing or replacement. If only text is available, work "
    "from the text and findings and say plainly if it is too garbled to judge.\n\n"
    "Produce a concise, honest assessment. Never invent facts that are not in the "
    "input. Keep the whole reply under 180 words.\n\n"
    "Reply in exactly this structure:\n"
    "OVERALL: <clean | review | escalate> - <one line why>\n"
    "RED FLAGS: <specific concerns from the images or findings, or 'none'>\n"
    "CONSISTENCY: <one line on whether the documents appear to belong together>\n"
    "CONFIDENCE: <high | medium | low> - <one line why>"
)

# Kinds we can hand to a vision model as a document image.
_IMAGE_KINDS = ("jpeg", "png", "webp", "tiff", "bmp", "heic")


def _collect_images(case: dict, max_images: int = 4, max_side: int = 800) -> list:
    """Gather document images (and ELA heatmaps) from the case, downsampled and
    base64-encoded as data URLs, so a vision model can see them. Image files
    contribute the scan plus any ELA heatmap; a PDF contributes its rendered
    pages plus the ELA heatmaps of any embedded images it carried. Without the
    PDF pages a text-only document case sent zero images and the analyst worked
    blind. Never raises; returns whatever it could encode."""
    out = []
    try:
        from PIL import Image
    except Exception:
        return out
    for fr in case.get("files", []):
        if len(out) >= max_images:
            break
        meta = fr.get("meta", {}) or {}
        kind = meta.get("detected_kind")
        paths = []
        if kind in _IMAGE_KINDS:
            paths = [meta.get("path"), meta.get("ela_evidence")]
        elif kind == "pdf":
            paths = list((meta.get("page_images") or [])[:2])
            for emb in (meta.get("embedded_images") or []):
                if emb.get("ela_evidence"):
                    paths.append(emb["ela_evidence"])
        for p in paths:
            if len(out) >= max_images:
                break
            if not p or not os.path.exists(p):
                continue
            try:
                img = Image.open(p).convert("RGB")
                img.thumbnail((max_side, max_side))
                buf = io.BytesIO()
                img.save(buf, "JPEG", quality=82)
                out.append("data:image/jpeg;base64," + base64.b64encode(buf.getvalue()).decode())
            except Exception:
                continue
    return out


def _post_json(url: str, headers: dict, payload: bytes, timeout: int = 180, retries: int = 4):
    """POST JSON via http.client; returns (status_code, response_bytes).

    Deliberately not urllib.request: on this host urllib was throwing spurious
    401s against Groq even with a verified-valid key, while http.client and
    curl both auth fine with the identical request. This box's getaddrinfo is
    also flaky, so connection-level failures are retried with backoff. Any HTTP
    response (including 4xx) is returned as-is; only transport errors retry.
    """
    parsed = urlparse(url)
    path = (parsed.path or "/") + (("?" + parsed.query) if parsed.query else "")
    last_err = None
    for attempt in range(retries):
        conn = None
        try:
            conn_cls = (http.client.HTTPSConnection if parsed.scheme == "https"
                        else http.client.HTTPConnection)
            conn = conn_cls(parsed.hostname, parsed.port, timeout=timeout)
            conn.request("POST", path, body=payload, headers=headers)
            resp = conn.getresponse()
            return resp.status, resp.read()
        except (OSError, http.client.HTTPException) as exc:
            last_err = exc
            time.sleep(min(2 ** attempt, 8))
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
    raise last_err


class LLMClient:
    def __init__(self):
        cfg = {}
        if _CONFIG_PATH.exists():
            try:
                cfg = json.loads(_CONFIG_PATH.read_text(encoding="utf-8"))
            except Exception:
                cfg = {}
        profiles = cfg.get("profiles", {}) or {}
        provider = os.environ.get("LLM_PROVIDER") or cfg.get("provider") or "gufo"
        profile = profiles.get(provider, {}) or {}
        self.provider = provider
        self.base_url = (os.environ.get("LLM_BASE_URL") or profile.get("base_url") or "").rstrip("/")
        self.model = os.environ.get("LLM_MODEL") or profile.get("model") or ""
        key = os.environ.get("LLM_API_KEY") or profile.get("api_key") or ""
        if not key and profile.get("api_key_file"):
            kf = Path(os.path.expanduser(profile["api_key_file"]))
            if kf.exists():
                key = kf.read_text(encoding="utf-8").strip()
        self.api_key = key
        self.disable_thinking = bool(profile.get("disable_thinking"))
        self.enabled = bool(self.base_url and self.model)

    def _call(self, user_prompt, images, max_tokens, temperature):
        """One chat completion attempt. Returns (content_or_None, vision_rejected).
        Never raises."""
        if images:
            content = [{"type": "text", "text": user_prompt}]
            for url in images:
                content.append({"type": "image_url", "image_url": {"url": url}})
        else:
            content = user_prompt
        body = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": _SYSTEM},
                {"role": "user", "content": content},
            ],
            "max_tokens": max_tokens,
            "temperature": temperature,
        }
        # Qwen4 is a reasoning model: its chain-of-thought otherwise eats the
        # token budget and the reply comes back truncated or empty.
        if self.disable_thinking:
            body["chat_template_kwargs"] = {"enable_thinking": False}
        headers = {"Content-Type": "application/json", "Accept": "*/*", "User-Agent": _BROWSER_UA}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        try:
            status, raw = _post_json(f"{self.base_url}/chat/completions", headers,
                                     json.dumps(body).encode())
        except Exception:
            return None, False
        try:
            data = json.loads(raw.decode("utf-8", "replace"))
        except Exception:
            return None, False
        if status == 200:
            try:
                return data["choices"][0]["message"].get("content"), False
            except Exception:
                return None, False
        blob = json.dumps(data).lower()
        # A 400 while image blocks were sent means this model will not take
        # vision input (Groq's gpt-oss-120b answers "content must be a string").
        vision_rejected = bool(images) and (
            status == 400 or any(k in blob for k in (
                "image", "vision", "multimodal", "does not support", "unsupported")))
        return None, vision_rejected

    def complete(self, user_prompt: str, images=None, max_tokens: int = 900, temperature: float = 0.2):
        """Returns the assistant text, or None on failure (never raises). Tries the
        images first; if the model rejects image input, retries text-only."""
        if not self.enabled:
            return None
        imgs = list(images or [])
        while True:
            content, vision_rejected = self._call(user_prompt, imgs, max_tokens, temperature)
            if content is not None:
                return content
            if imgs and vision_rejected:
                imgs = []  # model is text-only; fall back so the analysis still runs
                continue
            return None


def _build_prompt(case: dict) -> str:
    parts = []
    for fr in case.get("files", []):
        meta = fr.get("meta", {})
        name = meta.get("name", "unknown")
        kind = meta.get("detected_kind", "?")
        parts.append(f"--- Document: {name} ({kind}) ---")
        ocr = fr.get("ocr", {})
        text = (ocr.get("text_preview") or "").strip()
        parts.append("Extracted text:\n" + (text if text else "(no text could be extracted)"))
        flagged = [f for f in fr.get("findings", []) if f.get("status") in ("fail", "warn")]
        if flagged:
            parts.append("Forensic findings (fail/warn):")
            for f in flagged:
                parts.append(f"  - [{f.get('status')}] {f.get('check')}: {f.get('detail')}")
        else:
            parts.append("Forensic findings: no fail/warn signals.")
    cross = [f for f in case.get("cross_findings", []) if f.get("status") in ("fail", "warn")]
    if cross:
        parts.append("Cross-document checks (fail/warn):")
        for f in cross:
            parts.append(f"  - [{f.get('status')}] {f.get('check')}: {f.get('detail')}")
    parts.append(f"Rule-based score: {case.get('risk_score')} (routing {case.get('routing')}). "
                 "Treat this as one input, not a conclusion.")
    return "\n\n".join(parts)


def _sanitize(text: str) -> str:
    """Enforce the no-em-dash house rule on model output.

    The model occasionally emits em dashes or en dashes; user-facing strings
    must never contain them, so they are replaced before the analysis is
    stored or rendered anywhere.
    """
    return text.replace("\u2014", " - ").replace("\u2013", "-")


def parse_overall_and_flags(analysis: str):
    """Pull the OVERALL verdict and the individual RED FLAGS out of the
    analyst's reply so they can be folded into the findings and the score.

    Returns (overall, flags): overall is 'clean', 'review', 'escalate' or '',
    and flags are the concern strings. Tolerates the model not following the
    exact structure, and never raises.
    """
    if not analysis:
        return "", []
    overall = ""
    try:
        m = re.search(r"OVERALL\s*:\s*(clean|review|escalate)", analysis, re.IGNORECASE)
        if m:
            overall = m.group(1).lower()
        flags = []
        fm = re.search(r"RED\s*FLAGS\s*:(.*?)(?:\n\s*[A-Z][A-Z ]{2,}\s*:|\Z)",
                       analysis, re.IGNORECASE | re.DOTALL)
        if fm:
            block = fm.group(1).strip()
            if block and block.lower() != "none":
                for part in re.split(r"[\n;]+", block):
                    part = part.strip().strip("-\u2022*").strip()
                    if part and part.lower() != "none":
                        flags.append(part)
        return overall, flags[:6]
    except Exception:  # noqa: BLE001
        return overall, []


def analyze_case(case: dict) -> dict:
    """Run the LLM analysis over a finished case. Never raises; degrades to
    {'available': False, ...} when no provider is configured or the call fails."""
    client = LLMClient()
    if not client.enabled:
        return {"available": False, "reason": "No LLM provider configured."}
    images = _collect_images(case)
    text = client.complete(_build_prompt(case), images=images)
    if text is None:
        return {"available": False, "provider": client.provider, "model": client.model,
                "reason": "LLM call failed (invalid key, server unreachable, or error)."}
    return {"available": True, "provider": client.provider, "model": client.model,
            "images_sent": len(images), "analysis": _sanitize(text.strip())}