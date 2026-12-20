"""Brevo transactional email for Assay Check.

Double opt-in: a submission that carries an email address gets a confirmation
link first, and the report is delivered by email only after the submitter
clicks it. Honest degradation: with no API key configured this layer does
nothing and says why, and it never breaks or blocks the analyze flow.
"""
import http.client
import json
import os
import secrets as _secrets
import time

_BREVO_HOST = "api.brevo.com"
# The only verified Brevo sender on this account as of Dec 2026. Override with
# BREVO_FROM_EMAIL / BREVO_FROM_NAME once a branded domain sender is verified.
_DEFAULT_FROM = "primamateria1418@gmail.com"
_DEFAULT_FROM_NAME = "Assay Check"


def _brevo_key():
    key = os.environ.get("BREVO_API_KEY", "").strip()
    if key:
        return key
    path = os.path.expanduser("~/.secrets/brevo.key")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            return f.read().strip()
    return None


def email_enabled():
    return bool(_brevo_key())


def _base_url():
    return os.environ.get("PUBLIC_BASE_URL", "http://127.0.0.1:3600").rstrip("/")


def _now():
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())


def _send(to_email, subject, html_content, text_content):
    """Send one transactional email via Brevo. Returns (sent: bool, err).

    Uses http.client rather than urllib.request: on this host urllib throws
    spurious 401s against some HTTPS APIs that http.client and curl handle
    fine with the identical request.
    """
    key = _brevo_key()
    if not key:
        return False, "no Brevo API key configured"
    if not to_email:
        return False, "no recipient email"
    from_email = os.environ.get("BREVO_FROM_EMAIL", _DEFAULT_FROM)
    from_name = os.environ.get("BREVO_FROM_NAME", _DEFAULT_FROM_NAME)
    payload = json.dumps({
        "sender": {"email": from_email, "name": from_name},
        "to": [{"email": to_email}],
        "subject": subject,
        "htmlContent": html_content,
        "textContent": text_content,
    }).encode("utf-8")
    conn = http.client.HTTPSConnection(_BREVO_HOST, timeout=30)
    try:
        conn.request("POST", "/v3/smtp/email", body=payload, headers={
            "api-key": key,
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "AssayCheck/0.1",
        })
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", "replace")
        if resp.status in (200, 201, 202):
            return True, None
        return False, f"Brevo HTTP {resp.status}: {body[:200]}"
    except OSError as exc:
        return False, f"{type(exc).__name__}: {exc}"
    finally:
        conn.close()


def send_confirmation(case, to_email):
    """Double opt-in step one. Generates and stores a confirmation token on the
    case, then emails the link. The report is delivered only after it is
    clicked. Returns (sent: bool, err: str|None). The caller must save the case
    so the token persists."""
    token = _secrets.token_urlsafe(24)
    case["email_confirm_token"] = token
    case["email_confirm_sent_utc"] = _now()
    case["email_confirmed"] = False
    confirm_url = _base_url() + "/confirm/" + str(case["case_id"]) + "?t=" + token
    report_url = f"{_base_url()}/case/{case['case_id']}"
    subject = "Confirm your email so we can deliver your report"
    html = (
        "<div style='font-family:Arial,sans-serif;color:#0f1a16;line-height:1.5'>"
        "<p>Thanks for submitting your documents to Assay Check.</p>"
        "<p>Please confirm your email address so we can deliver your report:</p>"
        f"<p><a href='{confirm_url}'>{confirm_url}</a></p>"
        "<p>Your report is also available right away at "
        f"<a href='{report_url}'>{report_url}</a>.</p>"
        "<p style='color:#5a6b62;font-size:12px'>We keep your submission and "
        "report for audit purposes and never sell your data. Confirming this "
        "link is how we know the address is yours.</p>"
        "</div>"
    )
    text = (
        "Thanks for submitting your documents to Assay Check.\n\n"
        "Please confirm your email address so we can deliver your report:\n"
        f"{confirm_url}\n\n"
        f"Your report is also available right away at {report_url}.\n\n"
        "We keep your submission and report for audit purposes and never sell "
        "your data.\n"
    )
    return _send(to_email, subject, html, text)


def send_report(case, to_email):
    """Double opt-in step two: deliver the report links after confirmation."""
    report_url = f"{_base_url()}/case/{case['case_id']}"
    pdf_url = f"{_base_url()}/report/pdf/{case['case_id']}"
    subject = "Your Assay Check report is ready"
    html = (
        "<div style='font-family:Arial,sans-serif;color:#0f1a16;line-height:1.5'>"
        "<p>Your email is confirmed. Here is your report:</p>"
        f"<p><a href='{report_url}'>{report_url}</a></p>"
        f"<p>PDF download: <a href='{pdf_url}'>{pdf_url}</a></p>"
        "</div>"
    )
    text = (
        "Your email is confirmed. Here is your report:\n"
        f"{report_url}\n\nPDF download:\n{pdf_url}\n"
    )
    return _send(to_email, subject, html, text)