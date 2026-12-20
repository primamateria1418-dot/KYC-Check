"""FastAPI server: drag and drop intake, case pages, downloadable reports.

Run with:  .venv/Scripts/python.exe -m uvicorn kyccheck.server:app --port 3600
"""
import os
import shutil
import uuid

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, Response

from . import cases, pipeline, report as report_mod

app = FastAPI(title="Assay Check", version="0.1.0")

UI_HTML = """<!DOCTYPE html>
<html lang='en'>
<head>
<meta charset='utf-8'/>
<meta name='viewport' content='width=device-width, initial-scale=1'/>
<title>Assay Check</title>
<style>
  :root { --paper:#faf9f5; --ink:#0f1a16; --accent:#7CC4F0; --line:#e4dfd2; }
  * { box-sizing:border-box; }
  body { margin:0; background:var(--paper); color:var(--ink);
         font-family:'Inter','Segoe UI',system-ui,sans-serif; }
  .wrap { max-width:760px; margin:0 auto; padding:40px 24px; }
  h1 { margin:0 0 4px; font-size:24px; }
  .sub { color:#5B6470; font-size:14px; margin-bottom:28px; }
  .drop { border:2px dashed #B9B2A2; border-radius:12px; background:#fff;
          padding:48px 24px; text-align:center; cursor:pointer; transition:border-color .15s; }
  .drop.over { border-color:var(--accent); background:#EFF7FC; }
  .drop strong { display:block; font-size:16px; margin-bottom:6px; }
  .drop span { color:#5B6470; font-size:13px; }
  .row { display:flex; gap:12px; margin-top:16px; }
  input[type=text] { flex:1; padding:12px 14px; border:1px solid #D8D2C4; border-radius:8px;
                     font-size:14px; background:#fff; }
  button { padding:12px 22px; background:var(--accent); color:var(--ink); border:0; border-radius:8px;
           font-size:14px; font-weight:600; cursor:pointer; }
  button:disabled { opacity:.5; cursor:default; }
  #files { margin-top:14px; font-size:13px; color:#5B6470; }
  #status { margin-top:14px; font-size:14px; }
  .cases { margin-top:36px; }
  .cases h2 { font-size:14px; text-transform:uppercase; letter-spacing:.06em; color:#5B6470; }
  .case-row { display:flex; justify-content:space-between; align-items:center; background:#fff;
              border:1px solid #E2DED4; border-radius:8px; padding:10px 14px; margin-top:8px;
              font-size:13px; text-decoration:none; color:var(--ink); }
  .badge { padding:2px 10px; border-radius:999px; font-size:11px; font-weight:600; color:#fff; }
  .b-clean { background:#2E7D4F; } .b-review { background:#B26A00; } .b-escalate { background:#B3372F; }
</style>
</head>
<body>
<div class='wrap'>
  <h1><a href='/' style='color:inherit;text-decoration:none'>Assay Check</a></h1>
  <div class='sub'>Drop every file that belongs to one KYC submission. The tool runs integrity,
  metadata, tamper and consistency checks, then gives you a risk report.</div>
  <div class='drop' id='drop'>
    <strong>Drop files here, or click to browse</strong>
    <span>IDs, passports, statements, certificates. Multiple files at once is normal.</span>
    <input type='file' id='picker' multiple style='display:none'/>
  </div>
  <div id='files'></div>
  <div class='row'>
    <input type='text' id='label' placeholder='Case label, e.g. Acme Trading Ltd, KYC batch 12'/>
    <button id='run' disabled>Run checks</button>
  </div>
  <div class='row'>
    <input type='text' id='counterparty' placeholder='Counterparty name (who the docs are about), optional'/>
    <input type='email' id='email' placeholder='Your email, stored with the submission, optional'/>
  </div>
  <label style='display:flex;gap:8px;align-items:center;margin-top:10px;font-size:13px;color:#5B6470'>
    <input type='checkbox' id='online'/> Run online registry checks (GLEIF LEI, EU VAT via VIES, OFAC sanctions, plus the company registry matching the document's jurisdiction: Zefix, HK Companies Registry, Singapore ACRA; UK Companies House if a key is configured)
  </label>
  <div id='status'></div>
  <div class='cases'>
    <h2>Recent cases</h2>
    <div id='caselist'></div>
  </div>
</div>
<script>
const drop = document.getElementById('drop');
const picker = document.getElementById('picker');
const filesDiv = document.getElementById('files');
const runBtn = document.getElementById('run');
const statusDiv = document.getElementById('status');
let chosen = [];

function refreshFiles() {
  filesDiv.textContent = chosen.length ? chosen.length + ' file(s) queued: ' + chosen.map(f => f.name).join(', ') : '';
  runBtn.disabled = chosen.length === 0;
}
drop.addEventListener('click', () => picker.click());
picker.addEventListener('change', () => { chosen = Array.from(picker.files); refreshFiles(); });
['dragover','dragenter'].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.add('over'); }));
['dragleave','drop'].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.remove('over'); }));
drop.addEventListener('drop', e => { chosen = Array.from(e.dataTransfer.files); refreshFiles(); });

runBtn.addEventListener('click', async () => {
  const fd = new FormData();
  fd.append('label', document.getElementById('label').value);
  fd.append('counterparty_name', document.getElementById('counterparty').value);
  fd.append('submitter_email', document.getElementById('email').value);
  if (document.getElementById('online').checked) fd.append('online', 'true');
  chosen.forEach(f => fd.append('files', f));
  runBtn.disabled = true;
  statusDiv.textContent = 'Running checks...';
  try {
    const res = await fetch('/api/analyze', { method: 'POST', body: fd });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || res.statusText);
    window.location = '/case/' + data.case_id;
  } catch (err) {
    statusDiv.textContent = 'Error: ' + err.message;
    runBtn.disabled = false;
  }
});

async function loadCases() {
  const res = await fetch('/api/cases');
  const list = await res.json();
  const el = document.getElementById('caselist');
  el.innerHTML = list.length ? '' : '<div style="font-size:13px;color:#5B6470;margin-top:8px">Nothing yet.</div>';
  list.slice(0, 12).forEach(c => {
    const a = document.createElement('a');
    a.className = 'case-row';
    a.href = '/case/' + c.case_id;
    a.innerHTML = '<span>' + c.label + ' <span style="color:#5B6470">(' + c.file_count + ' file' + (c.file_count === 1 ? '' : 's') + ', ' + c.created_utc + ')</span></span>' +
      '<span class="badge b-' + c.routing + '">risk ' + c.risk_score + '</span>';
    el.appendChild(a);
  });
}
loadCases();
</script>
</body>
</html>"""


_LANDING_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "assay_site", "index.html")


@app.get("/", response_class=HTMLResponse)
def index():
    """The Assay landing page (assay_site/index.html)."""
    try:
        with open(_LANDING_PATH, "r", encoding="utf-8") as f:
            return f.read()
    except OSError:
        return UI_HTML


@app.get("/app", response_class=HTMLResponse)
def upload_app():
    """The drag and drop intake tool."""
    return UI_HTML


@app.get("/api/cases")
def api_cases():
    return cases.list_cases()


@app.post("/api/analyze")
async def analyze(label: str = Form(""), online: bool = Form(False),
                  submitter_email: str = Form(""), counterparty_name: str = Form(""),
                  record: bool = Form(True),
                  files: list[UploadFile] = File(...)):
    if not files:
        raise HTTPException(status_code=400, detail="No files uploaded.")
    case_id = uuid.uuid4().hex[:12]
    upload_dir = os.path.join(cases.UPLOADS_DIR, case_id)
    os.makedirs(upload_dir, exist_ok=True)
    saved = []
    for upload in files:
        name = os.path.basename(upload.filename or f"file_{len(saved)}")
        dest = os.path.join(upload_dir, name)
        # Avoid collisions inside the same case.
        if os.path.exists(dest):
            stem, ext = os.path.splitext(name)
            dest = os.path.join(upload_dir, f"{stem}_{len(saved)}{ext}")
        with open(dest, "wb") as out:
            shutil.copyfileobj(upload.file, out)
        saved.append(dest)

    case = pipeline.run_case(cases.safe_label(label), saved, case_id=case_id, online=online)
    # Carry the submission context on the case so the report's audit section
    # can state who sent the files and about whom, without needing Supabase.
    case["submitted_by"] = submitter_email.strip()
    case["counterparty"] = counterparty_name.strip()

    # Duplicate detection against every stored case.
    index = cases.known_hashes()
    dup_findings = []
    from .intake import Finding
    for fr in case["files"]:
        sha = fr["meta"].get("sha256")
        if sha and sha in index:
            other_id, other_name = index[sha]
            if other_id != case_id:
                dup_findings.append(Finding(
                    "Duplicate detection", "warn",
                    f"'{fr['meta']['name']}' is byte for byte identical to "
                    f"'{other_name}' from an earlier case ({other_id}). Same file, "
                    "reused across submissions."))
    case["cross_findings"].extend(f.to_dict() for f in dup_findings)
    pipeline.finalize_case(case)
    pipeline.add_llm_analysis(case)  # swappable LLM analyst opinion (gufo/groq)

    cases.save_case(case)

    supabase_status = None
    if record:
        supabase_status = pipeline.record_case_to_supabase(
            case, saved, submitter_email=submitter_email.strip(),
            counterparty_name=counterparty_name.strip(), source="assay-check-local")
        if supabase_status.get("enabled") and supabase_status.get("submission_id"):
            cases.save_case(case)  # persist the supabase reference on the case

    # Double opt-in confirmation email, when the submitter gave an address.
    # A mail failure is reported, never raised, so it can't break the analysis.
    email_status = None
    if submitter_email.strip():
        from . import email_send
        email_status = email_send.send_confirmation(case, submitter_email.strip())
        cases.save_case(case)  # persist the confirmation token on the case

    return {"case_id": case_id, "risk_score": case["risk_score"], "routing": case["routing"],
            "supabase": supabase_status, "email": email_status}


@app.get("/case/{case_id}", response_class=HTMLResponse)
def case_page(case_id: str):
    case = cases.load_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")
    return report_mod.render_report(case)


@app.get("/report/{case_id}")
def case_report_download(case_id: str):
    case = cases.load_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")
    html_text = report_mod.render_report(case)
    safe = cases.safe_label(case.get("label", "case")).replace(" ", "_") or "case"
    return Response(
        content=html_text,
        media_type="text/html",
        headers={"Content-Disposition": f"attachment; filename=kyc_report_{safe}_{case_id}.html"})


@app.get("/report/pdf/{case_id}")
def case_pdf_download(case_id: str):
    from . import pdf_report
    case = cases.load_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")
    pdf_bytes = pdf_report.render_pdf(case)
    safe = cases.safe_label(case.get("label", "case")).replace(" ", "_") or "case"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=kyc_report_{safe}_{case_id}.pdf"})


@app.get("/report/json/{case_id}")
def case_report_json(case_id: str):
    from . import report_data
    case = cases.load_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")
    return report_data.build_report(case)


@app.post("/case/{case_id}/decision")
async def case_decision_post(case_id: str, request: Request):
    """Record the human decision on the case (approve / request / reject)."""
    import time as _time
    from pydantic import BaseModel, ValidationError

    class Decision(BaseModel):
        action: str
        decided_by: str = ""

    case = cases.load_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")
    try:
        body = Decision.model_validate_json(await request.body())
    except ValidationError:
        raise HTTPException(status_code=422, detail="Invalid decision body.")
    if body.action not in ("approve", "request", "reject"):
        raise HTTPException(status_code=422, detail="Unknown decision action.")
    case["decision"] = {
        "action": body.action,
        "decided_by": body.decided_by.strip() or "unknown",
        "decided_utc": _time.strftime("%Y-%m-%d %H:%M:%S UTC", _time.gmtime()),
    }
    cases.save_case(case)
    return {"case_id": case_id, "decision": case["decision"]}


@app.get("/confirm/{case_id}", response_class=HTMLResponse)
def confirm_email(case_id: str, t: str = ""):
    """Double opt-in step two: verify the token, mark the address confirmed and
    deliver the report links by email."""
    case = cases.load_case(case_id)
    token = case.get("email_confirm_token") if case else None
    if not token or token != t:
        return HTMLResponse(
            "<div style='font-family:Arial,sans-serif;color:#0f1a16;max-width:560px;"
            "margin:48px auto'><h2>Link not valid</h2><p>That confirmation link is "
            "not valid, or it has already been used.</p></div>",
            status_code=400)
    if not case.get("email_confirmed"):
        case["email_confirmed"] = True
        cases.save_case(case)
        from . import email_send
        email_send.send_report(case, case.get("submitted_by", ""))
    return HTMLResponse(
        "<div style='font-family:Arial,sans-serif;color:#0f1a16;max-width:560px;"
        "margin:48px auto'><h2>Email confirmed</h2><p>Thanks, your address is "
        "confirmed and your report links are on their way to your inbox.</p>"
        "<p><a href='/case/" + case_id + "'>Open your report now</a></p></div>")