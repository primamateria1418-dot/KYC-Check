"""On-screen HTML report: the decision view, rendered from report_data.build_report.

Wireframe style: ASSAY brand nav, breadcrumb, verdict headline with the risk
score, marked-up document evidence, findings worst first, and a decision
block that saves to the case audit log. Lead accent is #7CC4F0 per the owner.
No em dashes in any user-facing copy.
"""
from __future__ import annotations

import base64
import html
import io
import os
import re

from .report_data import build_report

_PALETTE = {
    "paper": "#FAF9F5", "ink": "#0F1A16", "accent": "#7CC4F0", "gold": "#C9A24B",
    "nav": "#0F1A16", "muted": "#4F5A54",
    "pass": "#2B7BB0", "warn": "#8A5A00", "fail": "#B3402A", "info": "#5B6470",
}

_BAND_COLOR = {"low": "#2B7BB0", "review": "#8A5A00", "high": "#B3402A"}
_VERDICT_CHIP = {
    "low": ("background:#D9EDF9;color:#174F78", "Low risk"),
    "review": ("background:#D6E9F6;color:#174F78", "Review recommended"),
    "high": ("background:#F6DDD7;color:#8A2C1C", "Escalate"),
}
_ACTION_LABEL = {"approve": "Approve", "ask for the original": "Ask for the original",
                 "escalate": "Escalate"}
_BBOX_RE = re.compile(r"roughly (\d+)x(\d+)px at \((\d+),(\d+)\)")


def _img_data_uri(path):
    if not path or not os.path.exists(path):
        return None
    try:
        with open(path, "rb") as f:
            return "data:image/png;base64," + base64.b64encode(f.read()).decode("ascii")
    except OSError:
        return None


def _marked_document(fr):
    """The document evidence image with the flagged region marked, if any.

    For image files this is the original with a red box drawn around the ELA
    band. For PDFs it is the rendered first page. Returns HTML or "".
    """
    from PIL import Image, ImageDraw

    meta = fr.get("meta") or {}
    bbox = meta.get("ela_band_bbox")
    if not bbox or len(bbox) != 4:
        m = _BBOX_RE.search(" ".join(f.get("detail", "") for f in fr.get("findings", [])))
        if m:
            w, h, x, y = (int(g) for g in m.groups())
            bbox = [x, y, x + w, y + h]

    src = None
    has_marker = False
    if meta.get("ela_evidence") and bbox:
        path = meta.get("path")
        if path and os.path.exists(path):
            try:
                img = Image.open(path).convert("RGB")
                x0, y0, x1, y1 = (max(0, int(v)) for v in bbox)
                x1, y1 = min(x1, img.width), min(y1, img.height)
                if x1 > x0 and y1 > y0:
                    draw = ImageDraw.Draw(img)
                    for t in range(3):
                        draw.rectangle([x0 - t, y0 - t, x1 + t, y1 + t], outline=(214, 48, 42))
                    has_marker = True
                img.thumbnail((900, 900))
                buf = io.BytesIO()
                img.save(buf, "JPEG", quality=85)
                src = "data:image/jpeg;base64," + base64.b64encode(buf.getvalue()).decode()
            except Exception:  # noqa: BLE001
                src = None
    if src is None:
        pages = meta.get("page_images") or []
        if pages:
            src = _img_data_uri(pages[0]) or ""
    if not src:
        return ""
    label = "Flagged area marked" if has_marker else "Document preview"
    cap = ("Red box: the region Error Level Analysis flagged as recompressing "
           "differently. Scans and re-compression can also shift ELA, so treat it "
           "as a strong hint, not proof." if has_marker else
           "Rendered page of the submitted document.")
    return (f"<div class='doc-evidence'><div class='evidence-label'>{label}</div>"
            f"<div class='doc-frame'><img src='{src}' alt='document'/>"
            f"<span class='doc-flag'>{html.escape(label)}</span></div>"
            f"<div class='evidence-cap'>{cap}</div></div>")


def _coverage_html(cov):
    rows = []
    for c in cov:
        ran = c["state"] == "ran"
        chip = ("<span class='state state-ran'>ran</span>" if ran else
                "<span class='state state-couldnt'>couldn't check</span>")
        rows.append(
            f"<tr><td>{html.escape(c['layer'])}</td><td>{chip}</td>"
            f"<td class='cov-detail'>{html.escape(c.get('detail', ''))}</td></tr>")
    return ("<table class='coverage'><thead><tr><th>Layer</th><th>Status</th>"
            "<th>Detail</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>")


def _finding_card(f):
    status = f.get("status", "info")
    icon = {"fail": "&#10007;", "warn": "&#9888;", "pass": "&#10003;", "info": "&#8505;"}.get(status, "&#8505;")
    ev = f.get("evidence") or {}
    ev_html = ""
    img_uri = _img_data_uri(ev.get("image")) if ev.get("image") else None
    if img_uri:
        ev_html += f"<img class='finding-ev-img' src='{img_uri}' alt='evidence'/>"
    elif ev.get("raw_value"):
        ev_html += (f"<div class='finding-ev-raw'><span class='ev-key'>raw value</span>"
                    f"<code>{html.escape(str(ev['raw_value']))}</code></div>")
    if ev.get("note"):
        ev_html += f"<div class='ev-note'>{html.escape(ev['note'])}</div>"
    return f"""
    <div class='finding finding-{status}'>
      <div class='finding-icon'>{icon}</div>
      <div class='finding-body'>
        <div class='finding-title'>{html.escape(f.get('check', 'Finding'))}
          <span class='finding-state state-{status}'>{html.escape(status)}</span></div>
        <div class='finding-what'>{html.escape(f.get('what', ''))}</div>
        <div class='finding-why'>{html.escape(f.get('why', ''))}</div>
        {ev_html}
        <div class='finding-meta'>
          <span>source: {html.escape(f.get('source', ''))}</span>
          <span>confidence: {html.escape(f.get('confidence', 'medium'))}</span>
          <span>{html.escape(f.get('timestamp', ''))}</span>
        </div>
        <div class='finding-resolution'><strong>What would resolve it:</strong>
          {html.escape(f.get('resolution', ''))}</div>
      </div>
    </div>"""


def _decision_block(case):
    recorded = (case.get("decision") or {})
    case_id = html.escape(case.get("case_id", ""))
    if recorded.get("action"):
        labels = {"approve": ("Approved and logged", "#7CC4F0"),
                  "request": ("Original requested", "#E3B65A"),
                  "reject": ("Rejected and logged", "#F08A74")}
        title, color = labels.get(recorded["action"], ("Decision recorded", "#7CC4F0"))
        return f"""
    <div class='decision'>
      <div>
        <div class='decision-title' style='color:{color}'>{html.escape(title)}</div>
        <div class='decision-sub'>Saved to the audit log: {html.escape(recorded.get('decided_by', ''))}
          at {html.escape(recorded.get('decided_utc', ''))}.</div>
      </div>
    </div>"""
    return f"""
    <div class='decision' id='decisionBlock'>
      <div>
        <div class='decision-title'>Your decision</div>
        <div class='decision-sub'>It is saved to the audit log with your name and the time.</div>
      </div>
      <div class='decision-btns'>
        <button onclick="saveDecision('{case_id}','approve')">Approve</button>
        <button class='gold' onclick="saveDecision('{case_id}','request')">Request original</button>
        <button class='reject' onclick="saveDecision('{case_id}','reject')">Reject</button>
      </div>
      <div class='decision-status' id='decisionStatus'></div>
    </div>
    <script>
    async function saveDecision(caseId, action) {{
      const status = document.getElementById('decisionStatus');
      const by = window.prompt('Your name for the audit log:', '') || '';
      try {{
        const res = await fetch('/case/' + caseId + '/decision', {{
          method: 'POST',
          headers: {{'Content-Type': 'application/json'}},
          body: JSON.stringify({{action: action, decided_by: by}})
        }});
        if (!res.ok) throw new Error('HTTP ' + res.status);
        status.textContent = 'Saved. Reloading...';
        setTimeout(() => window.location.reload(), 600);
      }} catch (err) {{
        status.textContent = 'Could not save the decision: ' + err.message;
      }}
    }}
    </script>"""


def render_report(case):
    """Render the full case report as an HTML string."""
    rep = build_report(case)
    dp = rep["decision_page"]
    band = dp["verdict_band"]
    band_color = _BAND_COLOR.get(band, "#8A5A00")
    chip_style, chip_text = _VERDICT_CHIP.get(band, _VERDICT_CHIP["review"])
    case_id = html.escape(case.get("case_id", ""))
    label = html.escape(rep.get("label", "Untitled case"))
    score = dp["risk_score"]
    counts = dp["counts"]

    # Top findings on the decision page, then the rest collapsed.
    top = dp["top_findings"]
    top_ids = {id(f) for f in top}
    rest = [f for f in rep["findings"] if id(f) not in top_ids]
    top_html = "".join(_finding_card(f) for f in top)
    rest_html = "".join(_finding_card(f) for f in rest)

    # Document evidence for the decision page.
    doc_html = ""
    for fr in case.get("files", []):
        doc_html += _marked_document(fr)
        # For PDF cases, show the other rendered pages as smaller thumbnails.
        pages = (fr.get("meta") or {}).get("page_images") or []
        thumbs = "".join(
            f"<img class='page-thumb' src='{_img_data_uri(p)}' alt='page'/>"
            for p in pages[1:3] if _img_data_uri(p))
        if thumbs:
            doc_html += (f"<div class='doc-evidence'><div class='evidence-label'>More rendered pages</div>"
                         f"<div class='thumb-row'>{thumbs}</div></div>")
    if not doc_html:
        for ev in rep.get("evidence_images", []):
            uri = _img_data_uri(ev["path"])
            if uri:
                doc_html = (f"<div class='doc-evidence'><div class='evidence-label'>"
                            f"{html.escape(ev.get('file') or 'evidence')}</div>"
                            f"<div class='doc-frame'><img src='{uri}' alt='evidence'/></div></div>")
                break

    # Claimed versus verified table.
    cv_rows = []
    for r in rep["claimed_versus_verified"]:
        v = r.get("verdict", "couldn't check")
        chip = {"match": "state-match", "mismatch": "state-mismatch",
                "not found": "state-notfound", "possible match": "state-possible",
                "couldn't check": "state-couldnt"}.get(v, "state-couldnt")
        cv_rows.append(
            f"<tr><td>{html.escape(r['item'])}</td>"
            f"<td class='cv-claimed'>{html.escape(str(r.get('claimed', '')))}</td>"
            f"<td><span class='state {chip}'>{html.escape(v)}</span></td>"
            f"<td class='cv-detail'>{html.escape(r.get('verified', '') or r.get('detail', ''))}</td></tr>")
    cv_html = ("<table class='cv'><thead><tr><th>Claim</th><th>What the document says</th>"
               "<th>Verdict</th><th>What was found</th></tr></thead><tbody>"
               + "".join(cv_rows) + "</tbody></table>")

    # Business section.
    biz = rep["business"]
    snap = biz["registry_snapshot"]
    sanc = biz["sanctions_screening"]
    jur_block = biz.get("jurisdiction") or {}
    if jur_block.get("detected"):
        jur_name = html.escape(jur_block.get("name") or "")
        jur_conf = html.escape(jur_block.get("confidence") or "")
        jur_sig = html.escape("; ".join(jur_block.get("signals") or [])[:400])
        jur_html = (f"<div class='biz-block'><div class='biz-title'>Jurisdiction</div>"
                    f"<div class='biz-state state-ran'>detected: {jur_name}</div>"
                    f"<div class='biz-detail'>Confidence: {jur_conf}. Signals: {jur_sig}.</div>"
                    f"<div class='biz-detail muted'>{html.escape(jur_block.get('detail', ''))}</div>"
                    f"</div>")
    else:
        jur_html = ("<div class='biz-block'><div class='biz-title'>Jurisdiction</div>"
                    "<div class='biz-state state-couldnt'>undetermined</div>"
                    f"<div class='biz-detail muted'>{html.escape(jur_block.get('detail', ''))}</div>"
                    "</div>")
    fuzzy_html = ""
    if biz["possible_matches"]:
        items = "".join(
            f"<li><strong>{html.escape(p['name'])}</strong> vs SDN "
            f"'{html.escape(p['matched'])}' at {html.escape(p['similarity'])} similarity. "
            f"{html.escape(p['reason'])}</li>"
            for p in biz["possible_matches"])
        fuzzy_html = (f"<div class='biz-block'><div class='biz-title'>Possible matches</div>"
                      f"<ul class='fuzzy'>{items}</ul></div>")
    names = biz["directors_owners"]["names"]
    names_html = (", ".join(html.escape(n) for n in names) if names
                  else "No person names extracted from these documents.")
    biz_html = f"""
    <section class='card'>
      <h2>Business</h2>
      <div class='biz-grid'>
        <div class='biz-block'>
          <div class='biz-title'>Registry snapshot</div>
          <div class='biz-state state-{'ran' if snap['state'] == 'checked' else 'couldnt'}'>
            {'checked' if snap['state'] == 'checked' else "couldn't check"}</div>
          <div class='biz-detail'>{html.escape(snap.get('detail', ''))}</div>
        </div>
        {jur_html}
        <div class='biz-block'>
          <div class='biz-title'>Directors and owners</div>
          <div class='biz-detail'>{names_html}</div>
          <div class='biz-detail muted'>{html.escape(biz['directors_owners']['ownership_trace'])}</div>
        </div>
        <div class='biz-block'>
          <div class='biz-title'>Sanctions screening</div>
          <div class='biz-detail'>List: {html.escape(sanc['list'])}. {html.escape(sanc['list_version'])}.</div>
          <div class='biz-detail muted'>Names screened: {html.escape(', '.join(sanc['names_screened']) or 'none detected')}.</div>
          <div class='biz-detail muted'>Incorporation date: {html.escape(biz['incorporation_date'])}</div>
          <div class='biz-detail muted'>Filings: {html.escape(biz['filings'])}</div>
        </div>
        <div class='biz-block'>
          <div class='biz-title'>Adverse media</div>
          <div class='biz-state state-{'ran' if biz['adverse_media']['state'] == 'checked' else 'couldnt'}'>{html.escape(biz['adverse_media']['state'])}</div>
          <div class='biz-detail'>{html.escape(biz['adverse_media']['detail'])}</div>
        </div>
      </div>
      {fuzzy_html}
    </section>"""

    # What this check did not verify (consolidated limits). The coverage table
    # shows which layers ran; this is the reader's single place to see the
    # boundaries of the assessment and the step that resolves most of them.
    lim = rep.get("limitations") or {}
    lim_items = lim.get("items") or []
    if lim_items:
        lim_lis = "".join(f"<li>{html.escape(x)}</li>" for x in lim_items)
        limitations_html = f"""
    <section class='card'>
      <h2>What this check did not verify</h2>
      <ul class='limits'>{lim_lis}</ul>
      <div class='biz-detail'>{html.escape(lim.get('resolution', ''))}</div>
    </section>"""
    else:
        limitations_html = ""

    # Audit and integrity.
    audit = rep["audit"]
    files_rows = "".join(
        f"<tr><td>{html.escape(str(f['name']))}</td>"
        f"<td class='sha'><code>{html.escape(str(f['sha256'] or 'n/a'))}</code></td>"
        f"<td>{html.escape(str(f.get('received_utc', '')))}</td>"
        f"<td>{html.escape(str(f.get('received_by', '')))}</td></tr>"
        for f in audit["files"])
    tools = audit["tools"]
    tools_str = ", ".join(f"{k} {v}" for k, v in tools.items())
    dec = audit["decision"]
    recorded_line = ""
    if dec.get("recorded_decision"):
        recorded_line = ("<br/>Recorded decision: " + html.escape(str(dec["recorded_decision"])) +
                         " by " + html.escape(str(dec["decided_by"])) +
                         " at " + html.escape(str(dec["decided_utc"])))
    audit_html = f"""
    <section class='card'>
      <h2>Audit and integrity</h2>
      <div class='biz-detail'>Report ID: <code>{html.escape(audit['report_id'])}</code>.
        Generated: {html.escape(rep['generated_utc'])}.</div>
      <table class='audit-files'><thead><tr><th>File</th><th>SHA-256</th>
        <th>Received</th><th>Received by</th></tr></thead><tbody>{files_rows}</tbody></table>
      <div class='biz-detail muted'>Counterparty: {html.escape(audit['counterparty'])}.</div>
      <div class='biz-detail muted'>Tool versions: {html.escape(tools_str)}.
        Lists: OFAC SDN {html.escape(audit['lists'].get('OFAC SDN', 'unknown'))}.</div>
      <div class='biz-detail'><strong>Decision:</strong> tool routing
        {html.escape(dec['tool_routing_label'])} ({html.escape(dec['tool_routing'])}).
        {html.escape(dec['note'])}{recorded_line}</div>
      <div class='biz-detail muted'>{html.escape(dec['reason'])}</div>
    </section>"""

    # AI analyst opinion.
    llm = rep.get("llm_analysis") or {}
    llm_html = ""
    if llm.get("available"):
        body = html.escape(str(llm.get("analysis", ""))).replace("\n", "<br/>")
        llm_html = (
            "<section class='card ai'><h2>AI analyst opinion</h2>"
            f"<div class='biz-detail muted'>Provider: {html.escape(str(llm.get('provider', '')))} "
            f"&middot; model: {html.escape(str(llm.get('model', '')))}. It reads the extracted text, "
            "the findings and the document images; it complements the rule-based score, it does not "
            "replace it.</div>"
            f"<div class='ai-body'>{body}</div></section>")

    action_label = _ACTION_LABEL.get(dp["recommended_action"], dp["recommended_action"])
    counts_line = (f"{counts.get('fail', 0)} failing checks, {counts.get('warn', 0)} warnings "
                   f"across {len(case.get('files', []))} file(s)")

    return f"""<!DOCTYPE html>
<html lang='en'>
<head>
<meta charset='utf-8'/>
<meta name='viewport' content='width=device-width, initial-scale=1'/>
<title>Assay check report: {label}</title>
<link rel='preconnect' href='https://fonts.googleapis'/>
<link href='https://fonts.googleapis.com/css2?family=Fraunces:opsz,wght@9..144,400;9..144,500&amp;family=Inter:wght@400;500;600&amp;family=JetBrains+Mono:wght@400;500&amp;display=swap' rel='stylesheet'/>
<style>
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; background: {_PALETTE['paper']}; color: {_PALETTE['ink']};
         font-family: 'Inter', 'Segoe UI', system-ui, sans-serif; line-height: 1.5; }}
  .layout {{ display: flex; min-height: 100vh; }}
  nav {{ flex: 0 0 220px; background: {_PALETTE['nav']}; color: #F5F2EA; padding: 28px 18px; }}
  .brand {{ display: flex; align-items: center; gap: 10px; font-family: 'Fraunces', Georgia, serif;
           font-size: 18px; letter-spacing: 0.22em; font-weight: 500; }}
  .brand svg {{ flex: none; }}
  .navlinks {{ margin-top: 30px; display: flex; flex-direction: column; gap: 4px; }}
  .navlinks a {{ color: #C9D2CC; font-size: 14px; padding: 10px 12px; border-radius: 8px; text-decoration: none; }}
  .navlinks a.active {{ background: rgba(124,196,240,0.16); color: #F5F2EA; font-weight: 600;
                        border-left: 3px solid {_PALETTE['accent']}; }}
  main {{ flex: 1; min-width: 0; padding: 36px 40px 64px; max-width: 1080px; }}
  .breadcrumb {{ font-size: 13px; color: {_PALETTE['muted']}; }}
  .breadcrumb code {{ font-family: 'JetBrains Mono', monospace; }}
  .chip {{ display: inline-block; font-size: 12px; font-weight: 700; letter-spacing: 0.06em;
          text-transform: uppercase; padding: 5px 10px; border-radius: 999px; margin-top: 14px; }}
  h1 {{ margin: 12px 0 0; font-family: 'Fraunces', Georgia, serif; font-weight: 400;
       font-size: 38px; line-height: 1.1; }}
  .why {{ margin: 10px 0 0; font-size: 16px; color: {_PALETTE['muted']}; max-width: 640px; }}
  .headline-row {{ display: flex; gap: 24px; flex-wrap: wrap; align-items: center;
                  justify-content: space-between; }}
  .scorebox {{ display: flex; align-items: center; gap: 14px; background: #FBF9F4;
              border: 1px solid #DDD6C5; border-radius: 14px; padding: 14px 20px; }}
  .scorebox .n {{ font-family: 'Fraunces', Georgia, serif; font-size: 48px; line-height: 1;
                 color: {band_color}; }}
  .scorebox .lbl {{ font-size: 13px; line-height: 1.35; color: {_PALETTE['muted']}; }}
  .actions {{ margin-top: 14px; font-size: 14px; }}
  .actions strong {{ color: {band_color}; }}
  .dl-btn {{ display: inline-block; margin-top: 10px; margin-right: 8px; background: {_PALETTE['ink']};
            color: #F5F2EA; text-decoration: none; padding: 9px 16px; border-radius: 8px;
            font-size: 13.5px; font-weight: 600; }}
  .dl-btn.json {{ background: {_PALETTE['accent']}; color: {_PALETTE['ink']}; }}
  .section-label {{ font-family: 'JetBrains Mono', monospace; font-size: 12px; letter-spacing: 0.12em;
                   color: #8A6420; text-transform: uppercase; margin: 30px 0 10px; }}
  .card {{ background: #FBF9F4; border: 1px solid #DDD6C5; border-radius: 14px; padding: 20px 24px;
          margin-bottom: 20px; }}
  .card h2 {{ margin: 0 0 12px; font-family: 'Fraunces', Georgia, serif; font-weight: 500; font-size: 20px; }}
  .doc-evidence {{ margin-bottom: 18px; }}
  .evidence-label {{ font-family: 'JetBrains Mono', monospace; font-size: 12px; letter-spacing: 0.1em;
                    color: #8A6420; text-transform: uppercase; margin-bottom: 8px; }}
  .doc-frame {{ position: relative; background: #fff; border: 1px solid #DDD6C5; border-radius: 6px;
               box-shadow: 0 8px 24px rgba(15,26,22,0.08); padding: 14px; display: inline-block; max-width: 100%; }}
  .doc-frame img {{ max-width: 560px; width: 100%; display: block; }}
  .doc-flag {{ position: absolute; top: 10px; right: 10px; background: #B3402A; color: #fff;
              font-size: 11px; font-weight: 600; padding: 3px 8px; border-radius: 4px; }}
  .evidence-cap {{ font-size: 12px; color: {_PALETTE['muted']}; margin-top: 6px; max-width: 560px; }}
  .thumb-row {{ display: flex; gap: 10px; flex-wrap: wrap; }}
  .page-thumb {{ max-width: 160px; border: 1px solid #DDD6C5; border-radius: 6px;
                box-shadow: 0 4px 12px rgba(15,26,22,0.08); }}
  .finding {{ display: flex; gap: 14px; align-items: flex-start; padding: 16px 0;
             border-bottom: 1px solid #E4DECF; }}
  .finding:last-child {{ border-bottom: 0; }}
  .finding-icon {{ flex: none; width: 26px; height: 26px; border-radius: 50%; display: flex;
                  align-items: center; justify-content: center; font-size: 14px; color: #fff; font-weight: 700; }}
  .finding-fail .finding-icon {{ background: {_PALETTE['fail']}; }}
  .finding-warn .finding-icon {{ background: {_PALETTE['warn']}; }}
  .finding-pass .finding-icon {{ background: {_PALETTE['pass']}; }}
  .finding-info .finding-icon {{ background: {_PALETTE['info']}; }}
  .finding-body {{ min-width: 0; }}
  .finding-title {{ font-size: 16px; font-weight: 600; }}
  .finding-state {{ font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em;
                   padding: 2px 8px; border-radius: 999px; margin-left: 8px; vertical-align: 2px; }}
  .state-fail {{ background: #F6DDD7; color: #8A2C1C; }}
  .state-warn {{ background: #F3E3B8; color: #6B4500; }}
  .state-pass {{ background: #D9EDF9; color: #174F78; }}
  .state-info {{ background: #E4E7EA; color: #3D4650; }}
  .finding-what {{ margin-top: 4px; font-size: 15px; }}
  .finding-why {{ margin-top: 4px; font-size: 14px; color: {_PALETTE['muted']}; }}
  .finding-meta {{ margin-top: 8px; font-family: 'JetBrains Mono', monospace; font-size: 11.5px;
                  color: {_PALETTE['muted']}; display: flex; gap: 16px; flex-wrap: wrap; }}
  .finding-resolution {{ margin-top: 6px; font-size: 13.5px; }}
  .finding-ev-img {{ margin-top: 8px; max-width: 320px; border: 1px solid #DDD6C5; border-radius: 6px; display: block; }}
  .finding-ev-raw {{ margin-top: 8px; }}
  .finding-ev-raw code {{ font-family: 'JetBrains Mono', monospace; font-size: 12px;
                         background: #F1EDE2; padding: 2px 6px; border-radius: 4px; word-break: break-all; }}
  .ev-key {{ display: block; font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.08em;
            color: {_PALETTE['muted']}; }}
  .ev-note {{ font-size: 12px; color: {_PALETTE['muted']}; margin-top: 4px; }}
  details.more summary {{ cursor: pointer; font-size: 14px; font-weight: 600; color: {_PALETTE['pass']};
                         padding: 12px 0; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13.5px; }}
  th {{ text-align: left; font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em;
       color: {_PALETTE['muted']}; padding: 6px 8px; border-bottom: 1px solid #DDD6C5; }}
  td {{ padding: 8px; border-bottom: 1px solid #EAE5D8; vertical-align: top; }}
  .state {{ display: inline-block; font-size: 11px; font-weight: 700; text-transform: uppercase;
           letter-spacing: 0.04em; padding: 2px 9px; border-radius: 999px; white-space: nowrap; }}
  .state-ran, .state-match {{ background: #D9EDF9; color: #174F78; }}
  .state-couldnt {{ background: #E4E7EA; color: #3D4650; border: 1px dashed #9AA3AD; }}
  .state-mismatch {{ background: #F6DDD7; color: #8A2C1C; }}
  .state-notfound {{ background: #F3E3B8; color: #6B4500; }}
  .state-possible {{ background: #F3E3B8; color: #6B4500; }}
  .cov-detail, .cv-detail {{ color: {_PALETTE['muted']}; font-size: 12.5px; }}
  .cv-claimed {{ font-family: 'JetBrains Mono', monospace; font-size: 12px; }}
  .sha code {{ font-family: 'JetBrains Mono', monospace; font-size: 10.5px; word-break: break-all; }}
  .biz-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }}
  .biz-block {{ background: #fff; border: 1px solid #E4DECF; border-radius: 10px; padding: 12px 14px; }}
  .biz-title {{ font-family: 'JetBrains Mono', monospace; font-size: 11.5px; letter-spacing: 0.1em;
               text-transform: uppercase; color: #8A6420; margin-bottom: 6px; }}
  .biz-detail {{ font-size: 13.5px; margin-top: 4px; }}
  .biz-detail.muted, .muted {{ color: {_PALETTE['muted']}; font-size: 12.5px; }}
  .biz-state {{ display: inline-block; font-size: 11px; font-weight: 700; text-transform: uppercase;
               padding: 2px 9px; border-radius: 999px; }}
  ul.fuzzy {{ margin: 6px 0 0; padding-left: 18px; font-size: 13px; }}
  ul.limits {{ margin: 6px 0 0; padding-left: 18px; font-size: 13.5px; }}
  ul.limits li {{ margin-bottom: 5px; }}
  .ai-body {{ background: #F0F8FD; border: 1px solid #D7E6F2; border-left: 3px solid {_PALETTE['accent']};
             border-radius: 6px; padding: 14px 16px; font-size: 14px; margin-top: 8px; }}
  .decision {{ margin-top: 28px; background: {_PALETTE['nav']}; border-radius: 16px; padding: 22px 26px;
              display: flex; gap: 20px; flex-wrap: wrap; align-items: center; justify-content: space-between; }}
  .decision-title {{ font-size: 17px; font-weight: 600; color: #F5F2EA; }}
  .decision-sub {{ margin-top: 4px; font-size: 13.5px; color: #A9B5AE; }}
  .decision-btns {{ display: flex; gap: 12px; flex-wrap: wrap; }}
  .decision button {{ font: inherit; font-size: 15px; font-weight: 600; cursor: pointer;
                     background: transparent; color: #F5F2EA; border: 1.5px solid rgba(255,255,255,0.35);
                     border-radius: 8px; padding: 12px 22px; min-height: 44px; }}
  .decision button.gold {{ background: {_PALETTE['gold']}; color: {_PALETTE['ink']}; border-color: {_PALETTE['gold']}; }}
  .decision button.reject {{ color: #F4A593; border-color: rgba(240,138,116,0.5); }}
  .decision-status {{ width: 100%; font-size: 13px; color: #A9B5AE; }}
  footer {{ margin-top: 26px; font-size: 13px; color: {_PALETTE['muted']};
           border-top: 1px solid #DDD6C5; padding-top: 14px; max-width: 760px; }}
  @media (max-width: 820px) {{ nav {{ display: none; }} main {{ padding: 24px 18px 48px; }}
    .biz-grid {{ grid-template-columns: 1fr; }} }}
  @media print {{ nav {{ display: none; }} body {{ background: #fff; }} }}
</style>
</head>
<body>
<div class='layout'>
  <nav aria-label='Main'>
    <div class='brand'>
      <svg width='24' height='24' viewBox='0 0 32 32' fill='none' aria-hidden='true'>
        <path d='M16 2L30 16L16 30L2 16Z' stroke='{_PALETTE['accent']}' stroke-width='2' stroke-linejoin='round'/>
        <path d='M10 16.5L14.5 21L22.5 11.5' stroke='{_PALETTE['accent']}' stroke-width='2.2' stroke-linecap='round' stroke-linejoin='round'/>
      </svg>
      ASSAY
    </div>
    <div class='navlinks'>
      <a class='active' href='/app'>Checks</a>
      <a href='/api/cases'>Businesses</a>
      <a href='/api/cases'>Documents</a>
      <a href='/api/cases'>Audit log</a>
      <a href='/'>Settings</a>
    </div>
  </nav>
  <main>
    <div class='breadcrumb'>Checks / <code>{label}</code></div>
    <div class='headline-row'>
      <div>
        <span class='chip' style='{chip_style}'>{html.escape(chip_text)}</span>
        <h1>{html.escape(dp['verdict_headline'])}</h1>
        <p class='why'>{html.escape(dp['why'])}</p>
        <div class='actions'>Recommended action: <strong>{html.escape(action_label)}</strong>
          &nbsp;&middot;&nbsp; <span class='muted'>{html.escape(counts_line)}</span></div>
        <a class='dl-btn' href='/report/pdf/{case_id}'>&#8681;&nbsp; Download PDF report</a>
        <a class='dl-btn json' href='/report/json/{case_id}'>&#8681;&nbsp; JSON</a>
      </div>
      <div class='scorebox'>
        <span class='n'>{score}</span>
        <span class='lbl'>out of 100<br/>risk score</span>
      </div>
    </div>

    <div class='section-label'>Document &middot; flagged areas marked</div>
    {doc_html or "<div class='card muted'>No document image was available for this case.</div>"}

    <div class='section-label'>Coverage &middot; what ran and what could not</div>
    <div class='card'>{_coverage_html(dp['coverage'])}</div>

    <div class='section-label'>Top findings</div>
    <div class='card'>{top_html or "<div class='muted'>No fail or warn findings. Every check that could run came back clean or informational.</div>"}</div>

    <div class='section-label'>All findings, worst first</div>
    <div class='card'>
      <details class='more' {'open' if len(rest) <= 8 else ''}>
        <summary>{len(rest)} more finding{'s' if len(rest) != 1 else ''}</summary>
        {rest_html}
      </details>
    </div>

    <div class='section-label'>Claimed versus verified</div>
    <div class='card'>{cv_html}</div>

    {biz_html}

    {limitations_html}

    {llm_html}

    {audit_html}

    {_decision_block(case)}

    <footer>
      <strong>How to read this.</strong> {html.escape(rep['disclaimer'])} Legitimate documents
      that were scanned, compressed or redacted can trip some checks, and skilled forgers can
      pass all of them. Every finding above is reproducible from the stored files and their
      SHA-256 hashes.
    </footer>
  </main>
</div>
</body>
</html>"""