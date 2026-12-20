// Assay Check: Cloudflare Pages Function worker (server half of the KYC tool).
//
// Secrets (set in the Cloudflare dashboard, never hardcoded):
//   env.LLM_API_KEY                 Groq API key (AI analyst pass)
//   env.OPENSANCTIONS_API_KEY       OpenSanctions match API key
//   env.SUPABASE_URL                Supabase project URL
//   env.SUPABASE_SERVICE_ROLE_KEY   Supabase service-role key
//   env.BREVO_API_KEY               Brevo transactional email key
//   env.PUBLIC_BASE_URL             site base, e.g. https://assay-check.pages.dev
//   env.COMPANIES_HOUSE_API_KEY     optional, enables the UK registry check
//   env.BREVO_FROM_EMAIL / env.BREVO_FROM_NAME  optional sender overrides
//
// Honesty rules (from kyccheck/online.py, non-negotiable):
//   - A check that could not run is reported as unavailable with a plain
//     reason, never as a pass, never faked, never crashes the request.
//   - Every user-facing string contains no em-dash (U+2014) and no en-dash.
//
// Routes:
//   POST /api/check          run the online checks, log to Supabase, email
//   GET  /confirm/{case_id}  double opt-in confirmation link
//   GET  /report/{case_id}   serve the stored report HTML
//   POST /api/store-report   client stores its rendered report HTML

const UA = { 'User-Agent': 'KYC-Check/0.1 (document verification)' };
const NEWS_UA = { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36' };
const BROWSER_UA = NEWS_UA['User-Agent'];

const GLEIF_API = 'https://api.gleif.org/api/v1/lei-records/';
const VIES_API = 'https://ec.europa.eu/taxation_customs/vies/rest-api/check-vat-number';
const OFAC_CSV = 'https://www.treasury.gov/ofac/downloads/sdn.csv';
const CH_API = 'https://api.company-information.service.gov.uk/search';
const OS_API = 'https://api.opensanctions.org';
const ZEFIX_SEARCH = 'https://www.zefix.admin.ch/ZefixREST/api/v1/firm/search.json';
const HK_BASE = 'https://data.cr.gov.hk/cr/api/api/v1/api_builder/json';
const SG_API = 'https://data.gov.sg/api/action/datastore_search';
const GROQ_BASE = 'https://api.groq.com/openai/v1';
const GROQ_MODEL = 'qwen/qwen3.8-27b';
const BREVO_HOST = 'https://api.brevo.com';
const DEFAULT_FROM = 'primamateria1418@gmail.com';
const DEFAULT_FROM_NAME = 'Assay Check';
const BUCKET = 'kyc-documents';

const ZEFIX_CHECK = 'Zefix (Swiss commercial register)';
const HK_CHECK = 'HK Companies Registry open data';
const SG_CHECK = 'ACRA via data.gov.sg';

// ACRA Information on Corporate Entities, split by entity-name first letter
// (same map as kyccheck/online.py).
const SG_DATASETS = {
  A: 'd_8575e84912df3c28995b8e6e0e05205a',
  B: 'd_3a3807c023c61ddfba947dc069eb53f2',
  C: 'd_c0650f23e94c42e7a20921f4c5b75c24',
  D: 'd_acbc938ec77af18f94cecc4a7c9ec720',
  E: 'd_124a9bd407c7a25f8335b93b86e50fdd',
  F: 'd_4526d47d6714d3b052eed4a30b8b1ed6',
  G: 'd_b58303c68e9cf0d2ae93b73ffdbfbfa1',
  H: 'd_fa2ed456cf2b8597bb7e064b08fc3c7c',
  I: 'd_85518d970b8178975850457f60f1e738',
  J: 'd_478f45a9c541cbe679ca55d1cd2b970b',
  K: 'd_5573b0db0575db32190a2ad27919a7aa',
  L: 'd_a2141adf93ec2a3c2ec2837b78d6d46e',
  M: 'd_9af9317c646a1c881bb5591c91817cc6',
  N: 'd_67e99e6eabc4aad9b5d48663b579746a',
  O: 'd_5c4ef48b025fdfbc80056401f06e3df9',
  P: 'd_181005ca270b45408b4cdfc954980ca2',
  Q: 'd_4130f1d9d365d9f1633536e959f62bb7',
  R: 'd_2b8c54b2a490d2fa36b925289e5d9572',
  S: 'd_df7d2d661c0c11a7c367c9ee4bf896c1',
  T: 'd_72f37e5c5d192951ddc5513c2b134482',
  U: 'd_0cc5f52a1f298b916f317800251057f3',
  V: 'd_e97e8e7fc55b85a38babf66b73',
  W: 'd_af2042c77ffaf0db5d75561ce9ef5688',
  X: 'd_1cd970d8351b42be4a308d628a6dd9d3',
  Y: 'd_31af23fdb79119ed185c256f03cb5773',
  Z: 'd_4e3db8955fdcda6f9944097bef3d2724',
  Others: 'd_300ddc8da4e8f7bdc1bfc62d0d99e2e7'
};
// The full 27-dataset UEN scan (no company name to narrow the dataset) is
// capped here so one request stays inside worker limits. The honest detail
// says when the scan was cut short.
const SG_SCAN_CAP = 12;

const ADVERSE_TERMS = (
  'arrest arrested charged charges fraud lawsuit sued investigation ' +
  'investigate investigates probe bankruptcy bankrupt conviction convicted ' +
  'guilty fined fine sanction sanctioned allegation allegations accused ' +
  'accusation crackdown settlement misappropriation embezzlement bribe ' +
  'bribes money laundering laundering default defaulted dispute criminal ' +
  'felony indictment indicted pleaded injunction receivership liquidation ' +
  'seized forfeit penalty violat'
).split(' ');

const ZEFIX_LEGAL_SUFFIX_RE = /\b(AG|AKTIENGESELLSCHAFT|GMBH|SA|SARL|S\.?\s?A\.?\s?R\.?\s?L\.?|SCA|S\.?\s?C\.?\s?A\.?|LIMITED|LTD|LLP|INC|CORP(?:ORATION)?|NV|B\.?\s?V|SE|CO\.?)\s*$/i;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// ---------------------------------------------------------------- helpers

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

function pct(x) { return Math.round((x || 0) * 100) + '%'; }

function nowUtc() {
  return new Date().toISOString().slice(0, 19).replace('T', ' ') + ' UTC';
}

function esc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

// Enforce the no-dash house rule on model output (same as llm.py _sanitize).
function sanitizeText(text) {
  return String(text == null ? '' : text)
    .replace(/\u2014/g, ' - ')
    .replace(/\u2013/g, '-');
}

function baseOf(request, env) {
  const b = (env.PUBLIC_BASE_URL || '').trim().replace(/\/+$/, '');
  if (b) return b;
  try { return new URL(request.url).origin; } catch (e) { return ''; }
}

function jsonRes(obj, status) {
  return new Response(JSON.stringify(obj), {
    status: status || 200,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' }
  });
}

function htmlPage(title, paragraphs, extraHtml) {
  const body = (paragraphs || []).map(p => '<p>' + esc(p) + '</p>').join('');
  return '<!doctype html><html><head><meta charset="utf-8">' +
    '<meta name="viewport" content="width=device-width, initial-scale=1">' +
    '<title>' + esc(title) + '</title></head>' +
    "<body style=\"font-family:Arial,sans-serif;color:#0f1a16;line-height:1.5;max-width:640px;margin:40px auto;padding:0 16px\">" +
    '<h1>' + esc(title) + '</h1>' + body + (extraHtml || '') +
    '</body></html>';
}

function htmlRes(html, status) {
  return new Response(html, {
    status: status || 200,
    headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' }
  });
}

// GET or POST JSON with retries (port of online.py _request_json).
// Returns { data, err, notFound }. err === 'not_found' means a real
// no-result answer from the API, not a network fault.
async function requestJson(url, opts) {
  opts = opts || {};
  const retries = opts.retries == null ? 2 : opts.retries;
  const notFoundCodes = opts.notFoundCodes || [404];
  let lastErr = 'unknown error';
  for (let attempt = 0; attempt <= retries; attempt++) {
    try {
      const headers = Object.assign({}, UA, opts.headers || {});
      let body;
      if (opts.body != null) {
        body = JSON.stringify(opts.body);
        headers['Content-Type'] = 'application/json';
      }
      const resp = await fetch(url, { method: opts.method || 'GET', headers, body });
      if (!resp.ok) {
        if (notFoundCodes.includes(resp.status)) {
          return { data: null, err: 'not_found', notFound: true };
        }
        lastErr = 'HTTP ' + resp.status;
      } else {
        const text = await resp.text();
        try { return { data: JSON.parse(text), err: null, notFound: false }; }
        catch (e) { return { data: null, err: 'unparseable response', notFound: false }; }
      }
    } catch (e) {
      lastErr = ((e && e.name) ? e.name + ': ' : '') + String((e && e.message) || e);
    }
    await sleep(1500 * (attempt + 1));
  }
  return { data: null, err: lastErr, notFound: false };
}

function finding(check, status, detail, source, resolution) {
  const f = { check, status, detail };
  if (source) f.source = source;
  if (resolution) f.resolution = resolution;
  return f;
}

function coverage(layer, ran, detail) { return { layer, ran: !!ran, detail }; }

// Append a sentence to a detail string without doubling the period.
function joinDetail(existing, addition) {
  const base = String(existing == null ? '' : existing).replace(/\.+$/, '');
  return base ? base + '. ' + addition : addition;
}

// ------------------------------------------------- difflib SequenceMatcher port

function normName(s) {
  return String(s || '').toUpperCase().replace(/[^A-Z0-9 ]/g, ' ')
    .replace(/\s+/g, ' ').trim();
}

function charCounts(s) {
  const m = new Map();
  for (const ch of s) m.set(ch, (m.get(ch) || 0) + 1);
  return m;
}

// Upper bound on the difflib ratio, computed without running the matcher.
// Two valid bounds: 2*min(la,lb)/T and 2*sum(min char counts)/T.
function quickUpperBound(a, aCounts, aLen, bCounts, bLen) {
  const t = aLen + bLen;
  if (t === 0) return 1;
  let shared = 0;
  for (const [ch, c] of aCounts) {
    const cb = bCounts.get(ch) || 0;
    shared += Math.min(c, cb);
  }
  return Math.min(2 * Math.min(aLen, bLen) / t, 2 * shared / t);
}

// Total matched characters over difflib matching blocks (ratio = 2*M/T).
// This mirrors difflib find_longest_match exactly: j2len[j] is the length
// of the longest match ending at a[i-1] and b[j], extended from j2len[j-1].
function totalMatched(a, b) {
  const b2j = new Map();
  for (let i = 0; i < b.length; i++) {
    const ch = b[i];
    let arr = b2j.get(ch);
    if (!arr) { arr = []; b2j.set(ch, arr); }
    arr.push(i);
  }
  let total = 0;
  const stack = [[0, a.length, 0, b.length]];
  while (stack.length) {
    const [a1, a2, b1, b2] = stack.pop();
    if (a1 >= a2 || b1 >= b2) continue;
    // One find_longest_match pass over the region [a1,a2) x [b1,b2).
    let bestI = a1, bestJ = b1, bestSize = 0;
    let j2len = new Map();
    for (let i = a1; i < a2; i++) {
      const nj = new Map();
      const pos = b2j.get(a[i]);
      if (pos) {
        for (const j of pos) {
          if (j < b1) continue;
          if (j >= b2) break;
          const k = (j2len.get(j - 1) || 0) + 1;
          nj.set(j, k);
          if (k > bestSize) { bestSize = k; bestI = i - k + 1; bestJ = j - k + 1; }
        }
      }
      j2len = nj;
    }
    if (bestSize) {
      total += bestSize;
      stack.push([a1, bestI, b1, bestJ]);
      stack.push([bestI + bestSize, a2, bestJ + bestSize, b2]);
    }
  }
  return total;
}

// ---------------------------------------------------------------- OFAC SDN

let SDN_CACHE = null; // per-isolate cache of { at, entries }

async function sdnFetchFresh() {
  // The canonical treasury.gov URL now redirects to Treasury's new sanctions
  // list service. Try the current direct endpoint first, then the legacy one,
  // and surface which source failed so the report stays honest.
  const sources = [
    'https://sanctionslistservice.ofac.treas.gov/api/publicationpreview/exports/sdn.csv',
    OFAC_CSV,
  ];
  let lastErr = 'no attempt made';
  for (const url of sources) {
    try {
      const resp = await fetch(url, { headers: UA });
      if (resp.ok) return await resp.text();
      lastErr = 'HTTP ' + resp.status + ' from ' + url;
    } catch (e) {
      lastErr = String((e && e.message) || e) + ' from ' + url;
    }
  }
  throw new Error(lastErr);
}

async function sdnNames() {
  if (SDN_CACHE && Date.now() - SDN_CACHE.at < 7 * 86400 * 1000) {
    return SDN_CACHE.entries;
  }
  // Best-effort edge cache of the raw CSV (weekly, like the Python disk cache).
  let raw = null;
  try {
    const cacheKey = new Request('https://assay-check.internal/ofac-sdn.csv');
    const hit = await caches.default.match(cacheKey);
    if (hit) raw = await hit.text();
  } catch (e) { /* caches unavailable; fall through to a fresh fetch */ }
  if (!raw) {
    try {
      raw = await sdnFetchFresh();
      globalThis.__sdnErr = '';
    } catch (e) {
      globalThis.__sdnErr = 'download failed: ' + String((e && e.message) || e);
      raw = null;
    }
  }
  if (!raw) return null;
  try {
    const rows = parseCsv(raw);
    const entries = [];
    for (const row of rows) {
      if (row.length >= 2 && row[1].trim()) {
        const rawName = row[1].trim();
        entries.push({ raw: rawName, norm: normName(rawName), counts: charCounts(normName(rawName)) });
      }
    }
    SDN_CACHE = { at: Date.now(), entries };
    try {
      const cacheKey = new Request('https://assay-check.internal/ofac-sdn.csv');
      ctxPut(cacheKey, new Response(raw, { headers: { 'cache-control': 'max-age=604800' } }));
    } catch (e) { /* not cached, that is fine */ }
    return entries;
  } catch (e) {
    return null;
  }
}

function ctxPut(key, resp) {
  // Fire and forget; a failed cache put must never break the check.
  try { caches.default.put(key, resp).catch(() => {}); } catch (e) { /* ignore */ }
}

// Minimal RFC4180-style CSV parser (the SDN list is quoted CSV).
function parseCsv(text) {
  const rows = [];
  let row = [], field = '', inQ = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inQ) {
      if (c === '"') {
        if (text[i + 1] === '"') { field += '"'; i++; }
        else inQ = false;
      } else field += c;
    } else {
      if (c === '"') inQ = true;
      else if (c === ',') { row.push(field); field = ''; }
      else if (c === '\n') {
        row.push(field); field = '';
        if (row.some(x => x !== '')) rows.push(row);
        row = [];
      } else if (c !== '\r') field += c;
    }
  }
  if (field !== '' || row.length) {
    row.push(field);
    if (row.some(x => x !== '')) rows.push(row);
  }
  return rows;
}

async function ofacScreen(names) {
  const check = 'OFAC sanctions';
  const source = 'OFAC SDN list (public CSV)';
  const out = { findings: [], matches: [], ran: true, detail: '' };
  const entries = await sdnNames();
  if (!entries || !entries.length) {
    out.ran = false;
    const why = globalThis.__sdnErr || 'the list downloaded but no SDN names were parsed from it';
    out.detail = 'OFAC SDN list unavailable: ' + why + '.';
    out.findings.push(finding(check, 'info',
      'OFAC SDN list unavailable (' + why + '). Sanctions were not checked. ' +
      'This layer did not run, it is not a pass.', source));
    return out;
  }
  out.detail = 'OFAC SDN list loaded (' + entries.length + ' entries), fuzzy matched.';
  for (const name of names) {
    const q = normName(name);
    if (!q) continue;
    const qCounts = charCounts(q);
    let best = 0, bestRaw = '';
    for (const e of entries) {
      const ub = quickUpperBound(q, qCounts, q.length, e.counts, e.norm.length);
      if (ub < 0.8) continue;
      const ratio = 2 * totalMatched(q, e.norm) / (q.length + e.norm.length);
      if (ratio > best) { best = ratio; bestRaw = e.raw; }
    }
    if (best >= 0.93) {
      out.findings.push(finding(check, 'fail',
        "'" + name + "' matches SDN entry '" + bestRaw + "' at " + pct(best) +
        ' similarity. Stop and escalate this contact.', source, 'escalate'));
      out.matches.push({ source: 'OFAC SDN', name, match: bestRaw, score: best });
    } else if (best >= 0.85) {
      out.findings.push(finding(check, 'warn',
        "'" + name + "' is close to SDN entry '" + bestRaw + "' (" + pct(best) +
        '). Check manually, fuzzy matching produces false positives.', source, 'verify manually'));
      out.matches.push({ source: 'OFAC SDN', name, match: bestRaw, score: best });
    } else {
      out.findings.push(finding(check, 'pass',
        "'" + name + "' has no close match in the OFAC SDN list (closest " + pct(best) + ').',
        source));
    }
  }
  return out;
}

// ---------------------------------------------------------------- GLEIF LEI

async function leiLookup(lei) {
  const check = 'GLEIF LEI';
  const source = 'GLEIF public LEI registry';
  const { data, err, notFound } = await requestJson(GLEIF_API + encodeURIComponent(lei));
  if (notFound) {
    return { findings: [finding(check, 'fail',
      'LEI ' + lei + ' does not resolve in the GLEIF registry. A document ' +
      'claiming this LEI is pointing at a number that does not exist.', source, 'verify the number')],
      ran: true, detail: 'GLEIF registry queried.' };
  }
  if (err || !data) {
    return { findings: [finding(check, 'info',
      'LEI lookup unavailable (' + err + '). The registry could not be reached.', source)],
      ran: false, detail: 'GLEIF registry unreachable: ' + err };
  }
  const attrs = (data.data || {}).attributes || {};
  const entity = attrs.entity || {};
  const legalName = ((entity.legalName || {}).name) || 'unknown name';
  const registration = attrs.registration || {};
  const status = registration.registrationStatus || registration.status || 'unknown';
  const expires = registration.expirationDate || '';
  const country = ((entity.legalAddress || {}).country) || '';
  let detail = "LEI " + lei + " resolves in the GLEIF registry to '" + legalName + "'";
  if (country) detail += ' (' + country + ')';
  detail += '. Registration status: ' + status + '.';
  if (expires) detail += ' Expires ' + expires + '.';
  if (['LAPSED', 'ANNULLED', 'RETIRED'].includes(String(status).toUpperCase())) {
    return { findings: [finding(check, 'warn',
      detail + ' The LEI is not currently active, check why before relying on it.', source, 'verify manually')],
      ran: true, detail: 'GLEIF resolved, LEI not active.' };
  }
  return { findings: [finding(check, 'pass', detail, source)], ran: true, detail: 'GLEIF resolved.' };
}

// --------------------------------------------------------------------- VIES

async function viesValidate(countryCode, vatNumber) {
  const check = 'VIES VAT';
  const source = 'EU VIES REST service';
  const label = countryCode + vatNumber;
  const { data, err } = await requestJson(VIES_API, {
    method: 'POST', body: { countryCode, vatNumber }, retries: 2
  });
  if (err || !data) {
    return { findings: [finding(check, 'info',
      'VAT check for ' + label + ' unavailable (' + err + ').', source)],
      ran: false, detail: 'VIES unreachable: ' + err };
  }
  const isValid = data.valid != null ? data.valid : data.isValid;
  const clean = v => {
    v = String(v == null ? '' : v).trim();
    return (v === '---' || v === '') ? '' : v;
  };
  const name = clean(data.name);
  const address = clean(data.address);
  if (isValid) {
    let reg = name ? "registered to '" + name + "'"
      : 'registered, but the member state does not publish the trader name';
    if (address) reg += ' at ' + address;
    return { findings: [finding(check, 'pass',
      'VAT ' + label + ' is valid in VIES, ' + reg + '.', source)],
      ran: true, detail: 'VIES valid.' };
  }
  const userError = data.userError;
  if (userError && userError !== 'VALID' && userError !== '') {
    return { findings: [finding(check, 'info',
      'VIES could not process ' + label + ': ' + userError + '.', source)],
      ran: false, detail: 'VIES could not process: ' + userError };
  }
  return { findings: [finding(check, 'fail',
    'VAT ' + label + ' is NOT valid in VIES. The number is malformed or not ' +
    'registered in any EU member state system.', source, 'verify the number')],
    ran: true, detail: 'VIES invalid.' };
}

// ------------------------------------------------------------ OpenSanctions

async function osMatch(env, queryBody) {
  const key = String(env.OPENSANCTIONS_API_KEY || '').trim();
  if (!key) return undefined; // no key: honestly not configured
  const { data, err } = await requestJson(OS_API + '/match/default', {
    method: 'POST',
    body: { queries: { q: queryBody } },
    headers: { Authorization: '***' + key }
  });
  if (err || !data) return null; // unreachable: honestly not run
  try { return data.responses.q.results; } catch (e) { return null; }
}

function osJudge(name, results) {
  const check = 'PEP and sanctions cross-check';
  const source = 'OpenSanctions match API';
  if (results === undefined) {
    return { findings: [finding(check, 'info',
      "OpenSanctions PEP and sanctions cross-check skipped: no API key configured. " +
      'Set OPENSANCTIONS_API_KEY in the Cloudflare dashboard. This layer did not run, ' +
      'it is not a pass.', source)], ran: false, detail: 'no OpenSanctions API key',
      matches: [] };
  }
  if (results === null) {
    return { findings: [finding(check, 'info',
      "OpenSanctions could not be reached for '" + name + "'. This layer did not " +
      'run, it is not a pass.', source)], ran: false, detail: 'unreachable for ' + name,
      matches: [] };
  }
  if (!results.length) {
    return { findings: [finding(check, 'pass',
      "'" + name + "' has no close match in the OpenSanctions database " +
      '(politically exposed persons, sanctions, crime and disqualifications).', source)],
      ran: true, detail: 'screened, no match', matches: [] };
  }
  const best = results[0];
  const score = best.score || 0;
  const caption = best.caption || '?';
  const props = best.properties || {};
  const topics = props.topics || [];
  const datasets = best.datasets || [];
  if (score < 0.8) {
    return { findings: [finding(check, 'pass',
      "'" + name + "' has no strong OpenSanctions match (closest '" + caption +
      "' at " + pct(score) + ').', source)], ran: true, detail: 'screened', matches: [] };
  }
  const matchEntry = {
    source: 'OpenSanctions', name, match: caption, score,
    datasets: datasets.slice(0, 6), topics: topics.slice(0, 6)
  };
  const isSanction = datasets.some(d => String(d).includes('sanction'));
  const isPep = topics.some(t => String(t).startsWith('role.pep') || String(t).startsWith('role.pol') || String(t).startsWith('role.gov'));
  const isCrime = topics.some(t => String(t).startsWith('crime'));
  let status, why;
  if (isSanction) { status = 'fail'; why = 'appears on a sanctions list'; }
  else if (isPep) { status = 'warn'; why = 'is a politically exposed person or office holder'; }
  else if (isCrime) { status = 'warn'; why = 'has a crime or enforcement record'; }
  else { status = 'info'; why = 'is a known entity with no risk flags'; }
  const sig = topics.length ? topics.slice(0, 4).join(', ')
    : ((datasets.slice(0, 4).join(', ')) || 'none');
  return {
    findings: [finding(check, status,
      "'" + name + "' is a possible match to '" + caption + "' (" + pct(score) +
      '), which ' + why + '. Signals: ' + sig + '. Fuzzy matching produces false ' +
      'positives, verify this manually before acting on it.', source, 'verify manually')],
    ran: true, detail: 'possible match to ' + caption, matches: [matchEntry]
  };
}

async function opensanctionsScreen(env, people, companies) {
  const out = { findings: [], matches: [], ran: true, detail: '' };
  const key = String(env.OPENSANCTIONS_API_KEY || '').trim();
  if (!key) {
    out.ran = false;
    out.detail = 'skipped: no OPENSANCTIONS_API_KEY configured';
    out.findings.push(...osJudge('any', undefined).findings.slice(0, 1));
    return out;
  }
  for (const name of people.slice(0, 6)) {
    const parts = String(name).split(/\s+/).filter(Boolean);
    if (parts.length < 2) continue;
    const query = {
      schema: 'Person',
      properties: { firstName: [parts.slice(0, -1).join(' ')], lastName: [parts[parts.length - 1]] }
    };
    const r = osJudge(name, await osMatch(env, query));
    out.findings.push(...r.findings);
    out.matches.push(...r.matches);
    out.ran = out.ran && r.ran;
  }
  for (const comp of companies.slice(0, 3)) {
    const r = osJudge(comp, await osMatch(env, { schema: 'Company', properties: { name: [comp] } }));
    out.findings.push(...r.findings);
    out.matches.push(...r.matches);
    out.ran = out.ran && r.ran;
  }
  if (!out.findings.length) {
    out.findings.push(finding('PEP and sanctions cross-check', 'info',
      'No principals or companies were extracted to screen against OpenSanctions.',
      'OpenSanctions match API'));
    out.ran = false;
    out.detail = 'nothing extracted to screen';
  } else {
    out.detail = out.ran ? 'OpenSanctions screened' : 'OpenSanctions partially unavailable';
  }
  return out;
}

// ------------------------------------------------------------- adverse media

function decodeXmlEntities(s) {
  return String(s || '')
    .replace(/&#(\d+);/g, (m, d) => { try { return String.fromCodePoint(parseInt(d, 10)); } catch (e) { return m; } })
    .replace(/&#x([0-9a-fA-F]+);/g, (m, h) => { try { return String.fromCodePoint(parseInt(h, 16)); } catch (e) { return m; } })
    .replace(/&lt;/g, '<').replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"').replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&');
}

// Google News RSS search, keyless (port of online.py _news_rss_items).
// Returns a list of { title, link, date } or null when the feed could not be
// reached. null means 'did not run', never 'no news'.
async function newsRssItems(query) {
  const url = 'https://news.google.com/rss/search?q=' + encodeURIComponent(query) +
    '&hl=en-US&gl=US&ceid=US:en';
  let lastErr = 'unknown error';
  for (let attempt = 0; attempt <= 2; attempt++) {
    try {
      const resp = await fetch(url, { headers: NEWS_UA });
      if (!resp.ok) { lastErr = 'HTTP ' + resp.status; }
      else {
        const raw = await resp.text();
        const items = [];
        const itemRe = /<item[\s>][\s\S]*?<\/item>/gi;
        let m;
        while ((m = itemRe.exec(raw)) !== null) {
          const block = m[0];
          const pick = (tag) => {
            const t = block.match(new RegExp('<' + tag + '(?:[^>]*)>([\\s\\S]*?)</' + tag + '>', 'i'));
            return t ? decodeXmlEntities(t[1].trim()) : '';
          };
          const title = pick('title');
          const link = pick('link');
          const date = pick('pubDate');
          if (title) {
            // Google News appends " - Source". Scan and show the headline only.
            let headline = title;
            const idx = title.lastIndexOf(' - ');
            if (idx > 0) headline = title.slice(0, idx).trim();
            // House rule: no em or en dashes anywhere in the report, even
            // inside a quoted headline. Normalise to a plain hyphen.
            headline = headline.replace(/\u2014/g, '-').replace(/\u2013/g, '-');
            items.push({ title: headline, link, date, source: idx > 0 ? title.slice(idx + 3).trim() : '' });
          }
        }
        return items;
      }
    } catch (e) {
      lastErr = ((e && e.name) ? e.name + ': ' : '') + String((e && e.message) || e);
    }
    await sleep(1500 * (attempt + 1));
  }
  return null;
}

async function adverseMediaScreen(people) {
  const check = 'Adverse media';
  const source = 'Google News RSS';
  const out = { ran: true, results: [], findings: [], detail: '' };
  let anyRan = false;
  for (const name of people.slice(0, 4)) {
    const parts = String(name).split(/\s+/).filter(Boolean);
    if (parts.length < 2) continue;
    const items = await newsRssItems(name);
    if (items === null) {
      out.findings.push(finding(check, 'info',
        "News search for '" + name + "' could not be reached. This layer did not " +
        'run, it is not a pass.', source));
      continue;
    }
    anyRan = true;
    if (!items.length) {
      out.findings.push(finding(check, 'pass',
        "No public news mentions of '" + name + "' were found.", source));
      out.results.push({ name, adverse: [] });
      continue;
    }
    const flagged = [];
    for (const it of items) {
      const low = ' ' + it.title.toLowerCase() + ' ';
      const hit = ADVERSE_TERMS.find(t => low.includes(t));
      if (hit) flagged.push(it);
    }
    out.results.push({
      name,
      adverse: flagged.map(it => ({ headline: it.title, url: it.link, source: it.source }))
    });
    if (flagged.length) {
      const shown = flagged.slice(0, 2)
        .map(it => "'" + it.title + "' (" + (it.link || 'no link') + ')');
      const more = flagged.length - shown.length;
      let detail = "'" + name + "': " + flagged.length + " news headline(s) carry an adverse " +
        'signal, for example ' + shown.join('; ') + '. ';
      if (more > 0) detail += more + ' more flagged. ';
      detail += 'News search matches on the name only, so for a common name ' +
        'these may be different people. Treat each as a lead and verify before acting.';
      out.findings.push(finding(check, 'warn', detail, source, 'verify each lead'));
    } else {
      out.findings.push(finding(check, 'info',
        "'" + name + "': " + items.length + " public news mention(s) found, none with " +
        'an obvious adverse signal. Skim the top links to be sure.', source));
    }
  }
  if (!out.findings.length) {
    out.findings.push(finding(check, 'info',
      'No principals were extracted to screen for adverse media.', source));
    out.ran = false;
    out.detail = 'nothing extracted to screen';
  } else {
    out.ran = anyRan;
    out.detail = anyRan ? 'Google News RSS searched' : 'news search unreachable';
  }
  return out;
}

// ------------------------------------------------------------ Companies House

async function companiesHouseSearch(env, query) {
  const check = 'Companies House';
  const source = 'UK Companies House register (API)';
  const key = String(env.COMPANIES_HOUSE_API_KEY || '').trim();
  if (!key) {
    return { findings: [finding(check, 'info',
      "UK registry check for '" + query + "' skipped: no API key configured. " +
      'Set COMPANIES_HOUSE_API_KEY in the Cloudflare dashboard to enable it. ' +
      'This check was skipped, not passed.', source)],
      ran: false, detail: 'no COMPANIES_HOUSE_API_KEY configured' };
  }
  const cred = btoa(key + ':');
  const url = CH_API + '?' + new URLSearchParams({ q: query, items_per_page: '5' }).toString();
  const { data, err } = await requestJson(url, { headers: { Authorization: 'Basic ' + cred } });
  if (err || !data) {
    return { findings: [finding(check, 'info',
      "Companies House lookup for '" + query + "' unavailable (" + err + ').', source)],
      ran: false, detail: 'unreachable: ' + err };
  }
  const items = data.items || [];
  if (!items.length) {
    return { findings: [finding(check, 'warn',
      "No UK company found matching '" + query + "' on the Companies House " +
      'register. The document may name a company that does not exist ' +
      'in the UK, or the name is spelled differently.', source, 'verify the name')],
      ran: true, detail: 'no UK match' };
  }
  const top = items[0];
  const title = String(top.title || query).replace(/<\/?em>/g, '');
  const number = top.company_number || '?';
  const status = top.company_status || '?';
  return { findings: [finding(check, 'pass',
    "'" + query + "' matches UK company '" + title + "' (number " + number +
    ', status: ' + status + ").", source)], ran: true, detail: 'UK match found' };
}

// ---------------------------------------------------------------------- Zefix

function uidNorm(uid) {
  const digits = String(uid || '').replace(/\D/g, '');
  return digits ? 'CHE' + digits : '';
}

async function zefixSearch(term) {
  const { data, err, notFound } = await requestJson(ZEFIX_SEARCH, {
    method: 'POST', body: { name: term }
  });
  if (notFound) return { firms: [], err: null };
  if (err) return { firms: null, err };
  return { firms: (data || {}).list || [], err: null };
}

function zefixFirmFinding(term, firm) {
  const name = firm.name || term;
  const uid = firm.uidFormatted || firm.uid || '';
  const status = String(firm.status || '').trim();
  const seat = String(firm.legalSeat || '').trim();
  let detail = "'" + term + "' resolves in Zefix (Swiss commercial register) to '" + name + "'";
  if (uid) detail += ' (UID ' + uid + ')';
  if (seat) detail += ', seat: ' + seat;
  detail += '.';
  if (status) detail += ' Register status: ' + status + '.';
  if (status.toUpperCase() === 'EXISTIEREND') {
    return finding(ZEFIX_CHECK, 'pass', detail, 'Zefix REST API');
  }
  return finding(ZEFIX_CHECK, 'warn',
    detail + ' The entity is not marked EXISTIEREND (active) in the ' +
    'register; check why before relying on it.', 'Zefix REST API', 'verify manually');
}

async function zefixNameSearch(comp) {
  const candidates = [comp];
  const stripped = comp.replace(ZEFIX_LEGAL_SUFFIX_RE, '').trim().replace(/[,.]+$/, '');
  if (stripped && stripped.toLowerCase() !== comp.toLowerCase() && stripped.length >= 3) {
    candidates.push(stripped);
  }
  let lastErr = null;
  for (const term of candidates) {
    const { firms, err } = await zefixSearch(term);
    if (err) { lastErr = err; continue; }
    if (firms.length) return { findings: [zefixFirmFinding(comp, firms[0])], ran: true };
  }
  if (lastErr) {
    return { findings: [finding(ZEFIX_CHECK, 'info',
      "Zefix name lookup for '" + comp + "' unavailable (" + lastErr + '). ' +
      'The Swiss commercial register could not be reached.', 'Zefix REST API')],
      ran: false, detail: 'unreachable: ' + lastErr };
  }
  return { findings: [finding(ZEFIX_CHECK, 'warn',
    "No Swiss company matching '" + comp + "' was found in Zefix, the Swiss " +
    'commercial register. The name may be spelled differently in the ' +
    'register, or the entity may not be registered in Switzerland.',
    'Zefix REST API', 'verify manually')], ran: true, detail: 'no Swiss match' };
}

async function zefixLookup(uids, companies) {
  const out = { findings: [], ran: true, detail: '' };
  uids = (uids || []).filter(Boolean).slice(0, 2);
  companies = (companies || []).slice(0, 2);
  if (!uids.length && !companies.length) {
    out.findings.push(finding(ZEFIX_CHECK, 'info',
      'Zefix lookup skipped: no Swiss UID (CHE-xxx.xxx.xxx) or company name was ' +
      'extracted from the document text. This check was skipped, not passed.',
      'Zefix REST API'));
    out.ran = false;
    out.detail = 'no Swiss UID or company name extracted';
    return out;
  }
  let matchedUid = false;
  for (const uid of uids) {
    const { firms, err } = await zefixSearch(uid);
    if (err) {
      out.findings.push(finding(ZEFIX_CHECK, 'info',
        'Zefix lookup for Swiss UID ' + uid + ' unavailable (' + err +
        '). The Swiss commercial register could not be reached.', 'Zefix REST API'));
      continue;
    }
    const norm = uidNorm(uid);
    const match = firms.find(f => uidNorm(f.uid) === norm);
    if (match) {
      matchedUid = true;
      out.findings.push(zefixFirmFinding(uid, match));
    } else if (firms.length) {
      out.findings.push(finding(ZEFIX_CHECK, 'warn',
        "Zefix returned companies for '" + uid + "' but none carries that exact " +
        'UID. The document\'s Swiss UID may be mistyped.', 'Zefix REST API', 'verify the number'));
    } else {
      out.findings.push(finding(ZEFIX_CHECK, 'fail',
        'Swiss UID ' + uid + ' does not resolve in Zefix, the Swiss commercial ' +
        'register. The number may be mistyped or the entity may not be ' +
        'registered in Switzerland.', 'Zefix REST API', 'verify the number'));
    }
  }
  if (!matchedUid) {
    for (const comp of companies) {
      const r = await zefixNameSearch(comp);
      out.findings.push(...r.findings);
      out.ran = out.ran && r.ran !== false;
    }
  }
  out.detail = 'Zefix queried';
  return out;
}

// ------------------------------------------------------ HK Companies Registry

async function hkSearch(endpoint, key1, op, value) {
  const qs = new URLSearchParams();
  qs.set('query[0][key1]', key1);
  qs.set('query[0][key2]', op);
  qs.set('query[0][key3]', value);
  const { data, err, notFound } = await requestJson(
    HK_BASE + '/' + endpoint + '/search?' + qs.toString(),
    { notFoundCodes: [400, 404] });
  if (notFound) return { recs: [], err: null };
  if (err) return { recs: null, err };
  return { recs: Array.isArray(data) ? data : [], err: null };
}

function hkRecordFinding(brn, r, endpoint) {
  if (endpoint === 'foreign') {
    const name = r.Corporate_Name || r.Other_Corporate_Name_s || 'unknown name';
    let detail = 'BRN ' + brn + " resolves in the HK Companies Registry open data to '" + name + "'";
    const place = r.Place_of_Incorporation || '';
    detail += place
      ? ', a registered non-HK company incorporated in ' + place
      : ' (a registered non-HK company)';
    const ctype = r.Company_Type || '';
    const regDate = r.Date_of_Registration || '';
    if (ctype) detail += ', company type: ' + ctype;
    if (regDate) detail += ', registered ' + regDate;
    return finding(HK_CHECK, 'pass', detail + '.', 'HK Companies Registry open data');
  }
  const name = r.English_Company_Name || r.Chinese_Company_Name || 'unknown name';
  let detail = 'BRN ' + brn + " resolves in the HK Companies Registry open data to '" + name + "'";
  const ctype = r.Company_Type || '';
  const incDate = r.Date_of_Incorporation || '';
  if (ctype) detail += ' (' + ctype + ')';
  if (incDate) detail += ', incorporated ' + incDate;
  return finding(HK_CHECK, 'pass', detail + '.', 'HK Companies Registry open data');
}

async function hkNameSearch(comp) {
  const { recs, err } = await hkSearch('local', 'Comp_name', 'begins_with', comp);
  if (err) {
    return { findings: [finding(HK_CHECK, 'info',
      "HK Companies Registry name lookup for '" + comp + "' unavailable " +
      '(' + err + '). The register could not be reached.', 'HK Companies Registry open data')],
      ran: false, detail: 'unreachable: ' + err };
  }
  if (!recs.length) {
    return { findings: [finding(HK_CHECK, 'warn',
      "No live HK company found beginning with '" + comp + "' in the HK " +
      'Companies Registry open data. The company may be registered ' +
      'under a different name, or it may be a non-HK company (only ' +
      'the live local register was name-searched).',
      'HK Companies Registry open data', 'verify manually')], ran: true, detail: 'no HK name match' };
  }
  const r = recs[0];
  const name = r.English_Company_Name || r.Chinese_Company_Name || comp;
  const brn = r.Brn || '';
  const ctype = r.Company_Type || '';
  const incDate = r.Date_of_Incorporation || '';
  let detail = "'" + comp + "' matches HK company '" + name + "'";
  if (brn) detail += ' (BRN ' + brn + ')';
  if (ctype) detail += ', ' + ctype;
  if (incDate) detail += ', incorporated ' + incDate;
  return { findings: [finding(HK_CHECK, 'pass',
    detail + ' in the HK Companies Registry open data (live local ' +
    'companies).', 'HK Companies Registry open data')], ran: true, detail: 'HK match found' };
}

async function hkRegistryLookup(brns, companies) {
  const out = { findings: [], ran: true, detail: '' };
  brns = (brns || []).filter(Boolean).slice(0, 2);
  companies = (companies || []).slice(0, 2);
  if (!brns.length && !companies.length) {
    out.findings.push(finding(HK_CHECK, 'info',
      'HK Companies Registry lookup skipped: no BRN/UBI or company name was ' +
      'extracted from the document text. This check was skipped, not passed.',
      'HK Companies Registry open data'));
    out.ran = false;
    out.detail = 'no BRN or company name extracted';
    return out;
  }
  for (const brn of brns) {
    let resolved = false;
    for (const endpoint of ['local', 'foreign']) {
      const { recs, err } = await hkSearch(endpoint, 'Brn', 'equal', brn);
      if (err) {
        out.findings.push(finding(HK_CHECK, 'info',
          'HK Companies Registry lookup for BRN ' + brn + ' unavailable (' + err +
          '). The register could not be reached.', 'HK Companies Registry open data'));
        resolved = true;
        break;
      }
      if (recs.length) {
        out.findings.push(hkRecordFinding(brn, recs[0], endpoint));
        resolved = true;
        break;
      }
    }
    if (!resolved) {
      out.findings.push(finding(HK_CHECK, 'fail',
        'BRN ' + brn + ' does not resolve in the HK Companies Registry open data, ' +
        'neither as a live local company nor as a registered non-HK company. ' +
        'The number may be mistyped; the open data is updated daily.',
        'HK Companies Registry open data', 'verify the number'));
    }
  }
  if (!brns.length) {
    for (const comp of companies) {
      const r = await hkNameSearch(comp);
      out.findings.push(...r.findings);
      out.ran = out.ran && r.ran !== false;
    }
  }
  out.detail = 'HK Companies Registry queried';
  return out;
}

// ------------------------------------------------------- ACRA via data.gov.sg

let SG_LAST_CALL = 0;
async function sgThrottle() {
  const wait = 2600 - (Date.now() - SG_LAST_CALL);
  if (wait > 0) await sleep(wait);
  SG_LAST_CALL = Date.now();
}

function sgDatasetLetter(name) {
  const n = String(name || '').trim();
  if (n && n[0].toUpperCase() >= 'A' && n[0].toUpperCase() <= 'Z') return n[0].toUpperCase();
  return 'Others';
}

async function sgDatastoreSearch(resourceId, filters, q) {
  const params = new URLSearchParams({ resource_id: resourceId, limit: '5' });
  if (filters != null) params.set('filters', JSON.stringify(filters));
  if (q != null) params.set('q', q);
  const url = SG_API + '?' + params.toString();
  let lastErr = null;
  for (let attempt = 0; attempt < 4; attempt++) {
    await sgThrottle();
    try {
      const resp = await fetch(url, { headers: UA });
      if (resp.ok) {
        const data = await resp.json();
        const res = data.result || {};
        return { records: res.records || [], total: res.total, err: null };
      }
      lastErr = 'HTTP ' + resp.status;
      if (resp.status === 429) { await sleep(10000); continue; }
    } catch (e) {
      lastErr = ((e && e.name) ? e.name + ': ' : '') + String((e && e.message) || e);
    }
    await sleep(1500 * (attempt + 1));
  }
  return { records: null, total: null, err: lastErr };
}

function sgEntityFinding(uen, r) {
  const name = r.entity_name || 'unknown entity';
  const status = String(r.entity_status_description || '').trim();
  const regDate = r.registration_incorporation_date || '';
  let detail = 'UEN ' + uen + " resolves in the ACRA open data on data.gov.sg to '" + name + "'";
  if (status) detail += ' (status: ' + status + ')';
  if (regDate) detail += ', registered ' + regDate;
  detail += '.';
  const su = status.toUpperCase();
  if (su.includes('LIVE') || su === 'REGISTERED') {
    return finding(SG_CHECK, 'pass', detail, 'data.gov.sg ACRA open data');
  }
  return finding(SG_CHECK, 'warn',
    detail + " The entity resolves but its ACRA status is not 'Live " +
    "Company'; check why before relying on it.", 'data.gov.sg ACRA open data', 'verify manually');
}

async function sgNameSearch(comp) {
  const rid = SG_DATASETS[sgDatasetLetter(comp)] || SG_DATASETS.Others;
  const exact = String(comp || '').split(/\s+/).join(' ').toUpperCase();
  const r = await sgDatastoreSearch(rid, { entity_name: exact }, null);
  if (!r.err && r.records.length) {
    return { findings: [sgEntityFinding(r.records[0].uen || comp, r.records[0])], ran: true };
  }
  let err = r.err;
  if (!r.err) {
    const r2 = await sgDatastoreSearch(rid, null, comp);
    if (!r2.err && r2.records.length) {
      return { findings: [sgEntityFinding(r2.records[0].uen || comp, r2.records[0])], ran: true };
    }
    err = r2.err;
  }
  if (err) {
    return { findings: [finding(SG_CHECK, 'info',
      "ACRA name lookup for '" + comp + "' unavailable (" + err + '). ' +
      'The data.gov.sg ACRA open data could not be reached.',
      'data.gov.sg ACRA open data')], ran: false, detail: 'unreachable: ' + err };
  }
  return { findings: [finding(SG_CHECK, 'warn',
    "No entity with the exact name '" + comp + "' was found in the ACRA " +
    'open data on data.gov.sg. The open-data name filter is exact, so ' +
    'a punctuation or abbreviation difference will not match, and the ' +
    'snapshot is monthly (a very recent registration may be missing).',
    'data.gov.sg ACRA open data', 'verify manually')], ran: true, detail: 'no ACRA name match' };
}

async function acraLookup(uens, companies) {
  const out = { findings: [], ran: true, detail: '' };
  uens = (uens || []).filter(Boolean).slice(0, 2);
  companies = (companies || []).slice(0, 2);
  if (!uens.length && !companies.length) {
    out.findings.push(finding(SG_CHECK, 'info',
      'ACRA lookup skipped: no UEN or company name was extracted from the ' +
      'document text. This check was skipped, not passed.', 'data.gov.sg ACRA open data'));
    out.ran = false;
    out.detail = 'no UEN or company name extracted';
    return out;
  }
  if (uens.length) {
    if (companies.length && companies[0].trim()) {
      // The company name picks the dataset, so this is normally one call.
      const letter = sgDatasetLetter(companies[0]);
      const rid = SG_DATASETS[letter] || SG_DATASETS.Others;
      for (const uen of uens) {
        const { records, err } = await sgDatastoreSearch(rid, { uen }, null);
        if (err) {
          out.findings.push(finding(SG_CHECK, 'info',
            'ACRA lookup for UEN ' + uen + ' unavailable (' + err +
            '). The data.gov.sg ACRA open data could not be reached.',
            'data.gov.sg ACRA open data'));
        } else if (records.length) {
          out.findings.push(sgEntityFinding(uen, records[0]));
        } else {
          out.findings.push(finding(SG_CHECK, 'warn',
            'UEN ' + uen + ' does not resolve in the ACRA open data on ' +
            "data.gov.sg (searched the entity-name dataset for " +
            "'" + letter + "'). The open data is a monthly snapshot, so a very " +
            'recent registration may be missing, or the UEN may be ' +
            'mistyped.', 'data.gov.sg ACRA open data', 'verify the number'));
        }
      }
    } else {
      // No company name, so scan the ACRA child datasets for the UEN with
      // early exit, capped so one request stays inside worker limits.
      for (const uen of uens) {
        let hit = null, err = null, scanned = 0, cutShort = false;
        const letters = Object.keys(SG_DATASETS).sort();
        for (const letter of letters) {
          if (scanned >= SG_SCAN_CAP) { cutShort = true; break; }
          scanned++;
          const r = await sgDatastoreSearch(SG_DATASETS[letter], { uen }, null);
          if (r.err) { err = r.err; continue; }
          if (r.records.length) { hit = r.records[0]; break; }
        }
        if (err && !hit) {
          out.findings.push(finding(SG_CHECK, 'info',
            'ACRA lookup for UEN ' + uen + ' unavailable (' + err + ') after ' +
            scanned + ' dataset queries. The data.gov.sg ACRA open data ' +
            'could not be reached.', 'data.gov.sg ACRA open data'));
        } else if (hit) {
          out.findings.push(sgEntityFinding(uen, hit));
        } else if (cutShort) {
          out.findings.push(finding(SG_CHECK, 'info',
            'UEN ' + uen + ' was not found in the first ' + scanned + ' of ' +
            letters.length + ' ACRA open-data datasets (alphabetical scan was cut ' +
            'short to stay inside request limits). Provide the company name to ' +
            'search the right dataset, or the UEN may be mistyped. The open data ' +
            'is a monthly snapshot.', 'data.gov.sg ACRA open data'));
        } else {
          out.findings.push(finding(SG_CHECK, 'warn',
            'UEN ' + uen + ' does not resolve in any of the ACRA open-data ' +
            'datasets on data.gov.sg. The open data is a monthly ' +
            'snapshot, so a very recent registration may be missing, or ' +
            'the UEN may be mistyped.', 'data.gov.sg ACRA open data', 'verify the number'));
        }
      }
    }
  }
  if (!uens.length) {
    for (const comp of companies) {
      const r = await sgNameSearch(comp);
      out.findings.push(...r.findings);
      out.ran = out.ran && r.ran !== false;
    }
  }
  out.detail = 'ACRA open data queried';
  return out;
}

// ------------------------------------------------------------ LLM analyst pass

const LLM_SYSTEM =
  'You are the KYC document analyst inside Assay Check, a document and business ' +
  'verification tool. You may be given the actual document images alongside the ' +
  'text extracted from them and the results of deterministic forensic checks. If ' +
  'images are provided, inspect them directly for layout, typography, security ' +
  'features and signs of editing or replacement. If only text is available, work ' +
  'from the text and findings and say plainly if it is too garbled to judge.\n\n' +
  'Produce a concise, honest assessment. Never invent facts that are not in the ' +
  'input. Keep the whole reply under 180 words.\n\n' +
  'Reply in exactly this structure:\n' +
  'OVERALL: <clean | review | escalate> - <one line why>\n' +
  'RED FLAGS: <specific concerns from the images or findings, or \'none\'>\n' +
  'CONSISTENCY: <one line on whether the documents appear to belong together>\n' +
  'CONFIDENCE: <high | medium | low> - <one line why>';

function buildLlmPrompt(body) {
  const parts = [];
  const docs = body.documents || [];
  for (const d of docs) {
    parts.push('--- Document: ' + (d.name || 'unknown') + ' (' + (d.kind || '?') + ') ---');
  }
  const text = (((body.extracted || {}).text) || '').trim();
  parts.push('Extracted text:\n' + (text || '(no text could be extracted)'));
  const forensics = body.forensics || {};
  const lines = [];
  for (const sig of forensics.editor_signatures || []) lines.push('  - editor signature: ' + sig);
  if (forensics.pdf_revised) lines.push('  - PDF was revised after first creation');
  for (const img of forensics.images || []) {
    if (img.noise_flag || (img.signals && img.signals.length)) {
      lines.push('  - page ' + img.page + " '" + (img.label || '') + "': " +
        (img.signals || []).join(', ') + (img.noise_flag ? ', noise flagged' : ''));
    }
  }
  if (lines.length) {
    parts.push('Client-side forensic findings:\n' + lines.join('\n'));
  } else {
    parts.push('Client-side forensic findings: no fail/warn signals.');
  }
  return parts.join('\n\n');
}

// Port of llm.py parse_overall_and_flags.
function parseOverallAndFlags(analysis) {
  if (!analysis) return { overall: '', flags: [] };
  let overall = '';
  try {
    const m = analysis.match(/OVERALL\s*:\s*(clean|review|escalate)/i);
    if (m) overall = m[1].toLowerCase();
    const flags = [];
    const fm = analysis.match(/RED\s*FLAGS\s*:([\s\S]*?)(?:\n\s*[A-Z][A-Z ]{2,}\s*:|$)/i);
    if (fm) {
      const block = fm[1].trim();
      if (block && block.toLowerCase() !== 'none') {
        for (let part of block.split(/[\n;]+/)) {
          part = part.replace(/^[-\u2022*\s]+/, '').replace(/[-\u2022*\s]+$/, '').trim();
          if (part && part.toLowerCase() !== 'none') flags.push(part);
        }
      }
    }
    return { overall, flags: flags.slice(0, 6) };
  } catch (e) {
    return { overall, flags: [] };
  }
}

async function groqCall(env, userContent, maxTokens) {
  const key = String(env.LLM_API_KEY || '').trim();
  if (!key) return { content: null, err: 'no LLM_API_KEY configured' };
  const body = {
    model: GROQ_MODEL,
    messages: [
      { role: 'system', content: LLM_SYSTEM },
      { role: 'user', content: userContent }
    ],
    max_tokens: maxTokens || 900,
    temperature: 0.2
  };
  const headers = {
    'Content-Type': 'application/json',
    'Accept': '*/*',
    'User-Agent': BROWSER_UA,
    'Authorization': '***' + key
  };
  let lastErr = 'unknown error';
  for (let attempt = 0; attempt < 4; attempt++) {
    try {
      const resp = await fetch(GROQ_BASE + '/chat/completions', {
        method: 'POST', headers, body: JSON.stringify(body)
      });
      const raw = await resp.text();
      let data = null;
      try { data = JSON.parse(raw); } catch (e) { data = null; }
      if (resp.status === 200 && data) {
        try {
          const content = data.choices[0].message.content;
          if (typeof content === 'string') return { content, err: null };
          if (Array.isArray(content)) {
            const joined = content.filter(p => p.type === 'text').map(p => p.text).join('\n');
            if (joined) return { content: joined, err: null };
          }
        } catch (e) { /* fall through */ }
        lastErr = 'HTTP 200 but no usable content';
      } else {
        lastErr = 'HTTP ' + resp.status;
        // A 400 while image blocks were sent means this model will not take
        // vision input; the caller retries text-only.
        if (resp.status === 400) return { content: null, err: lastErr, visionRejected: true, raw };
        // 401/403 are permanent (bad or unauthorized key); retrying only wastes time.
        if (resp.status === 401 || resp.status === 403) {
          return { content: null, err: 'Groq rejected the API key (HTTP ' + resp.status + '): ' + String(raw).slice(0, 160) };
        }
        lastErr = 'HTTP ' + resp.status + ': ' + String(raw).slice(0, 200);
      }
    } catch (e) {
      lastErr = ((e && e.name) ? e.name + ': ' : '') + String((e && e.message) || e);
    }
    await sleep(Math.min(Math.pow(2, attempt), 8) * 1000);
  }
  return { content: null, err: lastErr };
}

async function llmAnalyst(env, body) {
  const check = 'AI analyst';
  const source = 'Groq (' + GROQ_MODEL + ')';
  if (!String(env.LLM_API_KEY || '').trim()) {
    return {
      analysis: null,
      findings: [finding(check, 'info',
        'AI analyst pass skipped: no LLM_API_KEY configured in the Cloudflare ' +
        'dashboard. This layer did not run, it is not a pass.', source)],
      coverage: coverage(check, false, 'skipped: no LLM_API_KEY configured')
    };
  }
  const prompt = buildLlmPrompt(body);
  const images = (body.page_images || []).slice(0, 4);
  let content;
  let lastErr = '';
  if (images.length) {
    const contentBlocks = [{ type: 'text', text: prompt }];
    for (const u of images) contentBlocks.push({ type: 'image_url', image_url: { url: u } });
    const r = await groqCall(env, contentBlocks);
    lastErr = r.err || lastErr;
    if (r.content != null) {
      content = r.content;
    } else if (r.visionRejected) {
      // Model is text-only; fall back so the analysis still runs.
      const r2 = await groqCall(env, prompt);
      lastErr = r2.err || lastErr;
      content = r2.content;
    } else {
      content = null;
    }
  } else {
    const r = await groqCall(env, prompt);
    lastErr = r.err || lastErr;
    content = r.content;
  }
  if (content == null) {
    return {
      analysis: null,
      findings: [finding(check, 'info',
        'AI analyst pass did not run (the Groq call failed' +
        (lastErr ? ': ' + lastErr : '') +
        '). This layer did not run, it is not a pass.', source)],
      coverage: coverage(check, false, lastErr ? 'Groq call failed: ' + lastErr : 'Groq call failed, layer did not run')
    };
  }
  const cleaned = sanitizeText(String(content).trim());
  const parsed = parseOverallAndFlags(cleaned);
  return {
    analysis: {
      overall: parsed.overall || null,
      flags: parsed.flags,
      summary: cleaned
    },
    findings: [finding(check, 'info',
      'AI analyst pass ran. Overall suggestion: ' + (parsed.overall || 'not parsed') +
      '. The analyst never replaces the deterministic checks, treat its output ' +
      'as one input.', source)],
    coverage: coverage(check, true, 'Groq analyst pass completed')
  };
}

// ------------------------------------------------------------------- Supabase

function sbConfigured(env) {
  return !!(String(env.SUPABASE_URL || '').trim() && String(env.SUPABASE_SERVICE_ROLE_KEY || '').trim());
}

function sbHeaders(env, extra) {
  const key = String(env.SUPABASE_SERVICE_ROLE_KEY || '').trim();
  return Object.assign({ apikey: key, Authorization: 'Bearer ' + key }, extra || {});
}

async function sbInsert(env, table, row) {
  const url = String(env.SUPABASE_URL).replace(/\/+$/, '') + '/rest/v1/' + table;
  try {
    const resp = await fetch(url, {
      method: 'POST',
      headers: sbHeaders(env, { 'Content-Type': 'application/json', 'Prefer': 'return=representation' }),
      body: JSON.stringify(row)
    });
    const text = await resp.text();
    if (resp.status === 200 || resp.status === 201) {
      try {
        const rows = JSON.parse(text);
        if (Array.isArray(rows) && rows.length) return { row: rows[0] };
        if (rows && typeof rows === 'object') return { row: rows };
        return { row: {} };
      } catch (e) { return { row: {} }; }
    }
    return { error: table + ' insert ' + resp.status + ': ' + String(text).slice(0, 200) };
  } catch (e) {
    return { error: table + ' insert failed: ' + String((e && e.message) || e) };
  }
}

async function sbSelectOne(env, table, query) {
  const url = String(env.SUPABASE_URL).replace(/\/+$/, '') + '/rest/v1/' + table + '?' + query;
  try {
    const resp = await fetch(url, { headers: sbHeaders(env, { 'Accept': 'application/json' }) });
    const text = await resp.text();
    if (!resp.ok) return { error: 'select ' + resp.status + ': ' + String(text).slice(0, 200) };
    try {
      const rows = JSON.parse(text);
      if (Array.isArray(rows) && rows.length) return { row: rows[0] };
      return { row: null };
    } catch (e) { return { row: null }; }
  } catch (e) {
    return { error: 'select failed: ' + String((e && e.message) || e) };
  }
}

async function sbUpdateRow(env, table, query, patch) {
  const url = String(env.SUPABASE_URL).replace(/\/+$/, '') + '/rest/v1/' + table + '?' + query;
  try {
    const resp = await fetch(url, {
      method: 'PATCH',
      headers: sbHeaders(env, { 'Content-Type': 'application/json', 'Prefer': 'return=representation' }),
      body: JSON.stringify(patch)
    });
    const text = await resp.text();
    if (resp.ok) return { ok: true };
    return { error: 'update ' + resp.status + ': ' + String(text).slice(0, 200) };
  } catch (e) {
    return { error: 'update failed: ' + String((e && e.message) || e) };
  }
}

async function sbUpload(env, path, bytes, mime) {
  const url = String(env.SUPABASE_URL).replace(/\/+$/, '') + '/storage/v1/object/' + BUCKET + '/' + path;
  try {
    const resp = await fetch(url, {
      method: 'POST',
      headers: sbHeaders(env, { 'Content-Type': mime || 'application/octet-stream', 'x-upsert': 'true' }),
      body: bytes
    });
    if ([200, 201, 204].includes(resp.status)) return { ok: true };
    const text = await resp.text();
    return { error: 'storage upload ' + path + ' ' + resp.status + ': ' + String(text).slice(0, 200) };
  } catch (e) {
    return { error: 'storage upload failed: ' + String((e && e.message) || e) };
  }
}

async function sbDownload(env, path) {
  const url = String(env.SUPABASE_URL).replace(/\/+$/, '') + '/storage/v1/object/' + BUCKET + '/' + path;
  try {
    const resp = await fetch(url, { headers: sbHeaders(env) });
    if (!resp.ok) return { text: null, err: 'HTTP ' + resp.status };
    return { text: await resp.text(), err: null };
  } catch (e) {
    return { text: null, err: String((e && e.message) || e) };
  }
}

// --------------------------------------------------------------------- Brevo

function tokenUrlSafe(bytes) {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  let out = '';
  for (const b of bytes) out += chars[b % chars.length];
  return out;
}

function newConfirmToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(24));
  return tokenUrlSafe(bytes);
}

async function brevoSend(env, toEmail, subject, htmlContent, textContent) {
  const key = String(env.BREVO_API_KEY || '').trim();
  if (!key) return { sent: false, err: 'no Brevo API key configured' };
  if (!toEmail) return { sent: false, err: 'no recipient email' };
  const fromEmail = String(env.BREVO_FROM_EMAIL || '').trim() || DEFAULT_FROM;
  const fromName = String(env.BREVO_FROM_NAME || '').trim() || DEFAULT_FROM_NAME;
  try {
    const resp = await fetch(BREVO_HOST + '/v3/smtp/email', {
      method: 'POST',
      headers: {
        'api-key': key,
        'Content-Type': 'application/json',
        'Accept': 'application/json',
        'User-Agent': 'AssayCheck/0.1'
      },
      body: JSON.stringify({
        sender: { email: fromEmail, name: fromName },
        to: [{ email: toEmail }],
        subject, htmlContent, textContent
      })
    });
    const body = await resp.text();
    if ([200, 201, 202].includes(resp.status)) return { sent: true, err: null };
    return { sent: false, err: 'Brevo HTTP ' + resp.status + ': ' + String(body).slice(0, 200) };
  } catch (e) {
    return { sent: false, err: String((e && e.message) || e) };
  }
}

async function sendConfirmation(env, caseId, toEmail, base) {
  const token = newConfirmToken();
  const confirmUrl = base + '/confirm/' + caseId + '?' + 't' + '=' + encodeURIComponent(token);
  const reportUrl = base + '/report/' + caseId;
  const subject = 'Confirm your email so we can deliver your report';
  const html =
    "<div style='font-family:Arial,sans-serif;color:#0f1a16;line-height:1.5'>" +
    '<p>Thanks for submitting your documents to Assay Check.</p>' +
    '<p>Please confirm your email address so we can deliver your report:</p>' +
    "<p><a href='" + esc(confirmUrl) + "'>" + esc(confirmUrl) + '</a></p>' +
    '<p>Your report is also available right away at ' +
    "<a href='" + esc(reportUrl) + "'>" + esc(reportUrl) + '</a>.</p>' +
    "<p style='color:#5a6b62;font-size:12px'>We keep your submission and " +
    'report for audit purposes and never sell your data. Confirming this ' +
    'link is how we know the address is yours.</p>' +
    '</div>';
  const text =
    'Thanks for submitting your documents to Assay Check.\n\n' +
    'Please confirm your email address so we can deliver your report:\n' +
    confirmUrl + '\n\n' +
    'Your report is also available right away at ' + reportUrl + '.\n\n' +
    'We keep your submission and report for audit purposes and never sell ' +
    'your data.\n';
  const r = await brevoSend(env, toEmail, subject, html, text);
  return { token, sent: r.sent, err: r.err };
}

async function sendReport(env, caseId, toEmail, base) {
  const reportUrl = base + '/report/' + caseId;
  const subject = 'Your Assay Check report is ready';
  const html =
    "<div style='font-family:Arial,sans-serif;color:#0f1a16;line-height:1.5'>" +
    '<p>Your email is confirmed. Here is your report:</p>' +
    "<p><a href='" + esc(reportUrl) + "'>" + esc(reportUrl) + '</a></p>' +
    '</div>';
  const text = 'Your email is confirmed. Here is your report:\n' + reportUrl + '\n';
  return await brevoSend(env, toEmail, subject, html, text);
}

// ------------------------------------------------------------- jurisdiction

// The client sends extracted.jurisdiction as a plain string (a code or a
// name). Map it to the codes online.py uses; null means not determined.
function resolveJurisdiction(raw) {
  const s = String(raw == null ? '' : raw).toLowerCase().trim();
  if (!s) return null;
  if (['ch', 'che', 'switzerland', 'suisse', 'svizzera', 'confoedera suisse'].includes(s)) return 'CH';
  if (['hk', 'hkg', 'hong kong', 'hong-kong'].includes(s)) return 'HK';
  if (['sg', 'sgp', 'singapore'].includes(s)) return 'SG';
  if (['gb', 'uk', 'united kingdom', 'great britain', 'england', 'scotland', 'wales', 'northern ireland'].includes(s)) return 'GB';
  return 'OTHER';
}

// ------------------------------------------------------------------- routes

async function handleCheck(request, env) {
  let body;
  try {
    body = await request.json();
  } catch (e) {
    return jsonRes({ error: 'bad request', detail: 'the request body is not valid JSON' }, 400);
  }
  if (!body || typeof body !== 'object') {
    return jsonRes({ error: 'bad request', detail: 'the request body must be a JSON object' }, 400);
  }

  const caseId = (typeof crypto.randomUUID === 'function') ? crypto.randomUUID() : null;
  const findings = [];
  const coverageList = [];

  const extracted = body.extracted || {};
  const people = Array.isArray(extracted.people) ? extracted.people.filter(x => x && String(x).trim()) : [];
  const companies = Array.isArray(extracted.companies) ? extracted.companies.filter(x => x && String(x).trim()) : [];
  const claims = extracted.claims || {};
  const jurCode = resolveJurisdiction(extracted.jurisdiction);

  // Regional identifiers: claims.registration_number is the document's own
  // company number; which register it belongs to depends on jurisdiction.
  const regNumber = claims.registration_number ? String(claims.registration_number).trim() : '';
  const regionIds = {};
  if (jurCode === 'CH' && regNumber) regionIds.uids = [regNumber];
  if (jurCode === 'HK' && regNumber) regionIds.brns = [regNumber];
  if (jurCode === 'SG' && regNumber) regionIds.uens = [regNumber];

  // Run the independent network layers concurrently; each wrapper swallows
  // its own errors so nothing here can crash the request.
  const tasks = {};

  tasks.lei = (async () => {
    const leis = claims.lei ? [String(claims.lei).trim()] : [];
    if (!leis.length) {
      return { findings: [], coverage: coverage('GLEIF LEI', false, 'no LEI claimed in the document') };
    }
    const out = { findings: [], ran: true, detail: '' };
    for (const lei of leis.slice(0, 3)) {
      try {
        const r = await leiLookup(lei);
        out.findings.push(...r.findings);
        out.ran = out.ran && r.ran;
        out.detail = r.detail;
      } catch (e) {
        out.findings.push(finding('GLEIF LEI', 'info',
          'LEI lookup unavailable (' + String((e && e.message) || e) +
          '). The registry could not be reached.', 'GLEIF public LEI registry'));
        out.ran = false;
      }
    }
    return {
      findings: out.findings,
      coverage: coverage('GLEIF LEI', out.ran, out.detail || (out.ran ? 'GLEIF queried' : 'GLEIF unavailable'))
    };
  })();

  tasks.vies = (async () => {
    const vat = claims.vat ? String(claims.vat).trim() : '';
    if (!vat) {
      return { findings: [], coverage: coverage('VIES VAT', false, 'no VAT number claimed in the document') };
    }
    // VIES needs a two-letter member state code; take it from the claim
    // (e.g. 'DE123456789' or 'DE 123456789') or from the jurisdiction.
    const m = vat.match(/^([A-Za-z]{2})[\s-]*(.+)$/);
    let cc = '', num = vat;
    if (m) { cc = m[1].toUpperCase(); num = m[2]; }
    if (!cc) {
      const jurMap = { DE: 'DE', FR: 'FR', IE: 'IE', IT: 'IT', ES: 'ES', LU: 'LU', NL: 'NL', BE: 'BE', PT: 'PT', PL: 'PL', AT: 'AT', SE: 'SE', DK: 'DK', FI: 'FI', CZ: 'CZ', GR: 'GR', EL: 'EL', HU: 'HU', RO: 'RO', BG: 'BG', HR: 'HR', SK: 'SK', SI: 'SI', LT: 'LT', LV: 'LV', EE: 'EE', CY: 'CY', MT: 'MT' };
      const jn = String(extracted.jurisdiction || '').toUpperCase();
      cc = jurMap[jn] || '';
    }
    if (!cc || !num) {
      return {
        findings: [finding('VIES VAT', 'info',
          'VAT check skipped: the VAT number does not carry a recognisable EU ' +
          'member state code and the document jurisdiction is not an EU member ' +
          'state. This check was skipped, not passed.', 'EU VIES REST service')],
        coverage: coverage('VIES VAT', false, 'no usable member state code for the VAT number')
      };
    }
    try {
      const r = await viesValidate(cc, num);
      return { findings: r.findings, coverage: coverage('VIES VAT', r.ran, r.detail) };
    } catch (e) {
      return {
        findings: [finding('VIES VAT', 'info',
          'VAT check unavailable (' + String((e && e.message) || e) + ').', 'EU VIES REST service')],
        coverage: coverage('VIES VAT', false, 'VIES call threw an error')
      };
    }
  })();

  tasks.registry = (async () => {
    const out = { findings: [], ran: true, detail: '' };
    try {
      if (jurCode === 'CH') {
        const r = await zefixLookup(regionIds.uids, companies);
        out.findings.push(...r.findings); out.ran = out.ran && r.ran; out.detail = r.detail;
      } else if (jurCode === 'HK') {
        const r = await hkRegistryLookup(regionIds.brns, companies);
        out.findings.push(...r.findings); out.ran = out.ran && r.ran; out.detail = r.detail;
      } else if (jurCode === 'SG') {
        const r = await acraLookup(regionIds.uens, companies);
        out.findings.push(...r.findings); out.ran = out.ran && r.ran; out.detail = r.detail;
      }
    } catch (e) {
      out.findings.push(finding('Company registry', 'info',
        'Regional company registry lookup threw an error: ' +
        String((e && e.message) || e) + '. This check did not complete, it is not a pass.'));
      out.ran = false;
      out.detail = 'registry lookup threw an error';
    }
    if (jurCode && jurCode !== 'GB') {
      const jurName = String(extracted.jurisdiction || jurCode);
      let tail;
      if (jurCode === 'CH' || jurCode === 'HK' || jurCode === 'SG') {
        const regional = { CH: ZEFIX_CHECK, HK: HK_CHECK, SG: SG_CHECK }[jurCode];
        tail = 'This check was skipped, not passed. The matching regional ' +
          'register for this document is ' + regional + '; see its findings ' +
          'for the outcome.';
      } else {
        tail = 'This check was skipped, not passed, and no other regional ' +
          'company registry is wired into this tool yet.';
      }
      out.findings.push(finding('Companies House', 'info',
        'Companies House (UK register) not run: the document appears to be a ' +
        jurName + ' record, the UK register is the wrong authority for it. ' + tail,
        'UK Companies House register (API)'));
    } else {
      // jurCode is null (not determined) or 'GB': the UK register is the
      // right authority, or an honest default.
      let note = '';
      if (!jurCode) {
        note = " The document's jurisdiction could not be determined from its " +
          'text, so the UK register was queried as a default; if the ' +
          'document is not UK-issued, this result does not apply to it.';
      }
      if (!companies.length) {
        out.findings.push(finding('Companies House', 'info',
          'UK registry check skipped: no company name was extracted from the ' +
          'document text. This check was skipped, not passed.',
          'UK Companies House register (API)'));
      } else {
        for (const comp of companies.slice(0, 3)) {
          try {
            const r = await companiesHouseSearch(env, comp);
            out.findings.push(...r.findings.map(f => Object.assign({}, f, { detail: f.detail + note })));
            out.ran = out.ran && r.ran;
            out.detail = r.detail;
          } catch (e) {
            out.findings.push(finding('Companies House', 'info',
              "Companies House lookup for '" + comp + "' threw an error: " +
              String((e && e.message) || e) + '.', 'UK Companies House register (API)'));
            out.ran = false;
          }
        }
      }
    }
    return { findings: out.findings, coverage: coverage('Company registry', out.ran, out.detail) };
  })();

  tasks.ofac = (async () => {
    try {
      const r = await ofacScreen(people.slice(0, 6));
      return {
        findings: r.findings,
        coverage: coverage('OFAC SDN sanctions', r.ran, r.detail),
        matches: r.matches
      };
    } catch (e) {
      return {
        findings: [finding('OFAC sanctions', 'info',
          'OFAC SDN screening threw an error: ' + String((e && e.message) || e) +
          '. Sanctions were not checked. This layer did not run, it is not a pass.',
          'OFAC SDN list (public CSV)')],
        coverage: coverage('OFAC SDN sanctions', false, 'screening threw an error'),
        matches: []
      };
    }
  })();

  tasks.os = (async () => {
    try {
      const r = await opensanctionsScreen(env, people, companies);
      return {
        findings: r.findings,
        coverage: coverage('OpenSanctions PEP and sanctions', r.ran, r.detail),
        matches: r.matches
      };
    } catch (e) {
      return {
        findings: [finding('PEP and sanctions cross-check', 'info',
          'OpenSanctions cross-check threw an error: ' + String((e && e.message) || e) +
          '. This layer did not run, it is not a pass.', 'OpenSanctions match API')],
        coverage: coverage('OpenSanctions PEP and sanctions', false, 'cross-check threw an error'),
        matches: []
      };
    }
  })();

  tasks.media = (async () => {
    try {
      const r = await adverseMediaScreen(people);
      return { findings: r.findings, coverage: coverage('Adverse media', r.ran, r.detail), results: r.results };
    } catch (e) {
      return {
        findings: [finding('Adverse media', 'info',
          'Adverse media search threw an error: ' + String((e && e.message) || e) +
          '. This layer did not run, it is not a pass.', 'Google News RSS')],
        coverage: coverage('Adverse media', false, 'search threw an error'), results: []
      };
    }
  })();

  tasks.llm = (async () => {
    try {
      return await llmAnalyst(env, body);
    } catch (e) {
      return {
        analysis: null,
        findings: [finding('AI analyst', 'info',
          'AI analyst pass threw an error: ' + String((e && e.message) || e) +
          '. This layer did not run, it is not a pass.', 'Groq (' + GROQ_MODEL + ')')],
        coverage: coverage('AI analyst', false, 'analyst pass threw an error')
      };
    }
  })();

  const results = await Promise.all([
    tasks.lei, tasks.vies, tasks.registry, tasks.ofac, tasks.os, tasks.media, tasks.llm
  ]);

  const ofacMatches = [], osMatches = [];
  for (const r of results) {
    findings.push(...(r.findings || []));
    if (r.coverage) coverageList.push(r.coverage);
    if (r === results[3]) ofacMatches.push(...(r.matches || []));
    if (r === results[4]) osMatches.push(...(r.matches || []));
  }

  const sanctionsRan = results[3].coverage.ran || results[4].coverage.ran;
  const adverseMedia = {
    ran: results[5].coverage.ran,
    results: results[5].results || []
  };
  const llmAnalysis = results[6].analysis || null;

  // ------------------------------------------------------------- Supabase log
  // Same tables and columns as supabase_store.py, plus the double opt-in
  // confirm token stored inside report_json (the schema has no dedicated
  // token column, and this keeps one round trip). The case_id doubles as the
  // row id so /confirm can re-read the row by case_id.
  let supabaseResult = { logged: false, detail: '' };
  let emailConfirmToken = null;

  if (!sbConfigured(env)) {
    supabaseResult = {
      logged: false,
      detail: 'Supabase is not configured (SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY missing). The submission was not logged.'
    };
  }

  const submitterEmail = String(body.submitter_email || '').trim();
  const counterpartyName = String(body.counterparty_name || '').trim();

  // Generate the confirm token now so it can be stored with the submission.
  let confirmSendInfo = null;
  if (submitterEmail && String(env.BREVO_API_KEY || '').trim()) {
    confirmSendInfo = { token: newConfirmToken(), sent: false, err: null };
  }

  if (sbConfigured(env)) {
    const reportJson = {
      case_id: caseId,
      created_utc: nowUtc(),
      tool: 'assay-check-web',
      submitter_email: submitterEmail || null,
      counterparty_name: counterpartyName || null,
      jurisdiction: extracted.jurisdiction || null,
      documents: (body.documents || []).map(d => ({
        name: d.name || null, sha256: d.sha256 || null, kind: d.kind || null,
        mime: d.mime || null, size: d.size == null ? null : d.size
      })),
      claims: claims,
      findings: findings,
      coverage: coverageList,
      sanctions: { ran: sanctionsRan, matches: ofacMatches.concat(osMatches) },
      adverse_media: adverseMedia,
      llm_analysis: llmAnalysis,
      email_confirm_token: confirmSendInfo ? confirmSendInfo.token : null,
      email_confirm_sent_utc: null,
      email_confirmed: false
    };
    const routing = llmAnalysis && ['clean', 'review', 'escalate'].includes(llmAnalysis.overall)
      ? llmAnalysis.overall : null;
    const sub = await sbInsert(env, 'kyc_submissions', {
      id: caseId,
      contact_id: null,
      counterparty_name: counterpartyName || null,
      submitter_email: submitterEmail || null,
      source: 'assay-check-web',
      risk_score: null,
      routing: routing,
      status: 'received',
      report_json: reportJson
    });
    if (sub.error) {
      supabaseResult = { logged: false, detail: sub.error };
    } else {
      supabaseResult = { logged: true, detail: 'submission logged to kyc_submissions' };
      // Per-file metadata rows, like supabase_store.py, minus the storage
      // upload: the worker never receives the raw file bytes.
      for (const d of (body.documents || []).slice(0, 20)) {
        const fr = await sbInsert(env, 'kyc_files', {
          submission_id: caseId,
          filename: d.name || null,
          detected_type: d.kind || null,
          mime: d.mime || null,
          sha256: d.sha256 || null,
          size_bytes: d.size == null ? null : d.size,
          storage_path: null,
          findings_json: null
        });
        if (fr.error && supabaseResult.logged) {
          supabaseResult.detail += '; file row: ' + fr.error;
        }
      }
    }
  }

  // ------------------------------------------------------------- confirm email
  let coverageEmail;
  if (!submitterEmail) {
    coverageEmail = coverage('Confirmation email', false, 'no submitter email supplied');
  } else if (!confirmSendInfo) {
    coverageEmail = coverage('Confirmation email', false,
      'skipped: no Brevo API key configured, no confirmation email can be sent');
    supabaseResult.detail = joinDetail(supabaseResult.detail, 'Email layer skipped: no Brevo API key.');
  } else {
    emailConfirmToken = confirmSendInfo.token;
    const base = baseOf(request, env);
    const r = await sendConfirmation(env, caseId, submitterEmail, base);
    if (r.sent) {
      coverageEmail = coverage('Confirmation email', true,
        'double opt-in confirmation email sent to ' + submitterEmail);
      if (sbConfigured(env) && supabaseResult.logged) {
        const row = await sbSelectOne(env, 'kyc_submissions', 'id=eq.' + encodeURIComponent(caseId) + '&select=id,report_json');
        if (row.row && row.row.report_json) {
          const rj = Object.assign({}, row.row.report_json, { email_confirm_sent_utc: nowUtc() });
          await sbUpdateRow(env, 'kyc_submissions', 'id=eq.' + encodeURIComponent(caseId), { report_json: rj });
        }
      }
    } else {
      coverageEmail = coverage('Confirmation email', false,
        'confirmation email could not be sent: ' + r.err);
      supabaseResult.detail = joinDetail(supabaseResult.detail, 'Confirmation email failed: ' + r.err);
    }
  }
  coverageList.push(coverageEmail);

  return jsonRes({
    case_id: caseId,
    findings: findings,
    coverage: coverageList,
    sanctions: { ran: sanctionsRan, matches: ofacMatches.concat(osMatches) },
    adverse_media: adverseMedia,
    llm_analysis: llmAnalysis,
    email_confirm_token: emailConfirmToken,
    supabase: supabaseResult
  });
}

async function handleConfirm(request, env, url) {
  const caseId = decodeURIComponent(url.pathname.slice('/confirm/'.length));
  const token = url.searchParams.get('t') || '';
  if (!UUID_RE.test(caseId)) {
    return htmlRes(htmlPage('Link not valid', [
      'This confirmation link is not valid. The case identifier is missing or malformed.',
      'Nothing was confirmed.'
    ]));
  }
  if (!sbConfigured(env)) {
    return htmlRes(htmlPage('Not confirmed', [
      'This case could not be verified because Supabase is not configured on the server.',
      'The submission was not confirmed and no report email was sent. Please contact the site operator.'
    ]));
  }
  const rowRes = await sbSelectOne(env, 'kyc_submissions',
    'id=eq.' + encodeURIComponent(caseId) + '&select=id,submitter_email,report_json,status');
  if (rowRes.error || !rowRes.row) {
    return htmlRes(htmlPage('Link not valid', [
      'No record was found for this case, so the link could not be confirmed.',
      'The submission may never have been logged (the server may have been missing its Supabase configuration when it ran), or the link is wrong.'
    ]));
  }
  const row = rowRes.row;
  const storedToken = (row.report_json || {}).email_confirm_token || '';
  if (!token || !storedToken || token !== storedToken) {
    return htmlRes(htmlPage('Link not valid', [
      'This confirmation link is not valid. The token does not match the stored case token.',
      'Nothing was confirmed. If you believe this is a mistake, submit the documents again.'
    ]));
  }
  if ((row.report_json || {}).email_confirmed === true) {
    return htmlRes(htmlPage('Already confirmed', [
      'This email address was already confirmed. Your report is available at the link from your confirmation email.',
      'Nothing further was needed.'
    ]));
  }
  // Mark the submission confirmed in Supabase.
  const rj = Object.assign({}, row.report_json, {
    email_confirmed: true,
    email_confirmed_utc: nowUtc()
  });
  const up = await sbUpdateRow(env, 'kyc_submissions', 'id=eq.' + encodeURIComponent(caseId), { report_json: rj });
  let emailNote;
  if (row.submitter_email) {
    const base = baseOf(request, env);
    const r = await sendReport(env, caseId, row.submitter_email, base);
    emailNote = r.sent
      ? 'Your report has been emailed to ' + row.submitter_email + '.'
      : 'Your report could not be emailed just now (' + r.err + '). You can still open it from the site.';
  } else {
    emailNote = 'No email address was stored for this case, so no report email was sent.';
  }
  return htmlRes(htmlPage('Email confirmed', [
    up.error
      ? 'Your email address is confirmed locally, but the confirmation could not be saved to the database: ' + up.error
      : 'Thank you, your email address is confirmed.',
    emailNote
  ]));
}

async function handleReport(request, env, url) {
  const caseId = decodeURIComponent(url.pathname.slice('/report/'.length));
  if (!UUID_RE.test(caseId)) {
    return htmlRes(htmlPage('Report not found', [
      'This report link is not valid. The case identifier is missing or malformed.'
    ]), 404);
  }
  if (!sbConfigured(env)) {
    return htmlRes(htmlPage('Report is being prepared', [
      'The server is not configured for report storage, so the stored report is not available yet.',
      'Run the check again from the site to get a fresh report.'
    ]));
  }
  const dl = await sbDownload(env, caseId + '/report.html');
  if (dl.err || dl.text == null) {
    return htmlRes(htmlPage('Report is being prepared', [
      'The report for this case is not stored yet, so it is being prepared.',
      'If you have just run the check, finish the analysis in the browser and the report will appear here once it is saved.'
    ]));
  }
  return new Response(dl.text, {
    status: 200,
    headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' }
  });
}

async function handleStoreReport(request, env) {
  let body;
  try {
    body = await request.json();
  } catch (e) {
    return jsonRes({ stored: false, detail: 'the request body is not valid JSON' }, 400);
  }
  const caseId = String((body || {}).case_id || '');
  const reportHtml = String((body || {}).report_html || '');
  if (!UUID_RE.test(caseId)) {
    return jsonRes({ stored: false, detail: 'case_id is missing or not a valid identifier' });
  }
  if (!reportHtml.trim()) {
    return jsonRes({ stored: false, detail: 'report_html is empty' });
  }
  if (!sbConfigured(env)) {
    return jsonRes({
      stored: false,
      detail: 'Supabase is not configured (SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY missing), the report could not be stored.'
    });
  }
  // The report HTML is stored in the private kyc-documents bucket, one object
  // per case at {case_id}/report.html, the same bucket supabase_store.py uses.
  const up = await sbUpload(env, caseId + '/report.html', reportHtml, 'text/html; charset=utf-8');
  if (up.error) {
    return jsonRes({ stored: false, detail: up.error });
  }
  return jsonRes({ stored: true, detail: 'report stored in the kyc-documents bucket at ' + caseId + '/report.html' });
}

// --------------------------------------------------------------------- router

export default {
  async fetch(request, env, ctx) {
    let url;
    try {
      url = new URL(request.url);
    } catch (e) {
      return jsonRes({ error: 'bad request' }, 400);
    }
    const path = url.pathname;
    try {
      if (request.method === 'POST' && path === '/api/check') {
        return await handleCheck(request, env);
      }
      if (request.method === 'POST' && path === '/api/store-report') {
        return await handleStoreReport(request, env);
      }
      if (request.method === 'GET' && path.startsWith('/confirm/')) {
        return await handleConfirm(request, env, url);
      }
      if (request.method === 'GET' && path.startsWith('/report/')) {
        return await handleReport(request, env, url);
      }
      return jsonRes({ error: 'not found', detail: 'no route for ' + request.method + ' ' + path }, 404);
    } catch (e) {
      // Nothing may crash the request: a well-formed response always goes out.
      return jsonRes({
        error: 'internal error',
        detail: String((e && e.message) || e)
      }, 500);
    }
  }
};