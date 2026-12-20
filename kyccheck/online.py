"""Online verification: GLEIF LEI registry, EU VAT (VIES), OFAC sanctions,
Companies House (keyed).

Design rules:
- Every network call has an explicit timeout and a retry-with-backoff loop,
  because this machine's urllib DNS is flaky for some hosts.
- Nothing here ever crashes the pipeline. A failed lookup degrades to an
  honest 'unavailable' finding, never a fake result.
- Keyed services are honestly disabled until a key exists. No faking.
"""
import base64
import csv
import io
import json
import os
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from difflib import SequenceMatcher

from .intake import Finding

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CACHE_DIR = os.path.join(BASE_DIR, "cache")
os.makedirs(CACHE_DIR, exist_ok=True)

_UA = {"User-Agent": "KYC-Check/0.1 (document verification)"}
_TIMEOUT = 25
_GLEIF_API = "https://api.gleif.org/api/v1/lei-records/"
_VIES_API = "https://ec.europa.eu/taxation_customs/vies/rest-api/check-vat-number"
_OFAC_CSV = "https://www.treasury.gov/ofac/downloads/sdn.csv"
_CH_API = "https://api.company-information.service.gov.uk/search"


def _request_json(url, method="GET", body=None, headers=None, retries=2, timeout=None,
                  ssl_context=None, not_found_codes=(404,)):
    """GET or POST JSON with retries. Returns (parsed_json_or_None, error_or_None).

    ssl_context: optional SSL context (data.cr.gov.hk needs the Windows cert
    store on this machine; None keeps the default behaviour).
    not_found_codes: HTTP codes that are a real 'no result' answer rather than
    a network fault (HK Companies Registry answers 400 for a missing BRN).
    """
    hdrs = dict(_UA)
    if headers:
        hdrs.update(headers)
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    last_err = "unknown error"
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
            with urllib.request.urlopen(req, timeout=timeout or _TIMEOUT,
                                        context=ssl_context) as resp:
                return json.loads(resp.read().decode("utf-8", "replace")), None
        except urllib.error.HTTPError as exc:
            # A not-found code from a lookup API is a real answer, not a fault.
            if exc.code in not_found_codes:
                return None, "not_found"
            last_err = f"HTTP {exc.code}"
        except OSError as exc:
            last_err = f"{type(exc).__name__}: {exc}"
        time.sleep(1.5 * (attempt + 1))
    return None, last_err


# ---------------------------------------------------------------- GLEIF LEI

def lei_lookup(lei):
    """Resolve an LEI against the GLEIF public registry (keyless)."""
    data, err = _request_json(_GLEIF_API + urllib.parse.quote(lei))
    if err == "not_found":
        return [Finding(
            "GLEIF LEI", "fail",
            f"LEI {lei} does not resolve in the GLEIF registry. A document "
            "claiming this LEI is pointing at a number that does not exist.")]
    if err or not data:
        return [Finding(
            "GLEIF LEI", "info",
            f"LEI lookup unavailable ({err}). The registry could not be reached.")]
    attrs = (data.get("data") or {}).get("attributes") or {}
    entity = attrs.get("entity") or {}
    legal_name = ((entity.get("legalName") or {}).get("name") or "unknown name")
    registration = attrs.get("registration") or {}
    status = registration.get("registrationStatus") or registration.get("status") or "unknown"
    expires = registration.get("expirationDate") or ""
    country = ((entity.get("legalAddress") or {}).get("country") or "")
    detail = f"LEI {lei} resolves in the GLEIF registry to '{legal_name}'"
    if country:
        detail += f" ({country})"
    detail += f". Registration status: {status}."
    if expires:
        detail += f" Expires {expires}."
    if str(status).upper() in ("LAPSED", "ANNULLED", "RETIRED"):
        return [Finding(
            "GLEIF LEI", "warn",
            detail + " The LEI is not currently active, check why before relying on it.")]
    return [Finding("GLEIF LEI", "pass", detail)]


# ------------------------------------------------------------------- VIES

def vies_validate(country_code, vat_number):
    """Check a VAT number against the EU VIES REST service (keyless)."""
    data, err = _request_json(
        _VIES_API, method="POST",
        body={"countryCode": country_code, "vatNumber": vat_number},
        timeout=45)
    if err or not data:
        return [Finding(
            "VIES VAT", "info",
            f"VAT check for {country_code}{vat_number} unavailable ({err}).")]
    # The REST service reports the verdict in "valid" (older builds used
    # "isValid"); read both so a shape change can't silently break us.
    is_valid = data.get("valid", data.get("isValid"))

    def _clean(v):
        v = (v or "").strip()
        return "" if v in ("---", "") else v

    name = _clean(data.get("name"))
    address = _clean(data.get("address"))
    if is_valid:
        reg = (f"registered to '{name}'" if name else
               "registered, but the member state does not publish the trader name")
        if address:
            reg += f" at {address}"
        return [Finding(
            "VIES VAT", "pass",
            f"VAT {country_code}{vat_number} is valid in VIES, {reg}.")]
    user_error = data.get("userError")
    if user_error and user_error not in ("VALID", ""):
        return [Finding(
            "VIES VAT", "info",
            f"VIES could not process {country_code}{vat_number}: {user_error}.")]
    return [Finding(
        "VIES VAT", "fail",
        f"VAT {country_code}{vat_number} is NOT valid in VIES. The number is "
        "malformed or not registered in any EU member state system.")]


# ------------------------------------------------------------- OFAC SDN

_SDN_NAMES = None


def _norm(s):
    s = re.sub(r"[^A-Z0-9 ]", " ", s.upper())
    return re.sub(r"\s+", " ", s).strip()


def _sdn_names():
    """Load and cache the OFAC SDN list names. Refreshes weekly, falls back
    to a stale cache, then to None if nothing is available."""
    global _SDN_NAMES
    if _SDN_NAMES is not None:
        return _SDN_NAMES
    cache_path = os.path.join(CACHE_DIR, "ofac_sdn.csv")
    raw = None
    fresh = (os.path.exists(cache_path)
             and time.time() - os.path.getmtime(cache_path) < 7 * 86400)
    if not fresh:
        try:
            req = urllib.request.Request(_OFAC_CSV, headers=_UA)
            with urllib.request.urlopen(req, timeout=120) as resp:
                raw = resp.read().decode("utf-8", "replace")
            with open(cache_path, "w", encoding="utf-8") as f:
                f.write(raw)
        except OSError:
            raw = None
    if raw is None and os.path.exists(cache_path):
        with open(cache_path, encoding="utf-8", errors="replace") as f:
            raw = f.read()
    if raw is None:
        _SDN_NAMES = []
        return _SDN_NAMES
    names = []
    try:
        for row in csv.reader(io.StringIO(raw)):
            if len(row) >= 2 and row[1].strip():
                names.append(row[1].strip())
    except csv.Error:
        pass
    _SDN_NAMES = names
    return _SDN_NAMES


def sanctions_screen(names):
    """Fuzzy-match names against the OFAC SDN list (keyless, cached)."""
    sdn = _sdn_names()
    if not sdn:
        return [Finding(
            "OFAC sanctions", "info",
            "OFAC SDN list unavailable: no network and no cached copy. "
            "Sanctions were not checked.")]
    sdn_norm = [_norm(n) for n in sdn]
    findings = []
    for name in names:
        q = _norm(name)
        if not q:
            continue
        best = 0.0
        best_raw = ""
        for idx, raw_norm in enumerate(sdn_norm):
            probe = SequenceMatcher(None, q, raw_norm)
            if probe.real_quick_ratio() < 0.8:
                continue
            ratio = probe.ratio()
            if ratio > best:
                best = ratio
                best_raw = sdn[idx]
        if best >= 0.93:
            findings.append(Finding(
                "OFAC sanctions", "fail",
                f"'{name}' matches SDN entry '{best_raw}' at {best:.0%} similarity. "
                "Stop and escalate this contact."))
        elif best >= 0.85:
            findings.append(Finding(
                "OFAC sanctions", "warn",
                f"'{name}' is close to SDN entry '{best_raw}' ({best:.0%}). "
                "Check manually, fuzzy matching produces false positives."))
        else:
            findings.append(Finding(
                "OFAC sanctions", "pass",
                f"'{name}' has no close match in the OFAC SDN list "
                f"(closest {best:.0%})."))
    return findings


# ------------------------------------------------- OpenSanctions PEP + sanctions

_OS_API = "https://api.opensanctions.org"


def _os_key():
    key = os.environ.get("OPENSANCTIONS_API_KEY", "").strip()
    if key:
        return key
    path = os.path.expanduser("~/.secrets/opensanctions.key")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            return f.read().strip()
    return None


def _os_match(query_body):
    """One /match/default query-by-example call. Returns the results list, or
    None when the service could not be reached or is not configured."""
    key = _os_key()
    if not key:
        return None
    body = {"queries": {"q": query_body}}
    data, err = _request_json(
        _OS_API + "/match/default", method="POST", body=body,
        headers={"Authorization": "ApiKey " + key,
                 "Content-Type": "application/json"})
    if err or not data:
        return None
    try:
        return data["responses"]["q"]["results"]
    except (KeyError, TypeError):
        return None


def _os_judge(name, results):
    """Turn the OpenSanctions /match results for one name into a finding.
    A close match is a 'possible match' with the reason attached, never a
    silent accept or drop. An unreachable service is an honest 'not a pass'."""
    check = "PEP and sanctions cross-check"
    if results is None:
        return [Finding(
            check, "info",
            f"OpenSanctions could not be reached for '{name}'. This layer did not "
            "run, it is not a pass.")]
    if not results:
        return [Finding(
            check, "pass",
            f"'{name}' has no close match in the OpenSanctions database "
            "(politically exposed persons, sanctions, crime and disqualifications).")]
    best = results[0]
    score = best.get("score") or 0.0
    caption = best.get("caption") or "?"
    props = best.get("properties") or {}
    topics = props.get("topics") or []
    datasets = best.get("datasets") or []
    if score < 0.8:
        return [Finding(
            check, "pass",
            f"'{name}' has no strong OpenSanctions match (closest '{caption}' "
            f"at {score:.0%}).")]
    sanction = any("sanction" in d for d in datasets)
    pep = any(t.startswith("role.pep") or t.startswith("role.pol")
              or t.startswith("role.gov") for t in topics)
    crime = any(t.startswith("crime") for t in topics)
    if sanction:
        status, why = "fail", "appears on a sanctions list"
    elif pep:
        status, why = "warn", "is a politically exposed person or office holder"
    elif crime:
        status, why = "warn", "has a crime or enforcement record"
    else:
        status, why = "info", "is a known entity with no risk flags"
    sig = ", ".join(topics[:4]) if topics else (", ".join(datasets[:4]) or "none")
    return [Finding(
        check, status,
        f"'{name}' is a possible match to '{caption}' ({score:.0%}), which {why}. "
        f"Signals: {sig}. Fuzzy matching produces false positives, verify this "
        "manually before acting on it.")]


def opensanctions_screen(people, companies):
    """Screen extracted principals and companies against OpenSanctions for PEP,
    sanctions and crime flags. Honestly disabled until an API key exists; a
    skipped layer is reported as 'did not run', never as a pass."""
    check = "PEP and sanctions cross-check"
    if not _os_key():
        return [Finding(
            check, "info",
            "OpenSanctions PEP and sanctions cross-check skipped: no API key "
            "configured. Add a key to ~/.secrets/opensanctions.key or set "
            "OPENSANCTIONS_API_KEY. This layer did not run, it is not a pass.")]
    findings = []
    screened = 0
    for name in list(people)[:6]:
        parts = name.split()
        if len(parts) < 2:
            continue
        # Last token is the surname, everything before it the given names.
        query = {"schema": "Person",
                 "properties": {"firstName": [" ".join(parts[:-1])],
                                "lastName": [parts[-1]]}}
        findings.extend(_os_judge(name, _os_match(query)))
        screened += 1
    for comp in list(companies)[:3]:
        findings.extend(_os_judge(
            comp, _os_match({"schema": "Company", "properties": {"name": [comp]}})))
    if not findings:
        findings.append(Finding(
            check, "info",
            "No principals or companies were extracted to screen against "
            "OpenSanctions."))
    return findings


# ------------------------------------------------------------- Adverse media

# Words that make a headline worth showing a KYC reviewer. A hit is a lead to
# verify, never a verdict on its own.
_ADVERSE_TERMS = (
    "arrest", "arrested", "charged", "charges", "fraud", "lawsuit", "sued",
    "investigation", "investigate", "investigates", "probe", "bankruptcy",
    "bankrupt", "conviction", "convicted", "guilty", "fined", "fine",
    "sanction", "sanctioned", "allegation", "allegations", "accused",
    "accusation", "crackdown", "settlement", "misappropriation",
    "embezzlement", "bribe", "bribes", "money laundering", "laundering",
    "default", "defaulted", "dispute", "criminal", "felony", "indictment",
    "indicted", "pleaded", "injunction", "receivership", "liquidation",
    "seized", "forfeit", "penalty", "violat",
)

# A browser UA: Google serves the RSS feed to normal clients and can throttle
# or 403 an obvious script UA.
_NEWS_UA = {"User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                           "AppleWebKit/537.36 (KHTML, like Gecko) "
                           "Chrome/120.0 Safari/537.36")}


def _news_rss_items(query, timeout=None, retries=2):
    """Google News RSS search, keyless. Returns a list of {title, link, date}
    dicts, or None when the feed could not be reached. None means 'did not
    run', never 'no news', so a network fault is never reported as a clean
    result."""
    import xml.etree.ElementTree as ET
    url = ("https://news.google.com/rss/search?q="
           + urllib.parse.quote(query) + "&hl=en-US&gl=US&ceid=US:en")
    last_err = "unknown error"
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers=dict(_NEWS_UA))
            with urllib.request.urlopen(req, timeout=timeout or _TIMEOUT) as resp:
                raw = resp.read().decode("utf-8", "replace")
            root = ET.fromstring(raw)
            items = []
            for item in root.iter("item"):
                title = (item.findtext("title") or "").strip()
                link = (item.findtext("link") or "").strip()
                date = (item.findtext("pubDate") or "").strip()
                if title:
                    # Google News appends " - Source". Scan and show the headline
                    # only, so a source name like finews.com can't trip a keyword
                    # like "fine" and flag a neutral story as adverse.
                    headline = title.rsplit(" - ", 1)[0].strip() or title
                    # House rule: no em or en dashes anywhere in the report, even
                    # inside a quoted headline. Normalise to a plain hyphen.
                    headline = headline.replace("\u2014", "-").replace("\u2013", "-")
                    items.append({"title": headline, "link": link, "date": date})
            return items
        except OSError as exc:
            last_err = f"{type(exc).__name__}: {exc}"
        except ET.ParseError:
            last_err = "unparseable feed"
        time.sleep(1.5 * (attempt + 1))
    return None


def adverse_media_screen(people):
    """Search public news for adverse mentions of each principal (keyless).
    News search matches on the name string only, so for a common name the hits
    can be different people; every hit is therefore presented as a lead to
    verify, with its link, and never silently accepted or dropped. An
    unreachable search is an honest 'did not run', never a pass."""
    check = "Adverse media"
    findings = []
    screened = 0
    for name in list(people)[:4]:
        parts = name.split()
        if len(parts) < 2:
            continue
        items = _news_rss_items(name)
        screened += 1
        if items is None:
            findings.append(Finding(
                check, "info",
                f"News search for '{name}' could not be reached. This layer did "
                "not run, it is not a pass."))
            continue
        if not items:
            findings.append(Finding(
                check, "pass",
                f"No public news mentions of '{name}' were found."))
            continue
        flagged = []
        for it in items:
            low = " " + it["title"].lower() + " "
            hit = next((t for t in _ADVERSE_TERMS if t in low), None)
            if hit:
                flagged.append((it, hit))
        if flagged:
            shown = []
            for it, hit in flagged[:2]:
                line = f"'{it['title']}' ({it['link'] or 'no link'})"
                shown.append(line)
            more = len(flagged) - len(shown)
            detail = (f"'{name}': {len(flagged)} news headline(s) carry an adverse "
                      "signal, for example " + "; ".join(shown) + ". ")
            if more > 0:
                detail += f"{more} more flagged. "
            detail += ("News search matches on the name only, so for a common name "
                       "these may be different people. Treat each as a lead and "
                       "verify before acting.")
            findings.append(Finding(check, "warn", detail))
        else:
            findings.append(Finding(
                check, "info",
                f"'{name}': {len(items)} public news mention(s) found, none with "
                "an obvious adverse signal. Skim the top links to be sure."))
    if not findings:
        findings.append(Finding(
            check, "info",
            "No principals were extracted to screen for adverse media."))
    return findings


# -------------------------------------------------------- Companies House

def _ch_key():
    key = os.environ.get("COMPANIES_HOUSE_API_KEY", "").strip()
    if key:
        return key
    path = os.path.expanduser("~/.secrets/companies-house.key")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            return f.read().strip()
    return None


def companies_house_search(query):
    """UK company registry search. Honestly disabled until a key exists."""
    key = _ch_key()
    if not key:
        return [Finding(
            "Companies House", "info",
            f"UK registry check for '{query}' skipped: no API key configured. "
            "Add a free key to ~/.secrets/companies-house.key or set "
            "COMPANIES_HOUSE_API_KEY to enable it.")]
    cred = base64.b64encode((key + ":").encode()).decode()
    url = _CH_API + "?" + urllib.parse.urlencode({"q": query, "items_per_page": 5})
    data, err = _request_json(url, headers={"Authorization": "Basic " + cred})
    if err or not data:
        return [Finding(
            "Companies House", "info",
            f"Companies House lookup for '{query}' unavailable ({err}).")]
    items = data.get("items") or []
    if not items:
        return [Finding(
            "Companies House", "warn",
            f"No UK company found matching '{query}' on the Companies House "
            "register. The document may name a company that does not exist "
            "in the UK, or the name is spelled differently.")]
    top = items[0]
    title = re.sub(r"</?em>", "", top.get("title") or query)
    number = top.get("company_number") or "?"
    status = top.get("company_status") or "?"
    return [Finding(
        "Companies House", "pass",
        f"'{query}' matches UK company '{title}' (number {number}, status: {status})."
    )]


# =========================================================== regional registers
# Switzerland (Zefix), Hong Kong (Companies Registry open data) and Singapore
# (ACRA via data.gov.sg). All three are free and keyless. Every endpoint below
# was verified with real HTTP calls before wiring:
#   Zefix:  POST https://www.zefix.admin.ch/ZefixREST/api/v1/firm/search.json
#           with {"name": <term>} works keyless; the search accepts a UID as
#           the search term and 404 means a genuine no-result. The
#           ZefixPublicREST UID endpoint needs Basic auth we do not have.
#   HK:     https://data.cr.gov.hk/cr/api/api/v1/api_builder/json/{local,foreign}
#           /search with query[0][key1..3]; no key needed; 400 means no match.
#           data.cr.gov.hk does not verify against the default CA bundle on
#           this machine, so these calls use the Windows cert store context.
#   SG:     https://data.gov.sg/api/action/datastore_search, keyless, monthly
#           refresh, about 4 calls per 10 seconds. The ACRA collection is split
#           into 27 child datasets by the FIRST LETTER OF THE ENTITY NAME
#           (verified by scanning: a UEN's dataset follows its entity name, not
#           its UEN), and the catalog has no working search API, so the
#           resource ids are embedded below. Only exact-match filters work;
#           'like' and wildcards return zero rows.

_ZEFIX_SEARCH = "https://www.zefix.admin.ch/ZefixREST/api/v1/firm/search.json"
_ZEFIX_CHECK = "Zefix (Swiss commercial register)"
_ZEFIX_LEGAL_SUFFIX_RE = re.compile(
    r"\b(AG|AKTIENGESELLSCHAFT|GMBH|SA|SARL|S\.?\s?A\.?\s?R\.?\s?L\.?|SCA|"
    r"S\.?\s?C\.?\s?A\.?|LIMITED|LTD|LLP|INC|CORP(?:ORATION)?|NV|B\.?\s?V|SE|"
    r"CO\.?)\s*$", re.IGNORECASE)

_HK_BASE = "https://data.cr.gov.hk/cr/api/api/v1/api_builder/json"
_HK_CHECK = "HK Companies Registry open data"

_SG_API = "https://data.gov.sg/api/action/datastore_search"
_SG_CHECK = "ACRA via data.gov.sg"
_SG_MIN_INTERVAL = 2.6  # seconds between calls; the keyless limit is ~4/10s.
_sg_last_call = 0.0
# ACRA Information on Corporate Entities, split by entity-name first letter.
_SG_DATASETS = {
    "A": "d_8575e84912df3c28995b8e6e0e05205a",
    "B": "d_3a3807c023c61ddfba947dc069eb53f2",
    "C": "d_c0650f23e94c42e7a20921f4c5b75c24",
    "D": "d_acbc938ec77af18f94cecc4a7c9ec720",
    "E": "d_124a9bd407c7a25f8335b93b86e50fdd",
    "F": "d_4526d47d6714d3b052eed4a30b8b1ed6",
    "G": "d_b58303c68e9cf0d2ae93b73ffdbfbfa1",
    "H": "d_fa2ed456cf2b8597bb7e064b08fc3c7c",
    "I": "d_85518d970b8178975850457f60f1e738",
    "J": "d_478f45a9c541cbe679ca55d1cd2b970b",
    "K": "d_5573b0db0575db32190a2ad27919a7aa",
    "L": "d_a2141adf93ec2a3c2ec2837b78d6d46e",
    "M": "d_9af9317c646a1c881bb5591c91817cc6",
    "N": "d_67e99e6eabc4aad9b5d48663b579746a",
    "O": "d_5c4ef48b025fdfbc80056401f06e3df9",
    "P": "d_181005ca270b45408b4cdfc954980ca2",
    "Q": "d_4130f1d9d365d9f1633536e959f62bb7",
    "R": "d_2b8c54b2a490d2fa36b925289e5d9572",
    "S": "d_df7d2d661c0c11a7c367c9ee4bf896c1",
    "T": "d_72f37e5c5d192951ddc5513c2b134482",
    "U": "d_0cc5f52a1f298b916f317800251057f3",
    "V": "d_e97e8e7fc55b85a38babf66b73",
    "W": "d_af2042c77ffaf0db5d75561ce9ef5688",
    "X": "d_1cd970d8351b42be4a308d628a6dd9d3",
    "Y": "d_31af23fdb79119ed185c256f03cb5773",
    "Z": "d_4e3db8955fdcda6f9944097bef3d2724",
    "Others": "d_300ddc8da4e8f7bdc1bfc62d0d99e2e7",
}

_REG_SSL_CTX = None


def _regional_ssl_context():
    """SSL context for the three regional registry APIs.

    data.cr.gov.hk's chain does not verify against the default CA bundle on
    this machine; loading the system certificate store fixes it (verified with
    real calls). Zefix and data.gov.sg also verify fine against it.
    """
    global _REG_SSL_CTX
    if _REG_SSL_CTX is None:
        ctx = ssl.create_default_context()
        try:
            ctx.load_default_certs()
        except Exception:  # noqa: BLE001 - fall back to the plain default store
            pass
        _REG_SSL_CTX = ctx
    return _REG_SSL_CTX


# ------------------------------------------------------------------- Zefix (CH)

def _uid_norm(uid):
    """Normalise a Swiss UID to the CHEXXXXXXXXX form (no separators)."""
    digits = re.sub(r"\D", "", uid or "")
    return "CHE" + digits if digits else ""


def _zefix_search(term):
    """One keyless Zefix firm search. Returns (firms_list, error_or_None).

    The keyless search accepts a company name or a UID as the search term.
    A 404 is a genuine 'no result' answer from the API, not a fault.
    """
    data, err = _request_json(_ZEFIX_SEARCH, method="POST", body={"name": term},
                              ssl_context=_regional_ssl_context())
    if err == "not_found":
        return [], None
    if err:
        return None, err
    return (data or {}).get("list") or [], None


def _zefix_firm_finding(term, firm):
    name = firm.get("name") or term
    uid = firm.get("uidFormatted") or firm.get("uid") or ""
    status = (firm.get("status") or "").strip()
    seat = (firm.get("legalSeat") or "").strip()
    detail = f"'{term}' resolves in Zefix (Swiss commercial register) to '{name}'"
    if uid:
        detail += f" (UID {uid})"
    if seat:
        detail += f", seat: {seat}"
    detail += "."
    if status:
        detail += f" Register status: {status}."
    if status.upper() == "EXISTIEREND":
        return Finding(_ZEFIX_CHECK, "pass", detail)
    return Finding(_ZEFIX_CHECK, "warn",
                   detail + " The entity is not marked EXISTIEREND (active) in the "
                   "register; check why before relying on it.")


def _zefix_name_search(comp):
    """Search Zefix by company name. Tries the name as written, then with a
    trailing legal-form suffix stripped: Zefix matches the registered name and
    'Nestle SA' does not match 'Nestlé S.A.' (verified)."""
    candidates = [comp]
    stripped = _ZEFIX_LEGAL_SUFFIX_RE.sub("", comp).strip().rstrip(",.")
    if stripped and stripped.lower() != comp.lower() and len(stripped) >= 3:
        candidates.append(stripped)
    last_err = None
    for term in candidates:
        firms, err = _zefix_search(term)
        if err:
            last_err = err
            continue
        if firms:
            return [_zefix_firm_finding(comp, firms[0])]
    if last_err:
        return [Finding(_ZEFIX_CHECK, "info",
                        f"Zefix name lookup for '{comp}' unavailable ({last_err}). "
                        "The Swiss commercial register could not be reached.")]
    return [Finding(_ZEFIX_CHECK, "warn",
                    f"No Swiss company matching '{comp}' was found in Zefix, the Swiss "
                    "commercial register. The name may be spelled differently in the "
                    "register, or the entity may not be registered in Switzerland.")]


def zefix_lookup(uids, companies):
    """Switzerland: check a Swiss UID or company name against Zefix, the index
    of the 26 cantonal commercial registers. A UID is verified by searching for
    it and confirming the returned uid field matches exactly. A 404 from Zefix
    is a real 'does not resolve' answer, never a fabricated hit."""
    findings = []
    uids = [u for u in (uids or []) if u][:2]
    companies = (companies or [])[:2]
    if not uids and not companies:
        return [Finding(
            _ZEFIX_CHECK, "info",
            "Zefix lookup skipped: no Swiss UID (CHE-xxx.xxx.xxx) or company name was "
            "extracted from the document text. This check was skipped, not passed.")]

    matched_uid = False
    for uid in uids:
        firms, err = _zefix_search(uid)
        if err:
            findings.append(Finding(
                _ZEFIX_CHECK, "info",
                f"Zefix lookup for Swiss UID {uid} unavailable ({err}). The Swiss "
                "commercial register could not be reached."))
            continue
        norm = _uid_norm(uid)
        match = next((f for f in firms if _uid_norm(f.get("uid")) == norm), None)
        if match:
            matched_uid = True
            findings.append(_zefix_firm_finding(uid, match))
        elif firms:
            findings.append(Finding(
                _ZEFIX_CHECK, "warn",
                f"Zefix returned companies for '{uid}' but none carries that exact "
                "UID. The document's Swiss UID may be mistyped."))
        else:
            findings.append(Finding(
                _ZEFIX_CHECK, "fail",
                f"Swiss UID {uid} does not resolve in Zefix, the Swiss commercial "
                "register. The number may be mistyped or the entity may not be "
                "registered in Switzerland."))

    if not matched_uid and companies:
        for comp in companies:
            findings.extend(_zefix_name_search(comp))
    return findings


# ------------------------------------------------- HK Companies Registry (HK)

def _hk_search(endpoint, key1, op, value):
    """One HK Companies Registry open-data query. 'local' covers live local
    companies, 'foreign' registered non-HK companies. Returns (records, err);
    this API answers 400 (not 404) for a missing BRN, a real no-result."""
    qs = urllib.parse.urlencode([("query[0][key1]", key1),
                                 ("query[0][key2]", op),
                                 ("query[0][key3]", value)])
    url = f"{_HK_BASE}/{endpoint}/search?{qs}"
    data, err = _request_json(url, ssl_context=_regional_ssl_context(),
                              not_found_codes=(400, 404))
    if err == "not_found":
        return [], None
    if err:
        return None, err
    return (data if isinstance(data, list) else []), None


def _hk_record_finding(brn, r, endpoint):
    if endpoint == "foreign":
        name = (r.get("Corporate_Name") or r.get("Other_Corporate_Name_s")
                or "unknown name")
        detail = f"BRN {brn} resolves in the HK Companies Registry open data to '{name}'"
        place = r.get("Place_of_Incorporation") or ""
        detail += (f", a registered non-HK company incorporated in {place}" if place
                   else " (a registered non-HK company)")
        ctype = r.get("Company_Type") or ""
        reg_date = r.get("Date_of_Registration") or ""
        if ctype:
            detail += f", company type: {ctype}"
        if reg_date:
            detail += f", registered {reg_date}"
        return Finding(_HK_CHECK, "pass", detail + ".")
    name = (r.get("English_Company_Name") or r.get("Chinese_Company_Name")
            or "unknown name")
    detail = f"BRN {brn} resolves in the HK Companies Registry open data to '{name}'"
    ctype = r.get("Company_Type") or ""
    inc_date = r.get("Date_of_Incorporation") or ""
    if ctype:
        detail += f" ({ctype})"
    if inc_date:
        detail += f", incorporated {inc_date}"
    return Finding(_HK_CHECK, "pass", detail + ".")


def _hk_name_search(comp):
    """Name-search the HK live local register. The open-data name field is
    Comp_name with begins_with, and the match is case-insensitive (verified).
    Only the local register is name-searched; that is stated in the finding."""
    recs, err = _hk_search("local", "Comp_name", "begins_with", comp)
    if err:
        return [Finding(_HK_CHECK, "info",
                        f"HK Companies Registry name lookup for '{comp}' unavailable "
                        f"({err}). The register could not be reached.")]
    if not recs:
        return [Finding(_HK_CHECK, "warn",
                        f"No live HK company found beginning with '{comp}' in the HK "
                        "Companies Registry open data. The company may be registered "
                        "under a different name, or it may be a non-HK company (only "
                        "the live local register was name-searched).")]
    r = recs[0]
    name = r.get("English_Company_Name") or r.get("Chinese_Company_Name") or comp
    brn = r.get("Brn") or ""
    ctype = r.get("Company_Type") or ""
    inc_date = r.get("Date_of_Incorporation") or ""
    detail = f"'{comp}' matches HK company '{name}'"
    if brn:
        detail += f" (BRN {brn})"
    if ctype:
        detail += f", {ctype}"
    if inc_date:
        detail += f", incorporated {inc_date}"
    return [Finding(_HK_CHECK, "pass",
                    detail + " in the HK Companies Registry open data (live local "
                    "companies).")]


def hk_registry_lookup(brns, companies):
    """Hong Kong: check a BRN/UBI or company name against the Companies
    Registry open data, first the live local register, then the register of
    non-HK companies. Updated daily; 400 means the number is not in that
    register, which is a real answer, not a network fault."""
    findings = []
    brns = [b for b in (brns or []) if b][:2]
    companies = (companies or [])[:2]
    if not brns and not companies:
        return [Finding(
            _HK_CHECK, "info",
            "HK Companies Registry lookup skipped: no BRN/UBI or company name was "
            "extracted from the document text. This check was skipped, not passed.")]

    for brn in brns:
        resolved = False
        for endpoint in ("local", "foreign"):
            recs, err = _hk_search(endpoint, "Brn", "equal", brn)
            if err:
                findings.append(Finding(
                    _HK_CHECK, "info",
                    f"HK Companies Registry lookup for BRN {brn} unavailable ({err}). "
                    "The register could not be reached."))
                resolved = True
                break
            if recs:
                findings.append(_hk_record_finding(brn, recs[0], endpoint))
                resolved = True
                break
        if not resolved:
            findings.append(Finding(
                _HK_CHECK, "fail",
                f"BRN {brn} does not resolve in the HK Companies Registry open data, "
                "neither as a live local company nor as a registered non-HK company. "
                "The number may be mistyped; the open data is updated daily."))

    if not brns and companies:
        for comp in companies:
            findings.extend(_hk_name_search(comp))
    return findings


# ------------------------------------------------------- ACRA via data.gov.sg

def _sg_throttle():
    """Keep data.gov.sg datastore calls under the ~4-per-10s keyless limit."""
    global _sg_last_call
    wait = _SG_MIN_INTERVAL - (time.time() - _sg_last_call)
    if wait > 0:
        time.sleep(wait)
    _sg_last_call = time.time()


def _sg_dataset_letter(name):
    """The ACRA child dataset follows the FIRST LETTER OF THE ENTITY NAME
    (verified by scanning all 27 datasets); names not starting with a letter
    live in 'Others'."""
    name = (name or "").strip()
    if name and "A" <= name[0].upper() <= "Z":
        return name[0].upper()
    return "Others"


def _sg_datastore_search(resource_id, filters=None, q=None, tries=4, timeout=40):
    """One throttled data.gov.sg datastore_search call. Returns
    (records_list, total, error_or_None); waits out the 429 rate limit."""
    params = {"resource_id": resource_id, "limit": 5}
    if filters is not None:
        params["filters"] = json.dumps(filters)
    if q is not None:
        params["q"] = q
    url = _SG_API + "?" + urllib.parse.urlencode(params)
    last_err = None
    for attempt in range(tries):
        _sg_throttle()
        try:
            req = urllib.request.Request(url, headers=_UA)
            with urllib.request.urlopen(req, timeout=timeout,
                                        context=_regional_ssl_context()) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
            res = data.get("result") or {}
            return res.get("records") or [], res.get("total"), None
        except urllib.error.HTTPError as exc:
            last_err = f"HTTP {exc.code}"
            if exc.code == 429:
                time.sleep(10)
                continue
        except OSError as exc:
            last_err = f"{type(exc).__name__}: {exc}"
        time.sleep(1.5 * (attempt + 1))
    return None, None, last_err


def _sg_entity_finding(uen, r):
    name = r.get("entity_name") or "unknown entity"
    status = (r.get("entity_status_description") or "").strip()
    reg_date = r.get("registration_incorporation_date") or ""
    detail = f"UEN {uen} resolves in the ACRA open data on data.gov.sg to '{name}'"
    if status:
        detail += f" (status: {status})"
    if reg_date:
        detail += f", registered {reg_date}"
    detail += "."
    su = status.upper()
    if "LIVE" in su or su == "REGISTERED":
        return Finding(_SG_CHECK, "pass", detail)
    return Finding(_SG_CHECK, "warn",
                   detail + " The entity resolves but its ACRA status is not 'Live "
                   "Company'; check why before relying on it.")


def acra_lookup(uens, companies):
    """Singapore: check a UEN or entity name against ACRA corporate entity
    information published on data.gov.sg. The open data is a monthly snapshot,
    not real-time, so a miss is reported with that caveat rather than as proof
    of absence. Only exact-match filters and full-text queries work (verified);
    'like' and wildcard filters return zero rows."""
    findings = []
    uens = [u for u in (uens or []) if u][:2]
    companies = (companies or [])[:2]
    if not uens and not companies:
        return [Finding(
            _SG_CHECK, "info",
            "ACRA lookup skipped: no UEN or company name was extracted from the "
            "document text. This check was skipped, not passed.")]

    if uens:
        if companies and companies[0].strip():
            # The company name on the document picks the dataset (split by the
            # first letter of the entity name), so this is normally one call.
            letter = _sg_dataset_letter(companies[0])
            rid = _SG_DATASETS.get(letter, _SG_DATASETS["Others"])
            for uen in uens:
                recs, _total, err = _sg_datastore_search(rid, filters={"uen": uen})
                if err:
                    findings.append(Finding(
                        _SG_CHECK, "info",
                        f"ACRA lookup for UEN {uen} unavailable ({err}). The "
                        "data.gov.sg ACRA open data could not be reached."))
                elif recs:
                    findings.append(_sg_entity_finding(uen, recs[0]))
                else:
                    findings.append(Finding(
                        _SG_CHECK, "warn",
                        f"UEN {uen} does not resolve in the ACRA open data on "
                        f"data.gov.sg (searched the entity-name dataset for "
                        f"'{letter}'). The open data is a monthly snapshot, so a very "
                        "recent registration may be missing, or the UEN may be "
                        "mistyped."))
        else:
            # No company name to pick the dataset, so scan every ACRA child
            # dataset for the UEN with early exit (throttled, ~2.6s apart).
            for uen in uens:
                hit, err, scanned = None, None, 0
                for letter in sorted(_SG_DATASETS):
                    recs, _total, e = _sg_datastore_search(
                        _SG_DATASETS[letter], filters={"uen": uen})
                    scanned += 1
                    if e:
                        err = e
                        continue
                    if recs:
                        hit = recs[0]
                        break
                if err and not hit:
                    findings.append(Finding(
                        _SG_CHECK, "info",
                        f"ACRA lookup for UEN {uen} unavailable ({err}) after "
                        f"{scanned} dataset queries. The data.gov.sg ACRA open data "
                        "could not be reached."))
                elif hit:
                    findings.append(_sg_entity_finding(uen, hit))
                else:
                    findings.append(Finding(
                        _SG_CHECK, "warn",
                        f"UEN {uen} does not resolve in any of the ACRA open-data "
                        "datasets on data.gov.sg. The open data is a monthly "
                        "snapshot, so a very recent registration may be missing, or "
                        "the UEN may be mistyped."))

    if not uens and companies:
        for comp in companies:
            findings.extend(_sg_name_search(comp))
    return findings


def _sg_name_search(comp):
    """Search the ACRA open data by entity name. The exact-match filter is
    case-sensitive (verified), so the name is uppercased and matched exactly;
    a full-text query in the same dataset is the fallback before giving up."""
    rid = _SG_DATASETS.get(_sg_dataset_letter(comp), _SG_DATASETS["Others"])
    exact = " ".join((comp or "").split()).upper()
    recs, _total, err = _sg_datastore_search(rid, filters={"entity_name": exact})
    if err is None and recs:
        return [_sg_entity_finding(recs[0].get("uen") or comp, recs[0])]
    if err is None:
        recs2, _t2, err2 = _sg_datastore_search(rid, q=comp)
        if err2 is None and recs2:
            return [_sg_entity_finding(recs2[0].get("uen") or comp, recs2[0])]
        err = err or err2
    if err:
        return [Finding(_SG_CHECK, "info",
                        f"ACRA name lookup for '{comp}' unavailable ({err}). The "
                        "data.gov.sg ACRA open data could not be reached.")]
    return [Finding(_SG_CHECK, "warn",
                    f"No entity with the exact name '{comp}' was found in the ACRA "
                    "open data on data.gov.sg. The open-data name filter is exact, so "
                    "a punctuation or abbreviation difference will not match, and the "
                    "snapshot is monthly (a very recent registration may be missing).")]


# ------------------------------------------------------------------ entry

def run_online_checks(leis, vats, companies, people, jurisdiction=None, region_ids=None):
    """Run every available online check over the extracted candidates.
    Caps each list so a noisy OCR pass can't fire dozens of requests.

    Region aware: GLEIF LEI and OFAC sanctions are global and always run.
    Companies House is the UK register, so it only runs when the document's
    jurisdiction is the UK, or when the jurisdiction could not be determined
    (then the finding says the jurisdiction was not determined and the UK
    register ran as a default). For a clearly non-UK document Companies
    House is skipped with an honest finding, never presented as a pass.
    When the jurisdiction is Switzerland, Hong Kong or Singapore, the matching
    regional register (Zefix, HK Companies Registry open data, ACRA via
    data.gov.sg) runs against that document's identifiers or company name.
    """
    findings = []
    for lei in leis[:3]:
        findings.extend(lei_lookup(lei))
    for cc, vat in vats[:3]:
        findings.extend(vies_validate(cc, vat))

    jur_code = (jurisdiction or {}).get("code")
    region_ids = region_ids or {}

    # The document's own regional company register, when the tool has one
    # wired for the detected jurisdiction. GLEIF and OFAC above stay global.
    if jur_code == "CH":
        findings.extend(zefix_lookup(region_ids.get("uids"), companies))
    elif jur_code == "HK":
        findings.extend(hk_registry_lookup(region_ids.get("brns"), companies))
    elif jur_code == "SG":
        findings.extend(acra_lookup(region_ids.get("uens"), companies))

    if jur_code and jur_code != "GB":
        jur_name = jurisdiction.get("name") or jur_code
        if jur_code in ("CH", "HK", "SG"):
            regional = {"CH": _ZEFIX_CHECK, "HK": _HK_CHECK, "SG": _SG_CHECK}[jur_code]
            tail = (f"This check was skipped, not passed. The matching regional "
                    f"register for this document is {regional}; see its findings "
                    "for the outcome.")
        else:
            tail = ("This check was skipped, not passed, and no other regional "
                    "company registry is wired into this tool yet.")
        findings.append(Finding(
            "Companies House", "info",
            f"Companies House (UK register) not run: the document appears to be a "
            f"{jur_name} record, the UK register is the wrong authority for it. "
            + tail))
    else:
        # jur_code is None (not determined) or 'GB': the UK register is the
        # right authority, or an honest default. When it is a default, every
        # Companies House finding must say so.
        note = ""
        if not jur_code:
            note = (" The document's jurisdiction could not be determined from its "
                    "text, so the UK register was queried as a default; if the "
                    "document is not UK-issued, this result does not apply to it.")
        for comp in companies[:3]:
            for f in companies_house_search(comp):
                findings.append(Finding(f.check, f.status, f.detail + note))

    for person in people[:6]:
        findings.extend(sanctions_screen([person]))

    # OpenSanctions PEP + sanctions cross-check runs globally, beside OFAC.
    findings.extend(opensanctions_screen(people, companies))

    # Adverse media: public news mentions of each principal, keyless.
    findings.extend(adverse_media_screen(people))
    return findings