"""Jurisdiction (region) detection from document text, plus region-aware
identifier validation.

The old pipeline ran the UK Companies House register against every extracted
company name, including on a UAE trade licence certificate, which is the wrong
authority. detect_jurisdiction scans the combined extracted text for strong,
specific regional signals and returns the best match with the signals that
fired, or None when the evidence is genuinely ambiguous.

Rule: a bare 'LLC' or 'L.L.C' is never enough on its own (it is used in many
countries); it only counts when a corroborating regional signal fires too.

No em dashes in any user-facing string.
"""
import re
from datetime import datetime, timezone

from .intake import Finding

# UAE strong signals. Each entry: (compiled regex, human label).
_AE_SIGNALS = [
    (re.compile(r"emirates\s*id", re.IGNORECASE),
     "'Emirates ID' reference"),
    (re.compile(r"emirati|dirham", re.IGNORECASE),
     "'Emirati' / 'Dirham' currency wording"),
    (re.compile(r"united\s+arab\s+emirates|\bUAE\b", re.IGNORECASE),
     "'United Arab Emirates' / 'UAE' wording"),
    (re.compile(r"\bdubai\b|\babu\s+dhabi\b|\bsharjah\b|\bajman\b|\bfujairah\b|"
                r"\brasp?alkhaimah\b|\bras\s+al\s+khaimah\b|\bumm\s+al\s+quwain\b",
                re.IGNORECASE),
     "UAE emirate name (Dubai, Abu Dhabi, Sharjah, ...)"),
    (re.compile(r"unified\s+registration\s+no", re.IGNORECASE),
     "'Unified Registration No.' field"),
    (re.compile(r"economic\s+licen[cs]e", re.IGNORECASE),
     "'Economic Licence' field (UAE National Economic Register wording)"),
    (re.compile(r"customs\s+registration", re.IGNORECASE),
     "'Customs Registration No.' field"),
    (re.compile(r"trade\s+name", re.IGNORECASE),
     "'Trade Name' field (UAE company certificate wording)"),
    (re.compile(r"licen[cs]e\s+type", re.IGNORECASE),
     "'Licence Type' field"),
    (re.compile(r"[\u0600-\u06ff]"),
     "Arabic-script text present"),
]

# UAE corroborating signals: these alone are not enough, they only count
# when at least one strong signal above also fired.
_AE_CORROBORATING = [
    (re.compile(r"\bl\.?\s?l\.?\s?c\b|\bs\.?\s?p\.?\s?c\.?\b", re.IGNORECASE),
     "L.L.C / S.P.C company suffixes"),
]

# UK signals.
_GB_SIGNALS = [
    (re.compile(r"companies\s+house", re.IGNORECASE),
     "'Companies House' reference"),
    (re.compile(r"\bengland\b|\bwales\b|\bnorthern\s+ireland\b|\bscotland\b",
                re.IGNORECASE),
     "UK nation name (England, Wales, Scotland, ...)"),
    (re.compile(r"united\s+kingdom|\bUK\b", re.IGNORECASE),
     "'United Kingdom' / 'UK' wording"),
    (re.compile(r"\b(?:[A-Z]{1,2}\d[A-Z\d]?\s*\d[A-Z]{2})\b"),
     "UK postcode shape"),
    (re.compile(r"\bgb\d{9,12}\b|\b\d{9}\s*vat\b", re.IGNORECASE),
     "GB VAT number shape"),
    (re.compile(r"\bh\.?m\.?r\.?c\.?\b|royal\s+mail\s+courier|\bhmrc\b",
                re.IGNORECASE),
     "HMRC reference"),
]

_GB_CORROBORATING = [
    (re.compile(r"\bltd\b|\bllp\b|\bplc\b|\blimited\b|\binc\b|\bcorp(?:oration)?\b",
                re.IGNORECASE),
     "UK company suffix (Ltd, LLP, PLC)"),
]

# USA signals.
_US_SIGNALS = [
    (re.compile(r"\bdelaware\b", re.IGNORECASE), "'Delaware' incorporation wording"),
    (re.compile(r"internal\s+revenue\s+service|\bIRS\b|\bEIN\b", re.IGNORECASE),
     "US tax authority reference"),
    (re.compile(r"united\s+states|\bUSA\b|\bU\.S\.A\.", re.IGNORECASE),
     "'United States' wording"),
    (re.compile(r"\b(?:alabama|alaska|arizona|arkansas|california|colorado|"
                r"connecticut|florida|georgia|hawaii|idaho|indiana|iowa|kansas|"
                r"kentucky|louisiana|maine|maryland|massachusetts|michigan|"
                r"minnesota|mississippi|missouri|montana|nebraska|nevada|"
                r"new\s+hampshire|new\s+jersey|new\s+mexico|new\s+york|"
                r"north\s+carolina|north\s+dakota|ohio|oklahoma|oregon|"
                r"pennsylvania|rhode\s+island|south\s+carolina|south\s+dakota|"
                r"tennessee|texas|utah|vermont|virginia|washington|"
                r"west\s+virginia|wisconsin|wyoming)\b", re.IGNORECASE),
     "US state name"),
]

_US_CORROBORATING = [
    (re.compile(r"\bllc\b|\binc\b|\bincorporated\b|\bcorp(?:oration)?\b|\bco\.\s*,?\s*ltd\b",
                re.IGNORECASE),
     "US company suffix (LLC, Inc)"),
]

# Switzerland signals. The UID (CHE-xxx.xxx.xxx) is the strongest specific
# signal; a bare AG / GmbH / SA suffix is corroborating only and never decides.
_CH_SIGNALS = [
    (re.compile(r"\bCHE[-\s]?\d{3}\.?\d{3}\.?\d{3}\b", re.IGNORECASE),
     "Swiss UID (CHE-xxx.xxx.xxx) format"),
    (re.compile(r"\bzefix\b|\bshab\b|\bsogc\b|\bhandelsregister\b", re.IGNORECASE),
     "'Zefix' / 'SHAB' / 'SOGC' / 'Handelsregister' reference"),
    (re.compile(r"\bschweiz\b|\bsuisse\b|\bsvizzera\b|\bswitzerland\b|\bhelvet",
                re.IGNORECASE),
     "'Switzerland' wording (Schweiz / Suisse / Svizzera)"),
    (re.compile(r"\bchf\b|swiss\s+franc", re.IGNORECASE),
     "CHF / Swiss franc currency wording"),
    (re.compile(r"\b(?:zurich|zürich|bern|basel|bale|geneva|genève|lausanne|"
                r"winterthur|lucerne|luzern|ticino|lugano|bellinzona|chur|glarus|"
                r"appenzell|schwyz|obwalden|nidwalden|uri|valais|wallis|vaud|"
                r"fribourg|freiburg|neuchatel|neuchâtel|solothurn|aargau|zug|"
                r"schaffhausen|thurgau|jura|st\.?\s*gallen|sankt\s*gallen)\b",
                re.IGNORECASE),
     "Swiss canton or city name (Zurich, Geneva, Basel, ...)"),
    (re.compile(r"\bcompany\s+register\b|\bcommercial\s+register\b|"
                r"\bregistre\s+du\s+commerce\b|\bregistro\s+commerciale\b",
                re.IGNORECASE),
     "'company register' / 'commercial register' wording"),
]

_CH_CORROBORATING = [
    (re.compile(r"\bag\b|\bgmbh\b|\bs\.?\s?c\.?\s?a\.?\b|\bsàrl\b|\bsarl\b|"
                r"\bs\.?\s?a\.?\b", re.IGNORECASE),
     "Swiss company suffix (AG, GmbH, SA, Sàrl, SCA)"),
]

# Hong Kong signals. 'Companies Registry', 'ICRIS', a BRN/UBI field, HK$ and
# the 8-digit-with-branch BRN shape are specific; a bare 'Limited' suffix or
# CJK text is corroborating only (HK documents often mix English and Chinese).
_HK_SIGNALS = [
    (re.compile(r"\bcompan(?:y|ies)\s+registry\b", re.IGNORECASE),
     "'Companies Registry' reference (HK register)"),
    (re.compile(r"\bhong\s+kong\b|\bHK\b|\bhksar\b", re.IGNORECASE),
     "'Hong Kong' / 'HK' wording"),
    (re.compile(r"\bicris\b", re.IGNORECASE),
     "'ICRIS' reference (HK company search)"),
    (re.compile(r"\bbusiness\s+registration\s+(?:number|no)\b|\bbrn\b|\bubi\b|"
                r"unique\s+business\s+identifier", re.IGNORECASE),
     "'Business Registration Number' / 'BRN' / 'UBI' field"),
    (re.compile(r"\bhk\$|\bhkd\b|hong\s+kong\s+dollars?", re.IGNORECASE),
     "HK$ / HKD currency wording"),
    (re.compile(r"\b\d{8}-\d{3}\b"),
     "HK BRN shape (8 digits with branch suffix, e.g. 12345678-000)"),
]

_HK_CORROBORATING = [
    (re.compile(r"\blimited\b|\bllp\b", re.IGNORECASE),
     "HK company suffix (Limited, LLP)"),
    (re.compile(r"\b\d{8}\b"),
     "8-digit number (possible HK BRN)"),
    (re.compile(r"[\u4e00-\u9fff\u3400-\u4dbf]"),
     "Chinese (CJK) characters present"),
]

# Singapore signals. 'ACRA', 'BizFile', 'Singapore', a UEN field and S$ are
# specific; a UEN-shaped token and a 'Pte. Ltd.' suffix corroborate but never
# decide on their own.
_SG_SIGNALS = [
    (re.compile(r"\bacra\b|accounting\s+and\s+corporate\s+regulatory\s+authority",
                re.IGNORECASE),
     "'ACRA' / Accounting and Corporate Regulatory Authority reference"),
    (re.compile(r"\bbizfile\b", re.IGNORECASE),
     "'BizFile' reference (ACRA portal)"),
    (re.compile(r"\bsingapore\b", re.IGNORECASE),
     "'Singapore' wording"),
    (re.compile(r"\buen\b|unique\s+entity\s+number", re.IGNORECASE),
     "'UEN' / 'Unique Entity Number' field"),
    (re.compile(r"\bs\$|\bsgd\b|singapore\s+dollars?", re.IGNORECASE),
     "S$ / SGD currency wording"),
]

_SG_CORROBORATING = [
    (re.compile(r"\bpte\.?\s*ltd\.?|\bprivate\s+limited\b|\bllp\b|\bpte\b",
                re.IGNORECASE),
     "Singapore company suffix (Pte. Ltd., Private Limited, LLP)"),
    (re.compile(r"\b(?:\d{8,9}[A-Z]|[A-Z]\d{2}[A-Z]{2}\d{4}[A-Z])\b"),
     "UEN-shaped token (9-10 alphanumeric characters)"),
]

# EU member state signals (VIES VAT prefixes and country names).
_EU_VAT_PREFIXES = ("at", "be", "bg", "hr", "cy", "cz", "dk", "ee", "fi", "fr",
                    "de", "gr", "el", "hu", "ie", "it", "lv", "lt", "lu", "mt",
                    "nl", "pl", "pt", "ro", "sk", "si", "es", "se")

_EU_COUNTRY_NAMES = ("austria|belgium|bulgaria|croatia|cyprus|czechia|czech|"
                     "denmark|estonia|finland|france|germany|greece|hungary|"
                     "ireland|italy|latvia|lithuania|luxembourg|malta|"
                     "netherlands|poland|portugal|romania|slovakia|slovenia|"
                     "spain|sweden")

_NAMES = {
    "AE": "United Arab Emirates",
    "GB": "United Kingdom",
    "US": "United States",
    "EU": "European Union",
    "CH": "Switzerland",
    "HK": "Hong Kong",
    "SG": "Singapore",
}


def _scan(text, signals):
    fired = []
    for pattern, label in signals:
        if pattern.search(text):
            fired.append(label)
    return fired


def detect_jurisdiction(text):
    """Detect the document's jurisdiction from its combined extracted text.

    Returns a dict like {'code': 'AE', 'name': 'United Arab Emirates',
    'signals': [...], 'confidence': 'high'|'medium'} or None when the text
    carries no strong regional signal. A bare LLC/Ltd suffix never decides
    on its own: it needs a corroborating regional signal.
    """
    if not text or not text.strip():
        return None

    results = {}

    # Corroborating suffixes (L.L.C, Ltd, LLC, Inc) are appended for context
    # but never decide a jurisdiction on their own: they are used worldwide.
    ae_strong = _scan(text, _AE_SIGNALS)
    ae_corr = _scan(text, _AE_CORROBORATING)
    if ae_strong:
        results["AE"] = (ae_strong + ae_corr, "high" if len(ae_strong) >= 3 else "medium")

    gb_strong = _scan(text, _GB_SIGNALS)
    gb_corr = _scan(text, _GB_CORROBORATING)
    if gb_strong:
        results["GB"] = (gb_strong + gb_corr, "high" if len(gb_strong) >= 2 else "medium")

    us_strong = _scan(text, _US_SIGNALS)
    us_corr = _scan(text, _US_CORROBORATING)
    if us_strong:
        results["US"] = (us_strong + us_corr, "high" if len(us_strong) >= 2 else "medium")

    eu_hits = []
    for prefix in _EU_VAT_PREFIXES:
        if re.search(rf"\b{prefix}\d{{8,12}}\b", text, re.IGNORECASE):
            eu_hits.append(f"EU VAT number with country prefix {prefix.upper()}")
            break
    eu_countries = re.findall(rf"\b(?:{_EU_COUNTRY_NAMES})\b", text, re.IGNORECASE)
    if eu_countries:
        eu_hits.append("EU member state name")
    if eu_hits:
        results["EU"] = (eu_hits, "medium")

    # Switzerland, Hong Kong and Singapore follow the same rule: at least one
    # strong specific signal is required; the corroborating suffix lists alone
    # (AG, GmbH, SA, Limited, LLP, Pte. Ltd., a bare 8-digit number, CJK text)
    # never decide a jurisdiction.
    ch_strong = _scan(text, _CH_SIGNALS)
    ch_corr = _scan(text, _CH_CORROBORATING)
    if ch_strong:
        results["CH"] = (ch_strong + ch_corr, "high" if len(ch_strong) >= 2 else "medium")

    hk_strong = _scan(text, _HK_SIGNALS)
    hk_corr = _scan(text, _HK_CORROBORATING)
    if hk_strong:
        results["HK"] = (hk_strong + hk_corr, "high" if len(hk_strong) >= 2 else "medium")

    sg_strong = _scan(text, _SG_SIGNALS)
    sg_corr = _scan(text, _SG_CORROBORATING)
    if sg_strong:
        results["SG"] = (sg_strong + sg_corr, "high" if len(sg_strong) >= 2 else "medium")

    if not results:
        return None

    # Pick the jurisdiction with the most signals; confidence comes from the
    # strength rules above. A tie between a 'high' and a 'medium' candidate is
    # resolved in favour of the stronger one.
    rank = {"low": 0, "medium": 1, "high": 2}
    best_code = max(results, key=lambda c: (rank[results[c][1]], len(results[c][0])))
    signals, confidence = results[best_code]
    # De-duplicate while keeping order.
    seen = set()
    unique = []
    for s in signals:
        if s not in seen:
            seen.add(s)
            unique.append(s)
    return {"code": best_code, "name": _NAMES[best_code], "signals": unique,
            "confidence": confidence}


# ---------------------------------------------------------------------------
# UAE identifier format validation (no live registry lookup exists without a
# key; these are honest format and consistency findings, never fake hits).
# ---------------------------------------------------------------------------

# UAE Unified Registration Number shape: 101-YYYY-NNNNNNNNN (the leading
# '101' segment is the common form seen on Dubai economy licences; we accept
# any 3-digit prefix to stay honest about what we can verify).
_UNIFIED_NUMBER_RE = re.compile(r"\b(\d{3})-(\d{4})-(\d{7,12})\b")
_ECON_LICENCE_RE = re.compile(r"economic\s+licen[cs]e\s*no\.?\s*[:\-]?\s*([A-Z0-9\-]{4,})",
                              re.IGNORECASE)
_REGISTRY_RE = re.compile(r"registry\s*no\.?\s*[:\-]?\s*(\d{4,})", re.IGNORECASE)
_CUSTOMS_RE = re.compile(r"customs\s+registration\s*no\.?\s*[:\-]?\s*(\d{4,})",
                         re.IGNORECASE)
_EID_RE = re.compile(r"emirates\s*id", re.IGNORECASE)
_TRADE_NAME_RE = re.compile(r"trade\s+name\s*[:\-]?\s*(.{3,80})", re.IGNORECASE)


def validate_uae_identifiers(text):
    """Format and consistency checks on UAE identifiers found in the text.

    These are honest format findings. A LIVE UAE trade-licence lookup is NOT
    wired: there is no keyless UAE registry API. Real options are the Dubai
    Pulse DED licence API (free API key and secret at dubaipulse.gov.ae), the
    Dubai DED eServices licence search, or the Ministry of Economy National
    Economic Register. We say that plainly in a finding rather than faking a
    registry hit.
    """
    findings = []
    if not text:
        return findings

    unified = _UNIFIED_NUMBER_RE.search(text)
    if unified:
        prefix, year_part, serial = unified.groups()
        year = int(year_part)
        current_year = datetime.now(timezone.utc).year
        detail = (f"UAE Unified Registration No. {prefix}-{year_part}-{serial} matches the "
                  "expected shape (NNN-YYYY-NNNNNNN).")
        status = "pass"
        if not (2000 <= year <= current_year + 5):
            detail = (f"UAE Unified Registration No. {prefix}-{year_part}-{serial} has the "
                      "right shape but an implausible year segment.")
            status = "warn"
        findings.append(Finding("UAE identifiers", status, detail))
    else:
        findings.append(Finding("UAE identifiers", "info",
                                "No UAE Unified Registration No. (NNN-YYYY-NNNNNNN) was "
                                "found in the extracted text, so its format could not be "
                                "checked. This is not a failure; the number may be on a "
                                "part of the document the text extraction missed."))

    econ = _ECON_LICENCE_RE.search(text)
    if econ:
        findings.append(Finding("UAE identifiers", "pass",
                                f"Economic Licence No. {econ.group(1).strip()} is present "
                                "and has a plausible format for a UAE National Economic "
                                "Register licence number."))
    else:
        findings.append(Finding("UAE identifiers", "info",
                                "No 'Economic Licence No.' field was found in the extracted "
                                "text."))

    registry = _REGISTRY_RE.search(text)
    if registry:
        findings.append(Finding("UAE identifiers", "pass",
                                f"Registry No. {registry.group(1)} is present, consistent "
                                "with a UAE free zone or DED registry number."))

    customs = _CUSTOMS_RE.search(text)
    if customs:
        findings.append(Finding("UAE identifiers", "pass",
                                f"Customs Registration No. {customs.group(1)} is present, "
                                "consistent with a UAE customs registration."))

    if _EID_RE.search(text):
        findings.append(Finding("UAE identifiers", "pass",
                                "An Emirates ID is referenced in the document, consistent "
                                "with a UAE record."))

    # Honest statement about what could NOT be checked.
    findings.append(Finding(
        "UAE registry lookup", "info",
        "A live UAE trade-licence lookup was not run: there is no keyless UAE registry API "
        "to call. Real options to wire later: the Dubai Pulse DED licence API (free API key "
        "and secret at dubaipulse.gov.ae), the Dubai DED eServices licence search, or the "
        "Ministry of Economy National Economic Register. The checks above are format and "
        "consistency findings on the document text, not a registry hit."))
    return findings