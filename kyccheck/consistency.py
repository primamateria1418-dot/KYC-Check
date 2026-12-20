"""Cross-file consistency: names and dates must agree across a document set.

When Luke drops several files for one KYC submission (ID front and back, a
statement plus an ID, etc.) these checks compare what the documents claim.
"""
import difflib
import re

from .intake import Finding

# A label that introduces a person's name (not a company name). A bracketed
# qualifier such as [SIGNATORY] may sit between the label and the name, which
# is how these forms are usually laid out.
_PERSON_LABEL_RE = re.compile(
    r"\b(?:(?:client|full|real|natural)\s+name"
    r"|name\s+of\s+(?:the\s+)?(?:client|signatory|director|individual|holder|person"
    r"|applicant|beneficiary|authorised|authorized|deponent|claimant|account)"
    r"|signator(?:y|ies)|directors?|beneficial\s+owners?|proprietors?"
    r"|account\s+holders?|authoris(?:ed|ed)\s+(?:representative|signatory|person|signer|party|applicant)"
    r"|authorized\s+(?:representative|signatory|person|signer|party|applicant)"
    r"|individual|applicants?|beneficiaries?|officers?|company\s+secretary"
    r"|managing\s+director|shareholders?|deponents?|claimants?|principals?|customers?)\b"
    r"(?:\s*\[[^\]]*\]|\s*\([^)]*\))*"
    r"\s*[:\-]?\s*",
    re.IGNORECASE)

# A name label sitting alone on its line, with the value on the next line.
_PERSON_LABEL_LINE_RE = re.compile(
    r"^(?:client\s+name|full\s+name|name|signator(?:y|ies)|directors?"
    r"|beneficial\s+owners?|account\s+holders?|proprietors?|officers?"
    r"|authoris(?:ed|ed)\s+representative|authorized\s+representative"
    r"|individual|applicants?|holders?|customers?|principals?|company\s+secretary"
    r"|managing\s+director|shareholders?|deponents?|claimants?)\s*:?\s*$",
    re.IGNORECASE)

# Legal-form and entity words mark a company, never a natural person.
_LEGAL_SUFFIX_RE = re.compile(
    r"\b(?:LIMITED|LTD|LLC|L\d+C|INC|CORPORATION|CORP|PLC|GMBH|AG|SA|SARL|SRL"
    r"|BV|NV|PTY|PTE|LIMITADA|LLP|LP|COMPANY|CO|HOLDINGS?|GROUP|VENTURES?"
    r"|INVESTMENTS?|ENTERPRISES?|TRADING|COMMODITIES|FINANCIAL|CAPITAL"
    r"|PARTNERS?|INDUSTRIES|SERVICES|INTERNATIONAL|GLOBAL|TRUST|FUND)\b",
    re.IGNORECASE)

_UPPER_NAME_RE = re.compile(r"^[A-Z][A-Z'\-.\s]{3,60}$")

# Section headings, generic field labels, entity words and place words. An
# all-caps line containing any of these is a heading or an entity, not a
# personal name, so it is never sent to a sanctions screen as if it were a
# person. This is what stopped "CLIENT INFORMATION" and "EMAIL" being screened.
_HEADING_WORDS = {
    "INFORMATION", "DETAILS", "ADDRESS", "EMAIL", "E-MAIL", "NAME", "BUSINESS",
    "CLIENT", "CORPORATE", "HOME", "COMPANY", "CONTACT", "PERSONAL", "PROFILE",
    "SHEET", "FORM", "DOCUMENT", "CERTIFICATE", "STATEMENT", "DECLARATION",
    "ADVISOR", "ADVOCATE", "LEGAL", "BANK", "ACCOUNT", "NUMBER", "NO", "DATE",
    "SIGNATURE", "SIGNATORY", "NATURE", "LINE", "OFFICE", "SERVICES", "TYPE",
    "CATEGORY", "DESCRIPTION", "ETC", "ESTATE", "PORT", "GROUP", "INVESTMENT",
    "INVESTMENTS", "PARTNERS", "PARTNER", "HOLDINGS", "HOLDING", "CAPITAL",
    "VENTURES", "ENTERPRISES", "TRADING", "FINANCIAL", "COMMODITIES",
    "INTERNATIONAL", "GENERAL", "GLOBAL", "UNITED", "NATIONAL", "REPUBLIC",
    "FEDERAL", "DIRECTORATE", "AGENCY", "AUTHORITY", "MINISTRY", "DEPARTMENT",
    "DIVISION", "BRANCH", "REGION", "PROVINCE", "CITY", "TOWN", "VILLAGE",
    "STREET", "ROAD", "AVENUE", "BOULEVARD", "LANE", "DRIVE", "COURT", "PLACE",
    "SQUARE", "GARDENS", "PARK", "INDUSTRY", "COMMERCE", "TRADE", "PROJECT",
    "PROGRAM", "PROGRAMME", "CENTRE", "CENTER", "ASSOCIATION", "SOCIETY",
    "FOUNDATION", "COMMITTEE", "COUNCIL", "CHAMBER", "INSTITUTE", "ACADEMY",
    "SCHOOL", "COLLEGE", "UNIVERSITY", "HOSPITAL", "CLINIC", "RESERVED",
    "REPRESENTATIVE", "AUTHORISED", "AUTHORIZED", "PRIMARY", "SECONDARY",
    "ADDITIONAL", "OTHER", "MAIN", "TOTAL", "SUMMARY", "TRUST", "FUND",
    "PASSPORT", "IDENTITY", "CARD", "NATIONALITY", "COUNTRY", "ISSUE",
    "EXPIRY", "EXPIRES", "BIRTH", "GENDER", "SEX", "OCCUPATION", "STATUS",
}


def _clean_person_name(value):
    """Drop bracketed qualifications such as [PHD] or (PhD) and tidy spacing."""
    value = re.sub(r"\[[^\]]*\]|\([^)]*\)", " ", value)
    value = re.sub(r"\s+", " ", value).strip(" .-,:")
    return value


def _looks_like_company(value):
    return bool(_LEGAL_SUFFIX_RE.search(value))


def _looks_like_person_name(text):
    """A personal name: two to six tokens, each letters or an initial like
    'T.', and none of them a heading, entity or place word."""
    words = text.strip().split()
    if len(words) < 2 or len(words) > 6:
        return False
    for w in words:
        if not re.fullmatch(r"[A-Za-z]+(?:['\-][A-Za-z]+)*\.?", w):
            return False
        if w.strip(".").upper() in _HEADING_WORDS:
            return False
    return True


# A line that is a person-name field label, including the multilingual passport
# forms this tool meets in scanned IDs ("Surname/Nom/Apellidos",
# "Given names/Prenoma/Nombres", "Name(s) of Account Signatory"). Lines that are
# clearly a different field (number, country, type, date, ...) are excluded.
_FIELD_LABEL_RE = re.compile(
    r"\b(?:name|signator(?:y|ies)|surname|given\s+names?|family\s+name"
    r"|first\s*name|last\s*name|middle\s+name)\b", re.IGNORECASE)
_NON_NAME_FIELD_RE = re.compile(
    r"\b(?:number|no|country|type|date|expiry|expires|expiration|birth"
    r"|sex|gender|nationality|authority|code|issuing|issue|place|business"
    r"|activity|address|email|phone|tel|fax)\b", re.IGNORECASE)


def _looks_like_field_label(line):
    return bool(_FIELD_LABEL_RE.search(line)) and not _NON_NAME_FIELD_RE.search(line)


def extract_names(lines):
    """Pull candidate PERSON names out of OCR text lines.

    Company names and section headings are deliberately left out: they are not
    the natural-person principals a sanctions screen should run against. A
    labeled field such as 'CLIENT NAME [SIGNATORY] PRINCE EMMANUEL T. MACPEPPLE
    [PHD]' is read even when the name carries an initial with a full stop, a
    title or a bracketed qualification, which the old extractor rejected.
    """
    names = []
    lines = lines or []
    for i, ln in enumerate(lines):
        stripped = ln.strip()
        if not stripped:
            continue
        # Label on one line, value on the next: how OCR usually returns forms.
        # Also accepts multilingual passport field labels such as
        # "Surname/Nom/Apellidos" and "Name(s) of Account Signatory".
        if (_PERSON_LABEL_LINE_RE.match(stripped) or _looks_like_field_label(stripped)) and i + 1 < len(lines):
            nxt = _clean_person_name(lines[i + 1].strip())
            if nxt and _looks_like_person_name(nxt) and not _looks_like_company(nxt):
                names.append(nxt)
                continue
        # Label and name on the same line, possibly with a bracketed qualifier.
        m = _PERSON_LABEL_RE.search(stripped)
        if m:
            candidate = _clean_person_name(stripped[m.end():])
            if candidate and _looks_like_person_name(candidate) and not _looks_like_company(candidate):
                names.append(candidate)
                continue
        # Fallback: an unlabelled all-caps line that reads like a personal name.
        if _UPPER_NAME_RE.match(stripped):
            candidate = _clean_person_name(stripped)
            if candidate and _looks_like_person_name(candidate) and not _looks_like_company(candidate):
                names.append(candidate)
    # Deduplicate while keeping order.
    seen = set()
    out = []
    for n in names:
        key = n.upper()
        if key not in seen:
            seen.add(key)
            out.append(n)
    return out


def _names_match(a, b):
    """True when one name is contained in the other as whole tokens, or the
    fuzzy ratio is high. 'SULLIVAN' matches 'LUKE SULLIVAN'."""
    ratio = difflib.SequenceMatcher(None, a.lower(), b.lower()).ratio()
    if ratio >= 0.82:
        return True
    ta = [t for t in re.split(r"[\s]+", a.strip()) if t]
    tb = [t for t in re.split(r"[\s]+", b.strip()) if t]
    short, long_ = (ta, tb) if len(ta) <= len(tb) else (tb, ta)
    if len(short) >= 1 and all(t in long_ for t in short):
        return True
    return False


def compare_across_files(per_file_names):
    """per_file_names: list of (file_name, [names]). Returns findings."""
    findings = []
    entries = [(fn, ns) for fn, ns in per_file_names if ns]
    if len(entries) < 2:
        if entries:
            findings.append(Finding(
                "Cross-file consistency", "info",
                "Only one file carries readable names, nothing to compare yet."))
        return findings

    any_mismatch = False
    for i in range(len(entries)):
        for j in range(i + 1, len(entries)):
            (fn_a, names_a), (fn_b, names_b) = entries[i], entries[j]
            matched = False
            pair = ("", "")
            best = 0.0
            for a in names_a:
                for b in names_b:
                    ratio = difflib.SequenceMatcher(None, a.lower(), b.lower()).ratio()
                    if ratio > best:
                        best = ratio
                        pair = (a, b)
                    if _names_match(a, b):
                        matched = True
            if matched:
                findings.append(Finding(
                    "Cross-file consistency", "pass",
                    f"Names in {fn_a} and {fn_b} match "
                    f"(closest: '{pair[0]}' vs '{pair[1]}')."))
            else:
                any_mismatch = True
                findings.append(Finding(
                    "Cross-file consistency", "warn",
                    f"No name in {fn_a} closely matches any name in {fn_b}. "
                    "Either OCR misread something or these files belong to different people."))
    if not any_mismatch and len(entries) >= 2:
        findings.append(Finding(
            "Cross-file consistency", "pass",
            "All files in this case carry a consistent set of names."))
    return findings