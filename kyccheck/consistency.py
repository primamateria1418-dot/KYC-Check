"""Cross-file consistency: names and dates must agree across a document set.

When Luke drops several files for one KYC submission (ID front and back, a
statement plus an ID, etc.) these checks compare what the documents claim.
"""
import difflib
import re

from .intake import Finding

NAME_LABEL_RE = re.compile(
    r"(?:full\s*name|name|nom|surname|given\s*names?|account holder|holder"
    r"|director|owners?|signator(?:y|ies)|officers?|proprietors?|members?)"
    r"\s*[:\-]?\s*([A-Za-z][A-Za-z'\-\s]{2,60})",
    re.IGNORECASE)
LABEL_LINE_RE = re.compile(
    r"^(?:full\s*name|name|nom|surname|given\s*names?|account holder|holder"
    r"|director|owners?|signator(?:y|ies)|officers?|proprietors?|members?)\s*:?\s*$",
    re.IGNORECASE)
NAME_WORD_RE = re.compile(r"^[A-Za-z][A-Za-z'\-\s]{2,60}$")
UPPER_NAME_RE = re.compile(r"^[A-Z][A-Z'\-\s]{4,60}$")

NAME_BLOCKLIST = {
    "PASSPORT", "REPUBLIC", "IDENTITY", "CARD", "NATIONAL", "SERVICE", "BANK",
    "LIMITED", "STATEMENT", "TESTLAND", "TESTVILLE", "STREET", "PERIOD",
    "ACCOUNT", "NUMBER", "BALANCE", "OPENING", "CLOSING", "GROSS", "DEDUCTIONS",
    "WITHDRAWALS", "SORT", "CODE", "MONTH", "NO", "THE", "AND", "OF",
}


def _looks_like_name(text):
    words = text.strip().split()
    if len(words) < 1 or len(words) > 4:
        return False
    if not all(w.isalpha() for w in words):
        return False
    return not any(w.upper() in NAME_BLOCKLIST for w in words)


def extract_names(lines):
    """Pull candidate person names out of OCR text lines."""
    names = []
    for i, ln in enumerate(lines):
        # Label on one line, value on the next: how OCR usually returns forms.
        if LABEL_LINE_RE.match(ln.strip()) and i + 1 < len(lines):
            nxt = lines[i + 1].strip()
            if NAME_WORD_RE.match(nxt) and _looks_like_name(nxt):
                names.append(nxt)
                continue
        m = NAME_LABEL_RE.search(ln)
        if m:
            candidate = m.group(1).strip()
            candidate = re.split(r"\d|@", candidate)[0].strip()
            if 3 <= len(candidate) <= 60 and _looks_like_name(candidate):
                names.append(candidate)
                continue
        stripped = ln.strip()
        if UPPER_NAME_RE.match(stripped) and _looks_like_name(stripped):
            names.append(stripped)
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