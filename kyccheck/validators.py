"""Content validation: IBAN checksums, MRZ check digits, date sanity, arithmetic.

These run on OCR text and embedded PDF text. Everything is best effort; the
goal is catching impossible values, not grading handwriting.
"""
import re
from datetime import date

from .intake import Finding

IBAN_RE = re.compile(r"\b([A-Z]{2}\d{2}[A-Z0-9]{10,30})\b")
DATE_RE = re.compile(
    r"\b(\d{1,2})[/\-.](\d{1,2})[/\-.](\d{4}|\d{2})\b|\b"
    r"(\d{4})[/\-.](\d{1,2})[/\-.](\d{1,2})\b", re.IGNORECASE)
AMOUNT_RE = re.compile(r"(?<![\w.])(\d{1,3}(?:[,\s]\d{3})*(?:\.\d{1,2})?)\s*(?:USD|EUR|GBP|MNT|CNY|\$|\u00a3|\u20ac)?", re.IGNORECASE)

MONTHS = {m.lower(): i + 1 for i, m in enumerate(
    ["January", "February", "March", "April", "May", "June", "July",
     "August", "September", "October", "November", "December"])}


def _iban_ok(iban):
    iban = iban.replace(" ", "").upper()
    if not IBAN_RE.fullmatch(iban):
        return False
    rearranged = iban[4:] + iban[:4]
    numeric = ""
    for ch in rearranged:
        if ch.isdigit():
            numeric += ch
        else:
            numeric += str(ord(ch) - 55)
    try:
        return int(numeric) % 97 == 1
    except ValueError:
        return False


def _mrz_check_digit(chars):
    weights = (7, 3, 1)
    total = 0
    for i, ch in enumerate(chars):
        if ch == "<":
            val = 0
        elif ch.isdigit():
            val = int(ch)
        elif "A" <= ch <= "Z":
            val = ord(ch) - 55
        else:
            return None
        total += val * weights[i % 3]
    return total % 10


def _check_mrz(lines):
    findings = []
    candidates = [ln.strip().upper().replace(" ", "") for ln in lines if ln.strip()]
    # Relaxed MRZ detection: OCR often trims or misreads the angle bracket padding.
    def is_mrz(ln):
        return len(ln) >= 20 and "<" in ln and re.fullmatch(r"[A-Z0-9<]+", ln) is not None
    mrz_lines = [ln for ln in candidates if is_mrz(ln)]
    if not mrz_lines:
        return findings

    personal_number = None
    for i, ln in enumerate(mrz_lines):
        if ln.startswith("P<") and i + 1 < len(mrz_lines):
            second = mrz_lines[i + 1]
            if len(second) < 44 and len(second) >= 28:
                second = second.ljust(44, "<")
            problems = []
            # Personal number check digit at index 9, DOB check at 19, expiry check at 27.
            checks = [(9, second[0:9]), (19, second[13:19]), (27, second[21:27])]
            for pos, payload in checks:
                if pos >= len(second):
                    continue
                expected = second[pos]
                computed = _mrz_check_digit(payload)
                if computed is not None and expected.isdigit() and computed != int(expected):
                    problems.append(f"position {pos}")
            if problems:
                findings.append(Finding(
                    "MRZ check digits", "fail",
                    "Machine readable zone check digits do not match the data "
                    f"({', '.join(problems)}). Typed or regenerated MRZs usually fail here."))
            else:
                findings.append(Finding(
                    "MRZ check digits", "pass",
                    "Machine readable zone check digits are consistent."))
            personal_number = second[0:9].replace("<", "").strip()
            break

    # Visual zone document number must agree with the MRZ personal number.
    if personal_number:
        doc_numbers = set()
        mrz_set = set(mrz_lines)
        for ln in lines:
            up = ln.strip().upper()
            if up in mrz_set or "<" in up:
                continue
            for m in re.finditer(r"\b([A-Z]{2}\d{6,9})\b", up):
                doc_numbers.add(m.group(1))
        if doc_numbers:
            if personal_number in doc_numbers:
                findings.append(Finding(
                    "MRZ vs visual zone", "pass",
                    "The document number in the visual zone matches the MRZ."))
            else:
                findings.append(Finding(
                    "MRZ vs visual zone", "fail",
                    "The document number printed in the visual zone ("
                    + ", ".join(sorted(doc_numbers))
                    + f") does not match the MRZ personal number ({personal_number}). "
                    "One of the two was regenerated or swapped."))
    return findings


def _check_dates(lines):
    findings = []
    bad = []
    future = []
    today = date.today()
    for ln in lines:
        for m in DATE_RE.finditer(ln):
            g = m.groups()
            if g[0]:
                d, mo, y = int(g[0]), int(g[1]), int(g[2])
                # A component above 31 can never be a day, and above 12 never a
                # month. Sort codes and reference numbers trip this otherwise.
                if d > 31 or mo > 31 or (d > 12 and mo > 12):
                    continue
            else:
                y, mo, d = int(g[3]), int(g[4]), int(g[5])
            if y < 100:
                y += 2000 if y < 70 else 1900
            try:
                dt = date(y, mo, d)
            except ValueError:
                bad.append(m.group(0))
                continue
            if dt > today:
                future.append(m.group(0))
    if bad:
        findings.append(Finding(
            "Date sanity", "fail",
            "Impossible calendar dates found: " + ", ".join(sorted(set(bad))[:5]) + "."))
    if future:
        findings.append(Finding(
            "Date sanity", "warn",
            "Dates in the future found: " + ", ".join(sorted(set(future))[:5]) + ". "
            "Check whether these are expiry dates."))
    return findings


def _check_arithmetic(lines):
    """Very conservative: only fires when gross, deductions and net all appear."""
    findings = []
    joined = "\n".join(lines)
    def amounts(keyword):
        for ln in lines:
            if keyword in ln.lower():
                nums = [float(n.replace(",", "")) for n in AMOUNT_RE.findall(ln) if n]
                nums = [n for n in nums if 0 < n < 10_000_000]
                if nums:
                    return max(nums)
        return None
    gross = amounts("gross")
    net = amounts("net")
    deduction = amounts("deduction") or amounts("tax")
    if gross is None or net is None or deduction is None:
        return findings
    expected = gross - deduction
    if abs(expected - net) > max(1.0, gross * 0.01):
        findings.append(Finding(
            "Arithmetic", "fail",
            f"Gross {gross:,.2f} minus deductions {deduction:,.2f} gives "
            f"{expected:,.2f} but the document states net {net:,.2f}."))
    else:
        findings.append(Finding(
            "Arithmetic", "pass",
            "Gross minus deductions matches the stated net figure."))
    return findings


def validate_text(lines):
    """Run every text based validation on a list of OCR or extracted lines."""
    findings = []
    for ln in lines:
        # MRZ lines carry angle bracket padding and are not IBAN carriers.
        if "<" in ln:
            continue
        for m in IBAN_RE.finditer(ln.upper()):
            iban = m.group(1)
            if _iban_ok(iban):
                findings.append(Finding("IBAN", "pass", f"IBAN {iban} passes the mod-97 checksum."))
            else:
                findings.append(Finding(
                    "IBAN", "fail",
                    f"IBAN {iban} fails the mod-97 checksum. Typos and fabricated "
                    "numbers almost always fail here."))
    findings.extend(_check_mrz(lines))
    findings.extend(_check_dates(lines))
    findings.extend(_check_arithmetic(lines))
    # Deduplicate repeated pass messages from repeated IBANs.
    seen = set()
    out = []
    for f in findings:
        key = (f.check, f.status, f.detail[:60])
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out