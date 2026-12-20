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


def _td2_check_digits_ok(td2):
    """True when a 44-character passport MRZ second line carries correct ICAO
    9303 check digits for the document number, date of birth, expiry and
    personal number fields."""
    if len(td2) != 44:
        return False
    for cd_pos, payload in ((9, td2[0:9]), (19, td2[13:19]),
                            (27, td2[21:27]), (42, td2[28:42])):
        computed = _mrz_check_digit(payload)
        cd = td2[cd_pos]
        if computed is None or not cd.isdigit() or computed != int(cd):
            return False
    return True


def _check_mrz(lines):
    findings = []
    candidates = [ln.strip().upper().replace(" ", "") for ln in lines if ln.strip()]
    # Relaxed MRZ detection: OCR often trims or misreads the angle bracket padding.
    def is_mrz(ln):
        return len(ln) >= 20 and "<" in ln and re.fullmatch(r"[A-Z0-9<]+", ln) is not None
    mrz_lines = [ln for ln in candidates if is_mrz(ln)]
    if not mrz_lines:
        return findings

    # Document number printed in the visual zone (1-2 letters + 6-9 digits),
    # e.g. a US passport number such as A36144055.
    visual_docs = []
    mrz_set = set(mrz_lines)
    for ln in lines:
        up = ln.strip().upper()
        if up in mrz_set or "<" in up:
            continue
        for m in re.finditer(r"\b([A-Z]{1,2}\d{6,9})\b", up):
            if m.group(1) not in visual_docs:
                visual_docs.append(m.group(1))

    personal_number = None
    for i, ln in enumerate(mrz_lines):
        if not ln.startswith("P<"):
            continue
        td2 = None
        for j in range(i + 1, len(mrz_lines)):
            if is_mrz(mrz_lines[j]):
                td2 = mrz_lines[j]
                break
        if td2 is None:
            continue

        # ICAO 9303 fixes the passport MRZ second line at exactly 44 characters.
        # A 43-character line whose document number is missing its leading
        # character while the check digit for the full printed number is still
        # present is the signature of a retyped or regenerated MRZ: an issuing
        # authority does not drop a character from its own MRZ and keep the
        # check digit valid.
        work = td2
        if len(td2) != 44:
            restored, matched_vd = None, None
            if len(td2) == 43:
                for vd in visual_docs:
                    body = vd[1:]
                    if body and td2.startswith(body) and _td2_check_digits_ok(vd[0] + td2):
                        restored, matched_vd = vd[0] + td2, vd
                        break
            if restored:
                cd_pos = len(matched_vd) - 1
                findings.append(Finding(
                    "MRZ structure", "fail",
                    f"MRZ line 2 is {len(td2)} characters; ICAO 9303 requires 44. The "
                    f"document number is missing its leading '{matched_vd[0]}': the MRZ "
                    f"reads '{matched_vd[1:]}' plus check digit {td2[cd_pos]}, which is "
                    f"exactly the check digit of the printed number {matched_vd}. Restoring "
                    f"'{matched_vd[0]}' produces a valid 44-character MRZ with every check "
                    "digit correct, so this MRZ was retyped or regenerated rather than "
                    "printed by the issuing authority."))
                personal_number = restored[0:9].replace("<", "").strip()
                break
            findings.append(Finding(
                "MRZ structure", "fail",
                f"MRZ line 2 is {len(td2)} characters; ICAO 9303 requires 44. The machine "
                "readable zone does not match the international standard."))

        if len(work) == 44:
            if _td2_check_digits_ok(work):
                findings.append(Finding(
                    "MRZ check digits", "pass",
                    "Machine readable zone check digits are consistent."))
            else:
                problems = []
                for cd_pos, payload, name in ((9, work[0:9], "document number"),
                                              (19, work[13:19], "date of birth"),
                                              (27, work[21:27], "expiry"),
                                              (42, work[28:42], "personal number")):
                    computed = _mrz_check_digit(payload)
                    cd = work[cd_pos]
                    if computed is None or not cd.isdigit() or computed != int(cd):
                        problems.append(name)
                if problems:
                    findings.append(Finding(
                        "MRZ check digits", "fail",
                        "MRZ check digits do not match the data (" + ", ".join(problems) +
                        "). A typed or regenerated MRZ usually fails here."))
        personal_number = work[0:9].replace("<", "").strip()
        break

    # The document number in the visual zone must agree with the MRZ.
    if personal_number and visual_docs:
        if personal_number in visual_docs:
            findings.append(Finding(
                "MRZ vs visual zone", "pass",
                "The document number in the visual zone matches the MRZ."))
        else:
            findings.append(Finding(
                "MRZ vs visual zone", "fail",
                "The document number printed in the visual zone ("
                + ", ".join(sorted(visual_docs))
                + f") does not match the MRZ document number ({personal_number}). "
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