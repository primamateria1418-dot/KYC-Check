"""Generate test documents for the KYC Check pipeline.

Creates:
  samples/passport_clean.jpg   passport style page with a valid MRZ
  samples/passport_tampered.jpg same page but with a cloned patch and redrawn number
  samples/statement_clean.pdf  bank statement, single generation
  samples/statement_edited.pdf same statement with an incremental update (edited balance)
  samples/id_card.png          simple identity card scan style image

Run: .venv/Scripts/python.exe make_samples.py
"""
import os
import sys

from PIL import Image, ImageDraw, ImageFont

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kyccheck.validators import _mrz_check_digit  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "samples")
os.makedirs(SAMPLES, exist_ok=True)

FONTS = {
    "title": ("C:/Windows/Fonts/arialbd.ttf", 34),
    "label": ("C:/Windows/Fonts/arial.ttf", 16),
    "value": ("C:/Windows/Fonts/arialbd.ttf", 24),
    "mono": ("C:/Windows/Fonts/cour.ttf", 26),
}


def font(kind):
    path, size = FONTS[kind]
    try:
        return ImageFont.truetype(path, size)
    except OSError:
        return ImageFont.load_default()


def mrz_line1():
    line = "P<TSTSULLIVAN<<LUKE"
    return line.ljust(44, "<")[:44]


def build_mrz_line2(personal_src="TP1234567"):
    personal = personal_src[:9].ljust(9, "<")
    dob = "850319"
    expiry = "310630"
    line = (
        personal
        + str(_mrz_check_digit(personal))
        + "TST"
        + dob + str(_mrz_check_digit(dob))
        + "M"
        + expiry + str(_mrz_check_digit(expiry))
    )
    return line.ljust(44, "<")[:44]


def make_passport(path):
    img = _draw_passport()
    img.save(path, "JPEG", quality=92)


def _draw_passport(mrz_personal="TP1234567"):
    """Draw the passport page. The visual zone always shows TP1234567; the MRZ
    personal number is a parameter so a tampered copy can make them disagree."""
    img = Image.new("RGB", (1050, 742), "#F4EFE3")
    d = ImageDraw.Draw(img)
    d.rectangle([20, 20, 1030, 722], outline="#173F35", width=3)
    d.text((60, 50), "REPUBLIC OF TESTLAND", font=font("title"), fill="#15191F")
    d.text((60, 95), "PASSPORT", font=font("label"), fill="#5B6470")

    fields = [
        ("Surname", "SULLIVAN"),
        ("Given names", "LUKE"),
        ("Passport No", "TP1234567"),
        ("Nationality", "TEST"),
        ("Date of birth", "19 MAR 1985"),
        ("Sex", "M"),
        ("Date of expiry", "30 JUN 2031"),
    ]
    y = 170
    for label, value in fields:
        d.text((60, y), label.upper(), font=font("label"), fill="#5B6470")
        d.text((360, y - 6), value, font=font("value"), fill="#15191F")
        y += 56

    # Photo box.
    d.rectangle([760, 170, 1000, 430], outline="#15191F", width=2)
    d.text((820, 290), "PHOTO", font=font("label"), fill="#5B6470")

    # MRZ, using the tamperable personal number.
    d.text((60, 590), mrz_line1(), font=font("mono"), fill="#15191F")
    d.text((60, 630), build_mrz_line2(mrz_personal), font=font("mono"), fill="#15191F")
    return img


def make_tampered_passport(path):
    """Two independent tamper signals:
    1. The MRZ personal number (TP8888888) disagrees with the visual zone
       number (TP1234567), which the MRZ-vs-visual-zone check catches.
    2. A pasted patch from a lower quality JPEG gives ELA a real signal.
    """
    import io
    # Visual zone stays TP1234567, MRZ personal number is swapped.
    base = _draw_passport(mrz_personal="TP8888888")

    # Stage 1: compress a copy at q70 and take the patch from it.
    buf = io.BytesIO()
    base.save(buf, "JPEG", quality=70)
    buf.seek(0)
    compressed = Image.open(buf).convert("RGB")
    patch = compressed.crop((60, 585, 560, 665))

    # Stage 2: paste the patch over the expiry area, then save at q92.
    img = base.copy()
    img.paste(patch, (340, 330))
    img.save(path, "JPEG", quality=92)


def make_id_card(path):
    img = Image.new("RGB", (1010, 635), "#EDEAE2")
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([10, 10, 1000, 625], radius=24, outline="#173F35", width=4)
    d.text((50, 45), "TESTLAND NATIONAL ID", font=font("title"), fill="#15191F")
    fields = [
        ("Name", "LUKE SULLIVAN"),
        ("ID number", "TST-1985-0319-0042"),
        ("Date of birth", "19/03/1985"),
        ("Address", "12 TEST STREET, TESTVILLE"),
    ]
    y = 140
    for label, value in fields:
        d.text((50, y), label.upper(), font=font("label"), fill="#5B6470")
        d.text((320, y - 4), value, font=font("value"), fill="#15191F")
        y += 80
    img.save(path, "PNG")


def _pdf_text_stream(lines):
    parts = ["BT", "/F1 12 Tf", "50 790 Td", "16 TL"]
    for i, ln in enumerate(lines):
        if i > 0:
            parts.append("T*")
        esc = ln.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        parts.append(f"({esc}) Tj")
    parts.append("ET")
    return "\n".join(parts).encode("latin-1")


def _build_pdf(content_lines, producer="KYC Check sample generator"):
    objects = []
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objects.append(b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
    objects.append(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
                   b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    stream = _pdf_text_stream(content_lines)
    objects.append(b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream")
    objects.append(f"<< /Producer ({producer}) /Creator (make_samples) >>".encode("latin-1"))

    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for i, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
    xref_pos = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode()
    out += b"0000000000 65535 f \n"
    for off in offsets:
        out += f"{off:010d} 00000 n \n".encode()
    out += (f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R /Info 6 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n").encode()
    return bytes(out)


STATEMENT_LINES = [
    "BANK OF TESTLAND",
    "Account statement, November 2026",
    "",
    "Account holder: LUKE SULLIVAN",
    "Account number: 12345678",
    "Sort code: 12-34-56",
    "Period: 01/11/2026 to 30/11/2026",
    "",
    "Opening balance: 12,500.00",
    "Gross pay: 5,000.00",
    "Deductions: 1,250.00",
    "Net pay: 3,750.00",
    "Other withdrawals: 1,750.00",
    "Closing balance: 13,950.00",
    "",
    "IBAN: GB33TEST12345678123456",
    "This statement was generated for KYC verification testing.",
]


def iban_with_check(bban):
    """Compute a valid full IBAN from a BBAN (letters and digits)."""
    rearranged = bban + "GB00"
    numeric = ""
    for ch in rearranged:
        numeric += ch if ch.isdigit() else str(ord(ch) - 55)
    check = 98 - (int(numeric) % 97)
    return "GB" + f"{check:02d}" + bban


def make_statement(path, edited=False, visible_edit=False):
    """visible_edit: the first revision keeps the original figures and only the
    incremental update carries the edited balance, so the two revisions render
    differently (statement_edited.pdf's base revision already shows the edit)."""
    lines = list(STATEMENT_LINES)
    original_lines = list(lines)
    if edited:
        # Replace the closing balance line with a changed value.
        for i, ln in enumerate(lines):
            if ln.startswith("Closing balance"):
                lines[i] = "Closing balance: 14,950.00"
    pdf = _build_pdf(original_lines if (edited and visible_edit) else lines)
    if edited:
        # Append an incremental update: redefine object 5 and add a new trailer.
        new_stream = _pdf_text_stream(lines)
        update = bytearray(pdf)
        update += b"5 0 obj\n<< /Length " + str(len(new_stream)).encode() + b" >>\nstream\n"
        update += new_stream + b"\nendstream\nendobj\n"
        update += b"6 0 obj\n<< /Producer (KYC Check sample generator) /ModDate (D:20261219090000+00'00') >>\nendobj\n"
        xref_pos = len(update)
        update += b"xref\n0 7\n"
        update += b"0000000000 65535 f \n"
        # Reuse original offsets for objects 1-4, then compute 5 and 6 from the base length.
        base = len(pdf)
        # Find original object offsets by parsing the base xref.
        import re as _re
        text = pdf.decode("latin-1")
        m = _re.search(r"xref\n0 7\n(.*?)trailer", text, _re.S)
        entries = m.group(1).strip().splitlines()
        for entry in entries[1:5]:  # objects 1..4
            update += entry.encode() + b"\n"
        off5 = base + len(b"5 0 obj\n<< /Length " + str(len(new_stream)).encode() + b" >>\nstream\n")
        # Simpler: recompute by locating in the update buffer.
        off5 = update.rfind(b"5 0 obj\n")
        off6 = update.rfind(b"6 0 obj\n")
        update = update[:xref_pos] if False else update
        # Rebuild xref with correct offsets.
        head = update[:update.rfind(b"xref\n0 7\n")]
        update = bytearray(head)
        xref_pos = len(update)
        update += b"xref\n0 7\n0000000000 65535 f \n"
        for entry in entries[1:5]:
            update += entry.encode() + b"\n"
        update += f"{off5:010d} 00000 n \n".encode()
        update += f"{off6:010d} 00000 n \n".encode()
        update += (b"trailer\n<< /Size 7 /Root 1 0 R /Info 6 0 R /Prev "
                   + str(xref_pos_of_base(pdf)).encode()
                   + b" >>\nstartxref\n" + str(xref_pos).encode() + b"\n%%EOF\n")
    with open(path, "wb") as f:
        f.write(bytes(update if edited else pdf))


def xref_pos_of_base(pdf):
    import re as _re
    m = _re.search(rb"startxref\n(\d+)", pdf)
    return int(m.group(1)) if m else 0


def main():
    make_passport(os.path.join(SAMPLES, "passport_clean.jpg"))
    make_tampered_passport(os.path.join(SAMPLES, "passport_tampered.jpg"))
    make_id_card(os.path.join(SAMPLES, "id_card.png"))
    # Fix the IBAN in the statement to a valid checksum.
    global STATEMENT_LINES
    STATEMENT_LINES = [ln if not ln.startswith("IBAN") else
                       "IBAN: " + iban_with_check("TEST12345678123456")
                       for ln in STATEMENT_LINES]
    make_statement(os.path.join(SAMPLES, "statement_clean.pdf"))
    make_statement(os.path.join(SAMPLES, "statement_edited.pdf"), edited=True)
    make_statement(os.path.join(SAMPLES, "statement_edited_visible.pdf"), edited=True,
                   visible_edit=True)
    print("Samples written to", SAMPLES)
    for name in sorted(os.listdir(SAMPLES)):
        print(" ", name, os.path.getsize(os.path.join(SAMPLES, name)), "bytes")


if __name__ == "__main__":
    main()