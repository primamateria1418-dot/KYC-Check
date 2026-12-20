# KYC Check

Multi-file document verification for KYC submissions. Drop every file that belongs to one
submission (ID, passport, bank statement, certificate, whatever came in together), and the
tool runs a layered forensic pass and returns a risk report with the evidence attached.

It never says "real" or "fake" flatly. It routes: **clean**, **manual review**, or **escalate**,
with every finding reproducible from the stored files.

## Run it

Server (landing page at http://127.0.0.1:3600, drag and drop tool at /app):

```
cd "C:\Users\Luke\Hermes Projects\KYC check"
.venv/Scripts/python.exe -m uvicorn kyccheck.server:app --host 127.0.0.1 --port 3600
```

Note: port 3500 is taken by the Blindspot app on this machine. Use 3600.

Headless (this is what the CRM machine will call):

```
.venv/Scripts/python.exe -m kyccheck.cli "Case label" doc1.jpg doc2.pdf --online
```

Both store the case under `cases/` and write a self contained HTML report under `reports/`
(CLI) or serve it at `/report/<case_id>` (server). The originals are kept under `uploads/<case_id>/`
with an SHA-256 audit trail.

## What it checks

Layer 1, intake: real file type from magic bytes (catches renamed files), SHA-256 hash,
size sanity, byte identical duplicates across all previously stored cases.

Layer 2, metadata forensics: PDF generations (re-saved or edited files), embedded JavaScript,
signatures, Producer/Creator naming an editing tool on a document that should come from a
scanner or an institution, date plausibility. EXIF editing software and screenshot hints on
images. Authoring tool detection on docx/xlsx.

Layer 3, image tampering: Error Level Analysis at q75 with connected-component detection
(a pasted region is a substantial 2D blob that recompresses differently, not a text line or
a border), noise consistency for photographic images, ELA heatmap saved as evidence.

Layer 4, content: offline OCR (RapidOCR), IBAN mod-97 checksum, passport MRZ check digits,
MRZ versus visual-zone number mismatch, impossible calendar dates, payslip arithmetic
(gross minus deductions equals net).

Layer 5, cross-file: names extracted from every file in the case must agree with each other.

Layer 6, online (opt in with the checkbox or `--online`):
- GLEIF LEI registry, keyless. A claimed LEI that does not resolve is a fail.
- EU VAT via the VIES REST API, keyless.
- OFAC SDN sanctions list, keyless, cached weekly under `cache/`. A hit escalates on its own.
- Companies House, needs a free API key: put it in `~/.secrets/companies-house.key` or set
  `COMPANIES_HOUSE_API_KEY`. Without a key the check reports itself honestly disabled, it
  never fakes a result.

## Honest limitations

Forensic checks give probabilities, not proof. Legitimate documents that were scanned,
compressed or redacted can trip ELA and metadata checks. Skilled forgers rebuild documents
from scratch and pass everything; the registry and issuer layers are what catch those.
The score routes work, it never replaces confirmation on high value decisions.

## CRM wiring (next step)

`cases.crm_payload(case, contact_id)` already produces the shape the Datawealth CRM needs:
contact id, case id, verdict, risk score, document list with hashes, finding counts.
The intended flow: the CRM uploads a contact's KYC documents, calls this tool headless with
the contact id, stores the verdict as an interaction or a kyc_cases row, and tags the
contact (kyc-clean / kyc-review / kyc-escalate).

## Layout

```
kyccheck/
  intake.py           magic bytes, hashing, integrity
  pdf_forensics.py    PDF structure and metadata
  image_forensics.py  EXIF, ELA, noise consistency
  office_meta.py      docx/xlsx properties
  ocr.py              RapidOCR / tesseract adapter
  validators.py       IBAN, MRZ, dates, arithmetic
  consistency.py      cross-file name matching
  online.py           GLEIF, VIES, OFAC, Companies House
  scoring.py          risk score and routing rules
  report.py           HTML report rendering
  cases.py            case storage, duplicate index, CRM payload
  pipeline.py         orchestration
  server.py           FastAPI UI and API
  cli.py              headless entry point
make_samples.py       generates the test documents in samples/
```