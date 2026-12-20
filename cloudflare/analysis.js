/*!
 * Assay Check, browser document analysis engine (analysis.js).
 *
 * The client half of the local Python tool, ported to plain browser
 * JavaScript. Everything heavy happens in the visitor's browser: the file is
 * read, hashed, type-sniffed, parsed with pdf.js, and the image forensics
 * (EXIF, Error Level Analysis, noise consistency) run on canvas. Only the
 * extracted facts travel to the server worker for registry, sanctions and AI
 * checks.
 *
 * Ported from the kyccheck Python package (source of truth for thresholds
 * and honesty rules):
 *   intake.py          magic byte sniffing, extension cross check, sha256
 *   pdf_forensics.py   raw byte structure scan, revision generations, dates
 *   image_forensics.py ELA flood fill (MIN_AREA 12, DENSE_CEILING 0.12),
 *                      noise consistency heuristic, force_ela behaviour
 *   authoring.py       authoring software categorisation
 *   consistency.py     label driven name extraction (headings dropped,
 *                      dotted and bracketed names accepted)
 *   validators.py      IBAN mod 97, MRZ check digits, date sanity, arithmetic
 *   region.py          jurisdiction hints and UAE identifier format checks
 *   scoring.py         risk score and the material gap routing rule
 *   pipeline.py        embedded image handling, claims collection, coverage
 *
 * Usage: include pdf.js and (optionally) tesseract.js from CDN, then:
 *   var result = await window.AssayAnalysis.analyzeFile(file);
 *
 * The result shape is a contract with the host page and the server worker.
 * Honesty rules: three states everywhere (clear, not found, could not
 * check); a skipped check never reads as a pass; nothing here ever claims a
 * document is flatly real or flatly fake.
 */
(function (root) {
  "use strict";

  var PDFJS_WORKER_URL =
    "https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.worker.min.js";

  // Browser side budgets. The Python tool had none (it ran on a desktop),
  // so the port bounds the work to keep the visitor's page responsive.
  var MAX_PDF_PAGES_SCANNED = 50;
  var MAX_EMBEDDED_IMAGES_ANALYSED = 12;
  var OCR_PDF_PAGE_LIMIT = 3;
  var OCR_START_TIMEOUT_MS = 90000;
  var OCR_PAGE_TIMEOUT_MS = 60000;
  var IMAGE_KINDS = ["jpeg", "png", "webp", "tiff", "bmp", "heic"];

  // ---------------------------------------------------------------------
  // Small utilities
  // ---------------------------------------------------------------------

  function finding(check, status, detail) {
    return { check: check, status: status, detail: detail };
  }

  function errName(e) {
    return e && e.name ? String(e.name) : "Error";
  }

  function latin1(bytes) {
    var out = "";
    var chunk = 8192;
    for (var i = 0; i < bytes.length; i += chunk) {
      var end = Math.min(i + chunk, bytes.length);
      var part = "";
      for (var j = i; j < end; j++) part += String.fromCharCode(bytes[j]);
      out += part;
    }
    return out;
  }

  function bytesToHex(bytes) {
    var out = "";
    for (var i = 0; i < bytes.length; i++) {
      out += ("0" + bytes[i].toString(16)).slice(-2);
    }
    return out;
  }

  function readFileBuffer(file) {
    return new Promise(function (resolve, reject) {
      if (file && typeof file.arrayBuffer === "function") {
        file.arrayBuffer().then(resolve, reject);
        return;
      }
      var reader = new FileReader();
      reader.onload = function () { resolve(reader.result); };
      reader.onerror = function () { reject(reader.error || new Error("ReadError")); };
      reader.readAsArrayBuffer(file);
    });
  }

  function withTimeout(promise, ms, what) {
    return new Promise(function (resolve, reject) {
      var timer = setTimeout(function () {
        reject(new Error((what || "Operation") + " timed out"));
      }, ms);
      promise.then(
        function (v) { clearTimeout(timer); resolve(v); },
        function (e) { clearTimeout(timer); reject(e); }
      );
    });
  }

  function loadImageFromUrl(url) {
    return new Promise(function (resolve, reject) {
      var img = new Image();
      img.onload = function () { resolve(img); };
      img.onerror = function () { reject(new Error("ImageLoadError")); };
      img.src = url;
    });
  }

  // ---------------------------------------------------------------------
  // sha256: crypto.subtle when the page is a secure context, otherwise a
  // compact pure JS implementation so hashing never becomes the failure.
  // ---------------------------------------------------------------------

  var SHA256_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];

  function sha256FallbackHex(u8) {
    var H = [
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    ];
    var l = u8.length;
    var padded = Math.ceil((l + 9) / 64) * 64;
    var m = new Uint8Array(padded);
    m.set(u8);
    m[l] = 0x80;
    var dv = new DataView(m.buffer);
    var bitLen = l * 8;
    dv.setUint32(padded - 8, Math.floor(bitLen / 0x100000000), false);
    dv.setUint32(padded - 4, bitLen >>> 0, false);
    var w = new Uint32Array(64);
    for (var i = 0; i < padded; i += 64) {
      for (var j = 0; j < 16; j++) w[j] = dv.getUint32(i + j * 4, false);
      for (j = 16; j < 64; j++) {
        var x = w[j - 15], y = w[j - 2];
        var s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
        var s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
        w[j] = (w[j - 16] + s0 + w[j - 7] + s1) >>> 0;
      }
      var a = H[0], b = H[1], c = H[2], d = H[3];
      var e = H[4], f = H[5], g = H[6], h = H[7];
      for (j = 0; j < 64; j++) {
        var S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        var ch = (e & f) ^ (~e & g);
        var temp1 = (h + S1 + ch + SHA256_K[j] + w[j]) >>> 0;
        var S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var temp2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + temp1) >>> 0;
        d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
      }
      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0;
      H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0;
      H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }
    var out = "";
    for (i = 0; i < 8; i++) out += ("00000000" + H[i].toString(16)).slice(-8);
    return out;
  }

  async function sha256Hex(u8) {
    try {
      if (root.crypto && root.crypto.subtle && root.crypto.subtle.digest) {
        var buf = await root.crypto.subtle.digest("SHA-256", u8);
        return bytesToHex(new Uint8Array(buf));
      }
    } catch (e) { /* fall through to the pure JS path */ }
    return sha256FallbackHex(u8);
  }

  // ---------------------------------------------------------------------
  // intake.py: magic byte sniffing, extension cross check, integrity notes
  // ---------------------------------------------------------------------

  var EXT_KIND = {
    pdf: "pdf", jpg: "jpeg", jpeg: "jpeg", png: "png", gif: "gif",
    bmp: "bmp", tif: "tiff", tiff: "tiff", webp: "webp",
    heic: "heic", heif: "heic", docx: "docx", xlsx: "xlsx"
  };

  var KIND_MIME = {
    pdf: "application/pdf", jpeg: "image/jpeg", png: "image/png",
    webp: "image/webp", tiff: "image/tiff", bmp: "image/bmp",
    heic: "image/heic", docx: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    xlsx: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
  };

  function sniffType(u8) {
    var head = latin1(u8.subarray(0, 16));
    if (head.indexOf("%PDF") === 0) return { kind: "pdf", label: "PDF document" };
    if (head.indexOf("\xff\xd8\xff") === 0) return { kind: "jpeg", label: "JPEG image" };
    if (head.indexOf("\x89PNG\r\n\x1a\n") === 0) return { kind: "png", label: "PNG image" };
    if (head.indexOf("GIF8") === 0) return { kind: "gif", label: "GIF image" };
    if (head.indexOf("BM") === 0) return { kind: "bmp", label: "BMP image" };
    if (head.indexOf("II*\x00") === 0) return { kind: "tiff", label: "TIFF image (little endian)" };
    if (head.indexOf("MM\x00*") === 0) return { kind: "tiff", label: "TIFF image (big endian)" };
    if (head.indexOf("RIFF") === 0) {
      if (u8.length >= 12 && latin1(u8.subarray(8, 12)) === "WEBP") {
        return { kind: "webp", label: "WebP image" };
      }
      return { kind: "riff", label: "RIFF container" };
    }
    if (head.indexOf("PK\x03\x04") === 0) {
      // The Python original unzips and inspects the file list. The browser
      // port reads the entry names straight out of the local file headers,
      // which is enough to tell OOXML documents from a plain archive.
      var whole = latin1(u8);
      if (whole.indexOf("PK\x05\x06") < 0) {
        return { kind: "zip-broken", label: "Corrupt ZIP container" };
      }
      if (whole.indexOf("word/document.xml") >= 0) {
        return { kind: "docx", label: "Word document (OOXML)" };
      }
      if (whole.indexOf("xl/workbook.xml") >= 0) {
        return { kind: "xlsx", label: "Excel workbook (OOXML)" };
      }
      return { kind: "zip", label: "ZIP archive" };
    }
    if (u8.length >= 12 && latin1(u8.subarray(4, 8)) === "ftyp") {
      var brand = latin1(u8.subarray(8, 12));
      if (/^(heic|heix|heim|hevc|mif1|msf1)/.test(brand)) {
        return { kind: "heic", label: "HEIF/HEIC image" };
      }
      return { kind: "mp4", label: "MP4/MOV video container" };
    }
    return { kind: "unknown", label: "Unrecognised format" };
  }

  function extensionOf(name) {
    var nm = String(name || "");
    var dot = nm.lastIndexOf(".");
    if (dot <= 0) return "";
    return nm.slice(dot + 1).toLowerCase();
  }

  // ---------------------------------------------------------------------
  // authoring.py: authoring software categorisation
  // ---------------------------------------------------------------------

  var AUTHORING_TOOLS = [
    ["image_editor", /\bphotoshop\b/i, "Adobe Photoshop", "Adobe Photoshop is an image and photo editing tool"],
    ["image_editor", /\bgimp\b/i, "GIMP", "GIMP is an image and photo editing tool"],
    ["image_editor", /\bcanva\b/i, "Canva", "Canva is an online image and design editor"],
    ["image_editor", /\baffinity\b/i, "Affinity", "Affinity is an image and photo editing tool"],
    ["image_editor", /\blightroom\b/i, "Adobe Lightroom", "Adobe Lightroom is a photo editing tool"],
    ["image_editor", /\bsnapseed\b/i, "Snapseed", "Snapseed is a mobile photo editor"],
    ["image_editor", /\bpicsart\b/i, "PicsArt", "PicsArt is a mobile photo editor"],
    ["image_editor", /\bphotopea\b/i, "Photopea", "Photopea is a browser image editor"],
    ["image_editor", /\bpixelmator\b/i, "Pixelmator", "Pixelmator is an image and photo editing tool"],
    ["image_editor", /\bpixlr\b/i, "Pixlr", "Pixlr is a browser image editor"],
    ["image_editor", /remove\.?bg/i, "remove.bg", "remove.bg is a background removal tool"],
    ["image_editor", /\bmeitu\b/i, "Meitu", "Meitu is a mobile beauty and photo editor"],
    ["image_editor", /\bfacetune\b/i, "Facetune", "Facetune is a mobile photo retoucher"],
    ["image_editor", /\bpicsay\b/i, "Picsay", "Picsay is a mobile photo editor"],
    ["image_editor", /\bairbrush\b/i, "Airbrush", "Airbrush is a photo retouching tool"],
    ["image_editor", /\bbeauticam\b/i, "Beauticam", "Beauticam is a mobile camera and photo editor"],
    ["image_editor", /paint\.?net/i, "Paint.NET", "Paint.NET is an image editor"],
    ["pdf_editor", /\bfoxit\b/i, "Foxit", "Foxit is a PDF editor"],
    ["pdf_editor", /\bnitro\b/i, "Nitro", "Nitro is a PDF editor"],
    ["pdf_editor", /\bsejda\b/i, "Sejda", "Sejda is an online PDF editor"],
    ["pdf_editor", /ilovepdf/i, "iLovePDF", "iLovePDF is an online PDF tool"],
    ["pdf_editor", /small ?pdf/i, "Smallpdf", "Smallpdf is an online PDF tool"],
    ["pdf_editor", /\bpdf24\b/i, "PDF24", "PDF24 is a PDF tool"],
    ["pdf_editor", /\bstirling\b/i, "Stirling PDF", "Stirling PDF is a self-hosted PDF tool"],
    ["pdf_editor", /docx2pdf/i, "docx2pdf", "docx2pdf converts word documents to PDF"],
    ["pdf_editor", /wondershare/i, "Wondershare", "Wondershare makes PDF and video editing tools"],
    ["pdf_editor", /\bacrobat\b/i, "Adobe Acrobat", "Adobe Acrobat is a PDF editor"],
    ["vector_design", /\billustrator\b/i, "Adobe Illustrator", "Adobe Illustrator is a vector design tool"],
    ["vector_design", /\bfigma\b/i, "Figma", "Figma is a design tool"],
    ["vector_design", /\bsketch\b/i, "Sketch", "Sketch is a vector design tool"],
    ["vector_design", /\bxd\b/i, "Adobe XD", "Adobe XD is a design tool"],
    ["vector_design", /\bcorel\w*/i, "CorelDRAW", "CorelDRAW is a vector design tool"],
    ["office_suite", /\bword\b/i, "Microsoft Word", "Microsoft Word is a word processor"],
    ["office_suite", /\bexcel\b/i, "Microsoft Excel", "Microsoft Excel is a spreadsheet"],
    ["office_suite", /powerpoint/i, "Microsoft PowerPoint", "Microsoft PowerPoint is a presentation tool"],
    ["office_suite", /libreoffice/i, "LibreOffice", "LibreOffice is an office suite"],
    ["office_suite", /openoffice/i, "OpenOffice", "OpenOffice is an office suite"],
    ["office_suite", /google docs/i, "Google Docs", "Google Docs is an online word processor"],
    ["system_export", /\bmacos\b|\bos ?x\b/i, "macOS", "macOS is the macOS system PDF export, so the file was created or converted on a Mac rather than scanned"],
    ["system_export", /\bpreview\b/i, "Preview", "Preview is the macOS Preview viewer's PDF export, a system tool rather than an editor"],
    ["system_export", /\bwindows\b/i, "Windows", "Windows is a Windows system export or print path"],
    ["system_export", /print to pdf/i, "Microsoft Print to PDF", "Microsoft Print to PDF is a Windows virtual printer export"],
    ["system_export", /ghostscript/i, "Ghostscript", "Ghostscript is a rendering and conversion library often used to re-process PDFs"],
    ["system_export", /reportlab/i, "ReportLab", "ReportLab is a Python PDF generation library"],
    ["system_export", /itext/i, "iText", "iText is a Java PDF library"],
    ["system_export", /aspose/i, "Aspose", "Aspose is a document conversion library"],
    ["system_export", /pdfsharp/i, "PDFsharp", "PDFsharp is a .NET PDF library"],
    ["system_export", /opencv/i, "OpenCV", "OpenCV is an image processing library"],
    ["system_export", /quicken/i, "Quicken", "Quicken is personal finance software that exports PDFs"],
    ["system_export", /\bskia\b/i, "Skia", "Skia is the rendering engine behind Chrome and Android PDF output"],
    ["system_export", /\bchrome\b|\bchromium\b/i, "Chrome or Chromium", "Chrome or Chromium saved or printed this PDF"],
    ["system_export", /wkhtmltopdf/i, "wkhtmltopdf", "wkhtmltopdf converted HTML to PDF"],
    ["system_export", /weasyprint/i, "WeasyPrint", "WeasyPrint converted HTML to PDF"]
  ];

  function classifyAuthoringSoftware(value) {
    if (!value) return null;
    var text = String(value);
    for (var i = 0; i < AUTHORING_TOOLS.length; i++) {
      var tool = AUTHORING_TOOLS[i];
      if (tool[1].test(text)) return { bucket: tool[0], name: tool[2], desc: tool[3] };
    }
    return null;
  }

  function describeAuthoringSoftware(value, fieldLabel) {
    var result = classifyAuthoringSoftware(value);
    if (!result) return null;
    var bucket = result.bucket;
    var name = result.name;
    var desc = result.desc;
    var raw = String(value).slice(0, 120);
    var status, detail;
    if (bucket === "image_editor") {
      status = "warn";
      detail = fieldLabel + " names " + name + ", an image and photo editor. Weight: strong, " +
        "this is the signature of a file edited as an image. Raw value: " + raw + ". " +
        "A bank statement or ID scan produced straight from a scanner or camera " +
        "should not carry an image editor in its metadata.";
    } else if (bucket === "pdf_editor") {
      status = "warn";
      detail = fieldLabel + " names " + name + ", a PDF editor or compression tool. Weight: " +
        "strong, this is the signature of a file edited, merged or compressed as " +
        "a PDF. Raw value: " + raw + ". A bank statement or ID scan produced straight " +
        "from a scanner should not carry a PDF tool in its metadata.";
    } else if (bucket === "vector_design") {
      status = "warn";
      detail = fieldLabel + " names " + name + ", a vector design tool. Weight: strong, this " +
        "is the signature of a file designed or re-drawn rather than scanned. " +
        "Raw value: " + raw + ". A scanned document should not carry a design tool in " +
        "its metadata.";
    } else if (bucket === "office_suite") {
      status = "warn";
      detail = fieldLabel + " names " + name + ", an office suite or word processor. Weight: " +
        "moderate, the file was assembled or exported from an office suite rather " +
        "than produced by a scanner. Raw value: " + raw + ". This is common for " +
        "generated documents, so treat it as context, not proof of editing.";
    } else {
      status = "info";
      detail = fieldLabel + " is " + name + ", not an editor. Weight: weak. " + desc +
        ". Raw value: " + raw + ". System or library software produced or converted " +
        "this file, and that alone does not mean the content was edited.";
    }
    return { status: status, detail: detail };
  }

  // Editor signatures scanned for in the raw encoded bytes of the file, the
  // browser port scans the whole file because decoded canvas pixels no
  // longer carry the original stream markers (pipeline.py _EDITOR_SIGNATURES).
  var EDITOR_SIGNATURES = [
    "Adobe", "Photoshop", "GIMP", "Paint.NET", "Affinity",
    "Corel", "Inkscape", "Snagit", "Canva", "Figma", "Sketch"
  ];

  function scanEditorSignatures(u8) {
    var text = latin1(u8);
    var found = [];
    for (var i = 0; i < EDITOR_SIGNATURES.length; i++) {
      if (text.indexOf(EDITOR_SIGNATURES[i]) >= 0) found.push(EDITOR_SIGNATURES[i]);
    }
    return found;
  }

  // ---------------------------------------------------------------------
  // EXIF: parsed inline from the APP1 / eXIf segment bytes, no dependency
  // ---------------------------------------------------------------------

  function parseExifTiff(u8, base) {
    if (base < 0 || base + 8 > u8.length) return null;
    var b0 = u8[base], b1 = u8[base + 1];
    var little;
    if (b0 === 0x49 && b1 === 0x49) little = true;
    else if (b0 === 0x4D && b1 === 0x4D) little = false;
    else return null;
    var dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
    function u16(off) {
      if (base + off + 2 > u8.length) return 0;
      return dv.getUint16(base + off, little);
    }
    function u32(off) {
      if (base + off + 4 > u8.length) return 0;
      return dv.getUint32(base + off, little);
    }
    if (u16(2) !== 42) return null;
    var out = {};
    var TYPE_SIZE = { 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 8: 1, 9: 4, 10: 8 };
    function readValue(valOff, type, count) {
      if (!(count > 0) || count > 65535) return null;
      var size = TYPE_SIZE[type] || 1;
      var total = size * count;
      var realOff = total > 4 ? u32(valOff) : valOff;
      if (type === 2) {
        var s = "";
        for (var i = 0; i < count; i++) {
          var c = u8[base + realOff + i];
          if (c === undefined || c === 0) break;
          s += String.fromCharCode(c);
        }
        return s;
      }
      if (type === 3) return u16(realOff);
      if (type === 4) return u32(realOff);
      return null;
    }
    var IFD0_WANTED = {
      259: "Compression", 262: "PhotometricInterpretation", 271: "Make",
      272: "Model", 305: "Software", 306: "DateTime", 315: "Artist",
      34665: "ExifOffset"
    };
    var SUB_WANTED = { 36867: "DateTimeOriginal", 36868: "DateTimeDigitized" };
    function walkIfd(ifdOff, wanted, sink) {
      if (!(ifdOff > 0) || base + ifdOff + 2 > u8.length) return;
      var n = u16(ifdOff);
      if (n > 512) return;
      for (var i = 0; i < n; i++) {
        var entry = ifdOff + 2 + i * 12;
        if (base + entry + 12 > u8.length) return;
        var tag = u16(entry);
        var type = u16(entry + 2);
        var count = u32(entry + 4);
        var valField = entry + 8;
        if (Object.prototype.hasOwnProperty.call(wanted, tag)) {
          var val = readValue(valField, type, count);
          if (val !== null && val !== undefined && val !== "") {
            sink[wanted[tag]] = String(val);
          }
        }
        if (tag === 34665 && type === 4) {
          walkIfd(u32(valField), SUB_WANTED, out);
        }
        if (tag === 34853) sink["GPS"] = "yes";
      }
    }
    walkIfd(u32(4), IFD0_WANTED, out);
    return Object.keys(out).length ? out : null;
  }

  function parseExifBytes(u8, kind) {
    try {
      if (kind === "jpeg" || (u8.length > 2 && u8[0] === 0xff && u8[1] === 0xd8)) {
        var i = 2;
        while (i + 4 < u8.length) {
          if (u8[i] !== 0xff) { i++; continue; }
          var marker = u8[i + 1];
          if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) { i += 2; continue; }
          if (marker === 0xd9 || marker === 0xda) break;
          var len = (u8[i + 2] << 8) | u8[i + 3];
          if (len < 2) break;
          if (marker === 0xe1 && len >= 10 &&
              u8[i + 4] === 0x45 && u8[i + 5] === 0x78 && u8[i + 6] === 0x69 &&
              u8[i + 7] === 0x66 && u8[i + 8] === 0x00) {
            var tiff = parseExifTiff(u8, i + 10);
            if (tiff) return tiff;
          }
          i += 2 + len;
        }
      } else if (kind === "png") {
        var p = 8;
        while (p + 8 < u8.length) {
          var clen = ((u8[p] << 24) | (u8[p + 1] << 16) | (u8[p + 2] << 8) | u8[p + 3]) >>> 0;
          var ctype = String.fromCharCode(u8[p + 4], u8[p + 5], u8[p + 6], u8[p + 7]);
          if (ctype === "eXIf") {
            var exTiff = parseExifTiff(u8, p + 8);
            if (exTiff) return exTiff;
          }
          if (ctype === "IEND") break;
          p += 12 + clen;
        }
      }
    } catch (e) { /* EXIF is best effort, never fatal */ }
    return null;
  }

  // ---------------------------------------------------------------------
  // image_forensics.py: ELA flood fill and noise consistency
  // ---------------------------------------------------------------------

  var COMMON_SCREEN_SIZES = [
    "1366x768", "1920x1080", "2560x1440", "1280x720", "3840x2160",
    "1440x900", "1680x1050", "2880x1800", "1600x900", "1280x800"
  ];

  // Error Level Analysis at recompression quality 75, hot threshold 8 and
  // 32px cells, exactly as _ela() in image_forensics.py. A component is a
  // candidate pasted region when it is at least MIN_AREA cells but its mean
  // hot share stays under DENSE_CEILING, so text lines and ruling lines drop
  // out. ELA never proves anything on its own.
  async function runEla(sourceCanvas) {
    var w = sourceCanvas.width, h = sourceCanvas.height;
    if (!w || !h) return null;
    var ctx = sourceCanvas.getContext("2d", { willReadFrequently: true });
    var src = ctx.getImageData(0, 0, w, h);
    var url = sourceCanvas.toDataURL("image/jpeg", 0.75);
    var img = await loadImageFromUrl(url);
    var c2 = document.createElement("canvas");
    c2.width = w;
    c2.height = h;
    var ctx2 = c2.getContext("2d", { willReadFrequently: true });
    ctx2.drawImage(img, 0, 0);
    var rec = ctx2.getImageData(0, 0, w, h);
    if (rec.width !== src.width || rec.height !== src.height) return null;

    var n = w * h;
    var hot = new Uint8Array(n);
    var hotCount = 0;
    var ampMax = 0;
    for (var i = 0; i < n; i++) {
      var o = i * 4;
      var d = Math.abs(src.data[o] - rec.data[o]);
      var d1 = Math.abs(src.data[o + 1] - rec.data[o + 1]);
      if (d1 > d) d = d1;
      var d2 = Math.abs(src.data[o + 2] - rec.data[o + 2]);
      if (d2 > d) d = d2;
      var amp = d * 20;
      if (amp > 255) amp = 255;
      if (amp > ampMax) ampMax = amp;
      if (d > 8) { hot[i] = 1; hotCount++; }
    }
    var hotRatio = hotCount / n;
    var cell = 32;
    var rows = Math.floor(h / cell), cols = Math.floor(w / cell);
    if (rows < 3 || cols < 3) {
      return { hot_ratio: hotRatio, band: null, amp_max: ampMax };
    }
    var ratios = new Float32Array(rows * cols);
    for (var r = 0; r < rows; r++) {
      for (var c = 0; c < cols; c++) {
        var sum = 0;
        for (var yy = 0; yy < cell; yy++) {
          var rowBase = (r * cell + yy) * w + c * cell;
          for (var xx = 0; xx < cell; xx++) sum += hot[rowBase + xx];
        }
        ratios[r * cols + c] = sum / (cell * cell);
      }
    }
    var floor = 0.05, MIN_AREA = 12, DENSE_CEILING = 0.12;
    var grid = new Uint8Array(rows * cols);
    for (var g = 0; g < grid.length; g++) grid[g] = ratios[g] >= floor ? 1 : 0;
    var seen = new Uint8Array(rows * cols);
    var band = null;
    for (r = 0; r < rows; r++) {
      for (c = 0; c < cols; c++) {
        var idx = r * cols + c;
        if (!grid[idx] || seen[idx]) continue;
        var stack = [idx];
        seen[idx] = 1;
        var cellsArr = [];
        while (stack.length) {
          var cur = stack.pop();
          cellsArr.push(cur);
          var rr = Math.floor(cur / cols), cc = cur % cols;
          var neigh = [[rr + 1, cc], [rr - 1, cc], [rr, cc + 1], [rr, cc - 1]];
          for (var k = 0; k < 4; k++) {
            var nr = neigh[k][0], nc = neigh[k][1];
            if (nr >= 0 && nr < rows && nc >= 0 && nc < cols) {
              var nidx = nr * cols + nc;
              if (grid[nidx] && !seen[nidx]) { seen[nidx] = 1; stack.push(nidx); }
            }
          }
        }
        var area = cellsArr.length;
        var mean = 0;
        for (var m = 0; m < area; m++) mean += ratios[cellsArr[m]];
        mean /= area;
        if (area < MIN_AREA || mean >= DENSE_CEILING) continue;
        if (band === null || area > band.area) {
          var core = [];
          for (m = 0; m < area; m++) {
            if (ratios[cellsArr[m]] >= mean) core.push(cellsArr[m]);
          }
          if (!core.length) core = cellsArr;
          var minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
          for (m = 0; m < core.length; m++) {
            var cr = Math.floor(core[m] / cols), cc2 = core[m] % cols;
            if (cc2 < minX) minX = cc2;
            if (cc2 > maxX) maxX = cc2;
            if (cr < minY) minY = cr;
            if (cr > maxY) maxY = cr;
          }
          band = {
            area: area,
            mean: mean,
            bbox: [minX * cell, minY * cell, (maxX + 1) * cell, (maxY + 1) * cell]
          };
        }
      }
    }
    return { hot_ratio: hotRatio, band: band, amp_max: ampMax };
  }

  // PRNU-like noise consistency: pixel minus its 3x3 neighbourhood mean,
  // block variance every 16px, flat blocks below 4.0, null when the image is
  // mostly flat (layout, not tampering), else the coefficient of variation
  // of the textured block variances. Ported from _noise_consistency().
  function noiseConsistency(imageData) {
    var w = imageData.width, h = imageData.height;
    var data = imageData.data;
    var n = w * h;
    if (n === 0) return null;
    var gray = new Float32Array(n);
    for (var i = 0; i < n; i++) {
      var o = i * 4;
      gray[i] = 0.299 * data[o] + 0.587 * data[o + 1] + 0.114 * data[o + 2];
    }
    var block = 16;
    var rows = Math.floor(h / block), cols = Math.floor(w / block);
    if (rows < 2 || cols < 2) return null;
    var blockVars = [];
    for (var r = 0; r < rows; r++) {
      for (var c = 0; c < cols; c++) {
        var sum = 0;
        for (var yy = 0; yy < block; yy++) {
          var py = r * block + yy;
          for (var xx = 0; xx < block; xx++) {
            var px = c * block + xx;
            var acc = 0;
            for (var dy = -1; dy <= 1; dy++) {
              var ny = py + dy;
              if (ny < 0) ny = 0; else if (ny >= h) ny = h - 1;
              for (var dx = -1; dx <= 1; dx++) {
                var nx = px + dx;
                if (nx < 0) nx = 0; else if (nx >= w) nx = w - 1;
                acc += gray[ny * w + nx];
              }
            }
            var hp = gray[py * w + px] - acc / 9;
            sum += hp * hp;
          }
        }
        blockVars.push(sum / (block * block));
      }
    }
    var flatCount = 0;
    for (var b = 0; b < blockVars.length; b++) {
      if (blockVars[b] < 4.0) flatCount++;
    }
    if (flatCount / blockVars.length > 0.5) return null;
    var textured = [];
    for (b = 0; b < blockVars.length; b++) {
      if (blockVars[b] >= 4.0) textured.push(blockVars[b]);
    }
    if (textured.length < 8) return null;
    var mean = 0;
    for (b = 0; b < textured.length; b++) mean += textured[b];
    mean /= textured.length;
    if (mean <= 0) return null;
    var varSum = 0;
    for (b = 0; b < textured.length; b++) {
      var dv = textured[b] - mean;
      varSum += dv * dv;
    }
    var std = Math.sqrt(varSum / textured.length);
    return std / mean;
  }

  // Ported from analyze_image(): the same findings, the same order, the
  // same force_ela gate (ELA only for JPEG-ish originals unless forced,
  // which is what images pulled out of a PDF get).
  async function analyzeImageCore(canvas, opts) {
    var findings = [];
    var meta = {};
    var w = canvas.width, h = canvas.height;
    var fmt = String(opts.formatLabel || "UNKNOWN").toUpperCase();
    meta.image_format = fmt;
    meta.image_size = w + "x" + h;
    findings.push(finding("Image format", "info", fmt + " image, " + w + "x" + h + " pixels."));

    var exif = opts.exif || null;
    meta.exif = exif || {};
    var hasExif = !!(exif && Object.keys(exif).length);

    var software = hasExif ? exif["Software"] : null;
    if (software) {
      var described = describeAuthoringSoftware(software, "EXIF Software field");
      if (described) {
        findings.push(finding("Editing software", described.status, described.detail));
      } else {
        findings.push(finding("Editing software", "info", "Software field: " + software.slice(0, 80)));
      }
    }

    if (!hasExif) {
      findings.push(finding(
        "Camera metadata", "info",
        "No EXIF metadata at all. Normal for screenshots and processed images, " +
        "but a phone or scanner photo of a real document usually carries some."));
    } else {
      var keys = ["Make", "Model", "DateTimeOriginal", "DateTimeDigitized", "GPS"];
      for (var k = 0; k < keys.length; k++) {
        if (exif[keys[k]] !== undefined) {
          findings.push(finding("EXIF " + keys[k], "info", String(exif[keys[k]]).slice(0, 120)));
        }
      }
    }

    if (COMMON_SCREEN_SIZES.indexOf(w + "x" + h) >= 0 && !hasExif) {
      findings.push(finding(
        "Screenshot hint", "warn",
        "Dimensions match a common screen resolution and there is no camera " +
        "metadata. This looks like a screenshot rather than a scan or photo."));
    }

    if (fmt === "JPEG" || fmt === "MPO" || opts.forceEla) {
      var ela = null;
      try {
        ela = await runEla(canvas);
      } catch (e) {
        ela = null;
      }
      if (ela) {
        meta.ela_max = Math.round(ela.amp_max * 10) / 10;
        meta.ela_hot_ratio = Math.round(ela.hot_ratio * 10000) / 10000;
        if (ela.band) {
          var bb = ela.band.bbox;
          meta.ela_band_bbox = bb;
          findings.push(finding(
            "Error Level Analysis", "warn",
            "A contiguous region roughly " + (bb[2] - bb[0]) + "x" + (bb[3] - bb[1]) +
            "px at (" + bb[0] + "," + bb[1] + ") recompresses differently from the rest " +
            "of the image. That is the signature of a pasted or edited area. Scans and " +
            "compressions can also shift ELA, so treat this as a strong hint, not proof."));
        } else {
          findings.push(finding(
            "Error Level Analysis", "pass",
            "No contiguous region recompresses differently (overall hot pixel share " +
            (ela.hot_ratio * 100).toFixed(1) + "%)."));
        }
      }
    }

    try {
      var cv = noiseConsistency(canvas.getContext("2d", { willReadFrequently: true }).getImageData(0, 0, w, h));
      if (cv !== null) {
        meta.noise_cv = Math.round(cv * 1000) / 1000;
        if (cv > 0.85) {
          findings.push(finding(
            "Noise consistency", "warn",
            "Noise levels vary strongly between image regions. Pasted or " +
            "generated areas often carry a different noise signature."));
        }
      }
    } catch (e) { /* noise is best effort */ }

    return { meta: meta, findings: findings };
  }

  function decodeFileToCanvas(file, u8) {
    var blob = new Blob([u8], { type: (file && file.type) || "image/*" });
    if (typeof createImageBitmap === "function") {
      return createImageBitmap(blob).then(function (bmp) {
        var c = document.createElement("canvas");
        c.width = bmp.width;
        c.height = bmp.height;
        c.getContext("2d").drawImage(bmp, 0, 0);
        if (bmp.close) bmp.close();
        return c;
      }).catch(function () {
        return decodeViaImgElement(blob);
      });
    }
    return decodeViaImgElement(blob);
  }

  function decodeViaImgElement(blob) {
    return new Promise(function (resolve, reject) {
      var url = URL.createObjectURL(blob);
      var img = new Image();
      img.onload = function () {
        try {
          var c = document.createElement("canvas");
          c.width = img.naturalWidth || img.width;
          c.height = img.naturalHeight || img.height;
          c.getContext("2d").drawImage(img, 0, 0);
          URL.revokeObjectURL(url);
          resolve(c);
        } catch (e) {
          URL.revokeObjectURL(url);
          reject(e);
        }
      };
      img.onerror = function () {
        URL.revokeObjectURL(url);
        reject(new Error("ImageDecodeError"));
      };
      img.src = url;
    });
  }

  // A small evidence image for the report: the image itself, downscaled,
  // with the ELA band marked when there is one.
  function buildEvidenceDataUrl(sourceCanvas, bbox) {
    try {
      var maxDim = 480;
      var scale = Math.min(1, maxDim / Math.max(sourceCanvas.width, sourceCanvas.height));
      var c = document.createElement("canvas");
      c.width = Math.max(1, Math.round(sourceCanvas.width * scale));
      c.height = Math.max(1, Math.round(sourceCanvas.height * scale));
      var ctx = c.getContext("2d");
      ctx.drawImage(sourceCanvas, 0, 0, c.width, c.height);
      if (bbox && bbox.length === 4) {
        ctx.strokeStyle = "#e11d48";
        ctx.lineWidth = 2;
        ctx.strokeRect(
          bbox[0] * scale, bbox[1] * scale,
          (bbox[2] - bbox[0]) * scale, (bbox[3] - bbox[1]) * scale);
      }
      return c.toDataURL("image/jpeg", 0.72);
    } catch (e) {
      return null;
    }
  }

  // ---------------------------------------------------------------------
  // pdf_forensics.py: raw byte scan and metadata helpers
  // ---------------------------------------------------------------------

  var PDF_DATE_RE = /^D?(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?/;

  function parsePdfDate(raw) {
    if (!raw) return null;
    var m = PDF_DATE_RE.exec(String(raw).trim());
    if (!m) return null;
    var year = m[1], month = m[2], day = m[3];
    if (!year || !month || !day) return null;
    var y = parseInt(year, 10), mo = parseInt(month, 10), d = parseInt(day, 10);
    if (isNaN(y) || isNaN(mo) || isNaN(d)) return null;
    return y * 10000 + mo * 100 + d;
  }

  function rawScanPdf(u8) {
    var text = latin1(u8);
    var out = {
      eof_count: 0, js: false, openaction: false, embedded_file: false,
      xfa: false, signature: false, acroform: false, producer: null, creator: null
    };
    var eofMatches = text.match(/%%EOF/g);
    out.eof_count = eofMatches ? eofMatches.length : 0;
    out.js = /\/(JS|JavaScript)\b/.test(text);
    out.openaction = /\/OpenAction\b/.test(text);
    out.embedded_file = /\/EmbeddedFile\b/.test(text);
    out.xfa = /\/XFA\b/.test(text);
    out.signature = /\/Type\s*\/Sig\b|\/Sig\b/.test(text);
    out.acroform = /\/AcroForm\b/.test(text);
    var mp = /\/Producer\s*\(([^)]{0,200})\)/.exec(text);
    if (mp) out.producer = mp[1].trim();
    var mc = /\/Creator\s*\(([^)]{0,200})\)/.exec(text);
    if (mc) out.creator = mc[1].trim();
    return out;
  }

  // ---------------------------------------------------------------------
  // pdf.js integration: text lines and embedded image extraction
  // ---------------------------------------------------------------------

  function ensurePdfJs() {
    var lib = root.pdfjsLib;
    if (!lib || typeof lib.getDocument !== "function") {
      throw new Error("PdfJsMissing");
    }
    if (lib.GlobalWorkerOptions && !lib.GlobalWorkerOptions.workerSrc) {
      lib.GlobalWorkerOptions.workerSrc = PDFJS_WORKER_URL;
    }
    return lib;
  }

  // Rebuild readable lines from pdf.js text items. hasEOL gives the line
  // breaks pdf.js itself reports; otherwise items are grouped by their y
  // position and a space is inserted when the horizontal gap says the runs
  // are not contiguous.
  function textItemsToLines(items) {
    var placed = [];
    for (var i = 0; i < items.length; i++) {
      var it = items[i];
      if (!it || typeof it.str !== "string" || !it.str) continue;
      var t = it.transform;
      placed.push({
        s: it.str,
        x: t && t.length > 4 ? t[4] : 0,
        y: t && t.length > 5 ? t[5] : 0,
        size: t ? Math.max(Math.abs(t[0]) || 1, 0.5) : 10,
        w: typeof it.width === "number" ? it.width : 0,
        eol: !!it.hasEOL
      });
    }
    if (!placed.length) return [];
    placed.sort(function (a, b) { return (b.y - a.y) || (a.x - b.x); });
    var lines = [];
    var cur = null;
    var curY = 0, curSize = 0, curEnd = -1e9;
    for (var j = 0; j < placed.length; j++) {
      var p = placed[j];
      var tol = Math.max(1.5, Math.min(curSize || p.size, p.size) * 0.5);
      if (cur === null || p.eol || Math.abs(p.y - curY) > tol) {
        cur = [];
        lines.push(cur);
        curEnd = -1e9;
      }
      curY = p.y;
      curSize = p.size;
      if (cur.length && p.x - curEnd > Math.max(0.6, p.size * 0.15)) cur.push(" ");
      cur.push(p.s);
      curEnd = p.x + p.w;
    }
    var out = [];
    for (var l = 0; l < lines.length; l++) {
      var line = lines[l].join("").replace(/\s+$/, "");
      if (line.trim()) out.push(line);
    }
    return out;
  }

  // pdf.js resolves image objects either page-local (page.objs) or shared
  // (page.commonObjs) depending on how the worker streamed them. Both are
  // checked, with a timeout so a missing object degrades to a skip.
  function resolveImageObj(page, objId) {
    return new Promise(function (resolve) {
      var settled = false;
      var timer = setTimeout(function () { finish(null); }, 4000);
      function finish(v) {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(v || null);
      }
      var stores = [];
      try { if (page.objs) stores.push(page.objs); } catch (e) { /* noop */ }
      try { if (page.commonObjs) stores.push(page.commonObjs); } catch (e) { /* noop */ }
      for (var s = 0; s < stores.length; s++) {
        var store = stores[s];
        try {
          if (store.has(objId)) { finish(store.get(objId)); return; }
        } catch (e) { /* try the callback path */ }
        try {
          store.get(objId, function (data) { finish(data); });
          return;
        } catch (e) { /* try the next store */ }
      }
      finish(null);
    });
  }

  function imgDataToCanvas(imgData) {
    if (!imgData) return null;
    var w = imgData.width, h = imgData.height;
    if (!w || !h) return null;
    var c = document.createElement("canvas");
    c.width = w;
    c.height = h;
    var ctx = c.getContext("2d");
    if (imgData.bitmap) {
      ctx.drawImage(imgData.bitmap, 0, 0);
      return c;
    }
    if (typeof ImageData !== "undefined" && imgData instanceof ImageData) {
      ctx.putImageData(imgData, 0, 0);
      return c;
    }
    var data = imgData.data;
    if (!data || !data.length) return null;
    try {
      if (imgData.kind === 3) { // RGBA_32BPP
        ctx.putImageData(new ImageData(new Uint8ClampedArray(data), w, h), 0, 0);
        return c;
      }
      if (imgData.kind === 2) { // RGB_24BPP
        var rgba = new Uint8ClampedArray(w * h * 4);
        for (var i = 0, o = 0; i < w * h; i++, o += 4) {
          rgba[o] = data[i * 3];
          rgba[o + 1] = data[i * 3 + 1];
          rgba[o + 2] = data[i * 3 + 2];
          rgba[o + 3] = 255;
        }
        ctx.putImageData(new ImageData(rgba, w, h), 0, 0);
        return c;
      }
      if (imgData.kind === 1) { // GRAYSCALE_1BPP, MSB first, set bit is white
        var mono = new Uint8ClampedArray(w * h * 4);
        var stride = (w + 7) >> 3;
        for (var y = 0; y < h; y++) {
          for (var x = 0; x < w; x++) {
            var byte = data[y * stride + (x >> 3)] || 0;
            var v = ((byte >> (7 - (x & 7))) & 1) ? 255 : 0;
            var off = (y * w + x) * 4;
            mono[off] = v; mono[off + 1] = v; mono[off + 2] = v; mono[off + 3] = 255;
          }
        }
        ctx.putImageData(new ImageData(mono, w, h), 0, 0);
        return c;
      }
    } catch (e) {
      return null;
    }
    return null;
  }

  async function collectPageImages(page, opList, pageNum, budget) {
    var out = [];
    var lib = root.pdfjsLib;
    if (!lib || !lib.OPS) return out;
    var OPS = lib.OPS;
    var seenIds = {};
    var pageCounter = 0;
    for (var i = 0; i < opList.fnArray.length && out.length < budget; i++) {
      var fn = opList.fnArray[i];
      var imgData = null;
      if (fn === OPS.paintImageXObject || fn === OPS.paintImageXObjectRepeat) {
        var objId = opList.argsArray[i][0];
        if (typeof objId === "string" && seenIds[objId]) continue;
        imgData = await resolveImageObj(page, objId);
        if (typeof objId === "string") seenIds[objId] = true;
      } else if (fn === OPS.paintInlineImageXObject) {
        imgData = opList.argsArray[i][0];
      } else {
        continue;
      }
      var canvas = imgDataToCanvas(imgData);
      if (!canvas) continue;
      if (canvas.width < 48 || canvas.height < 48) continue; // skip tiny masks and bullet glyphs
      pageCounter++;
      out.push({ canvas: canvas, page: pageNum, index: pageCounter });
    }
    return out;
  }

  async function renderPdfPagesForOcr(pdf, maxPages) {
    var canvases = [];
    var n = Math.min(pdf.numPages || 0, maxPages);
    for (var p = 1; p <= n; p++) {
      try {
        var page = await pdf.getPage(p);
        var viewport = page.getViewport({ scale: 2 });
        var c = document.createElement("canvas");
        c.width = Math.max(1, Math.floor(viewport.width));
        c.height = Math.max(1, Math.floor(viewport.height));
        await page.render({ canvasContext: c.getContext("2d"), viewport: viewport }).promise;
        canvases.push(c);
      } catch (e) { /* a page that will not render is simply skipped */ }
    }
    return canvases;
  }

  // ---------------------------------------------------------------------
  // OCR: strictly best effort via tesseract.js, never fatal
  // ---------------------------------------------------------------------

  async function runOcr(sources) {
    var T = root.Tesseract;
    if (!T || typeof T.createWorker !== "function") {
      return {
        available: false, text: "", lines: [],
        reason: "No OCR engine available: tesseract.js is not loaded on this page."
      };
    }
    var worker = null;
    try {
      worker = await withTimeout(T.createWorker("eng"), OCR_START_TIMEOUT_MS, "OCR engine start");
      var texts = [];
      for (var i = 0; i < sources.length; i++) {
        var res = await withTimeout(worker.recognize(sources[i]), OCR_PAGE_TIMEOUT_MS, "OCR page");
        if (res && res.data && typeof res.data.text === "string" && res.data.text.trim()) {
          texts.push(res.data.text);
        }
      }
      var text = texts.join("\n");
      if (!text.trim()) {
        return { available: true, text: "", lines: [], reason: "No text found." };
      }
      return {
        available: true, text: text,
        lines: text.split("\n").filter(function (l) { return l.trim(); }),
        reason: null
      };
    } catch (e) {
      return {
        available: false, text: "", lines: [],
        reason: "OCR failed: " + errName(e) +
          (e && e.message ? " (" + String(e.message).slice(0, 120) + ")" : "")
      };
    } finally {
      if (worker) {
        try { await worker.terminate(); } catch (e) { /* noop */ }
      }
    }
  }

  // ---------------------------------------------------------------------
  // consistency.py: label driven name extraction
  // ---------------------------------------------------------------------

  var PERSON_LABEL_RE = new RegExp(
    "\\b(?:(?:client|full|real|natural)\\s+name" +
    "|name\\s+of\\s+(?:the\\s+)?(?:client|signatory|director|individual|holder|person" +
    "|applicant|beneficiary|authorised|authorized|deponent|claimant|account)" +
    "|signator(?:y|ies)|directors?|beneficial\\s+owners?|proprietors?" +
    "|account\\s+holders?|authoris(?:ed|ed)\\s+(?:representative|signatory|person|signer|party|applicant)" +
    "|authorized\\s+(?:representative|signatory|person|signer|party|applicant)" +
    "|individual|applicants?|beneficiaries?|officers?|company\\s+secretary" +
    "|managing\\s+director|shareholders?|deponents?|claimants?|principals?|customers?)\\b" +
    "(?:\\s*\\[[^\\]]*\\]|\\s*\\([^)]*\\))*" +
    "\\s*[:\\-]?\\s*", "i");

  var PERSON_LABEL_LINE_RE = new RegExp(
    "^(?:client\\s+name|full\\s+name|name|signator(?:y|ies)|directors?" +
    "|beneficial\\s+owners?|account\\s+holders?|proprietors?|officers?" +
    "|authoris(?:ed|ed)\\s+representative|authorized\\s+representative" +
    "|individual|applicants?|holders?|customers?|principals?|company\\s+secretary" +
    "|managing\\s+director|shareholders?|deponents?|claimants?)\\s*:?\\s*$", "i");

  var LEGAL_SUFFIX_RE = new RegExp(
    "\\b(?:LIMITED|LTD|LLC|L\\d+C|INC|CORPORATION|CORP|PLC|GMBH|AG|SA|SARL|SRL" +
    "|BV|NV|PTY|PTE|LIMITADA|LLP|LP|COMPANY|CO|HOLDINGS?|GROUP|VENTURES?" +
    "|INVESTMENTS?|ENTERPRISES?|TRADING|COMMODITIES|FINANCIAL|CAPITAL" +
    "|PARTNERS?|INDUSTRIES|SERVICES|INTERNATIONAL|GLOBAL|TRUST|FUND)\\b", "i");

  var UPPER_NAME_RE = /^[A-Z][A-Z'\-.\s]{3,60}$/;

  var HEADING_WORDS = {};
  ("INFORMATION DETAILS ADDRESS EMAIL E-MAIL NAME BUSINESS CLIENT CORPORATE HOME " +
   "COMPANY CONTACT PERSONAL PROFILE SHEET FORM DOCUMENT CERTIFICATE STATEMENT " +
   "DECLARATION ADVISOR ADVOCATE LEGAL BANK ACCOUNT NUMBER NO DATE SIGNATURE " +
   "SIGNATORY NATURE LINE OFFICE SERVICES TYPE CATEGORY DESCRIPTION ETC ESTATE " +
   "PORT GROUP INVESTMENT INVESTMENTS PARTNERS PARTNER HOLDINGS HOLDING CAPITAL " +
   "VENTURES ENTERPRISES TRADING FINANCIAL COMMODITIES INTERNATIONAL GENERAL " +
   "GLOBAL UNITED NATIONAL REPUBLIC FEDERAL DIRECTORATE AGENCY AUTHORITY " +
   "MINISTRY DEPARTMENT DIVISION BRANCH REGION PROVINCE CITY TOWN VILLAGE " +
   "STREET ROAD AVENUE BOULEVARD LANE DRIVE COURT PLACE SQUARE GARDENS PARK " +
   "INDUSTRY COMMERCE TRADE PROJECT PROGRAM PROGRAMME CENTRE CENTER ASSOCIATION " +
   "SOCIETY FOUNDATION COMMITTEE COUNCIL CHAMBER INSTITUTE ACADEMY SCHOOL " +
   "COLLEGE UNIVERSITY HOSPITAL CLINIC RESERVED REPRESENTATIVE AUTHORISED " +
   "AUTHORIZED PRIMARY SECONDARY ADDITIONAL OTHER MAIN TOTAL SUMMARY TRUST FUND " +
   "PASSPORT IDENTITY CARD NATIONALITY COUNTRY ISSUE EXPIRY EXPIRES BIRTH " +
   "GENDER SEX OCCUPATION STATUS").split(" ").forEach(function (word) {
    HEADING_WORDS[word] = true;
  });

  function cleanPersonName(value) {
    value = value.replace(/\[[^\]]*\]|\([^)]*\)/g, " ");
    value = value.replace(/\s+/g, " ");
    value = value.replace(/^[ .\-:]+/, "").replace(/[ .\-:]+$/, "");
    return value;
  }

  function looksLikeCompany(value) {
    return LEGAL_SUFFIX_RE.test(value);
  }

  function looksLikePersonName(text) {
    var words = text.trim().split(/\s+/);
    if (words.length < 2 || words.length > 6) return false;
    for (var i = 0; i < words.length; i++) {
      var w = words[i];
      if (!/^[A-Za-z]+(?:['\-][A-Za-z]+)*\.?$/.test(w)) return false;
      var bare = w.replace(/^\.+/, "").replace(/\.+$/, "").toUpperCase();
      if (HEADING_WORDS[bare]) return false;
    }
    return true;
  }

  function extractNames(lines) {
    var names = [];
    lines = lines || [];
    for (var i = 0; i < lines.length; i++) {
      var stripped = lines[i].trim();
      if (!stripped) continue;
      // Label on one line, value on the next: how OCR usually returns forms.
      if (PERSON_LABEL_LINE_RE.test(stripped) && i + 1 < lines.length) {
        var nxt = cleanPersonName(lines[i + 1].trim());
        if (nxt && looksLikePersonName(nxt) && !looksLikeCompany(nxt)) {
          names.push(nxt);
          continue;
        }
      }
      // Label and name on the same line, possibly with a bracketed qualifier.
      var m = PERSON_LABEL_RE.exec(stripped);
      if (m) {
        var candidate = cleanPersonName(stripped.slice(m.index + m[0].length));
        if (candidate && looksLikePersonName(candidate) && !looksLikeCompany(candidate)) {
          names.push(candidate);
          continue;
        }
      }
      // Fallback: an unlabelled all-caps line that reads like a personal name.
      if (UPPER_NAME_RE.test(stripped)) {
        var candidate2 = cleanPersonName(stripped);
        if (candidate2 && looksLikePersonName(candidate2) && !looksLikeCompany(candidate2)) {
          names.push(candidate2);
        }
      }
    }
    var seen = {};
    var out = [];
    for (var j = 0; j < names.length; j++) {
      var key = names[j].toUpperCase();
      if (!seen[key]) {
        seen[key] = true;
        out.push(names[j]);
      }
    }
    return out;
  }

  // pipeline.py company line collection: a line carrying a legal suffix,
  // with a short 'LABEL: ' prefix stripped.
  var COMPANY_LEGAL_RE = new RegExp(
    "\\b(LTD|LIMITED|LLC|GMBH|S\\.?\\s?R\\.?\\s?L|S\\.?\\s?A\\.?\\s?(de\\s?)?(c\\.?\\s?v)?|AG|NV|B\\.?\\s?V|PTY|PTE|INC|CORPORATION|COMPANY|PLC|LLP|EIRL|S\\.?\\s?C|Sp\\.?\\s?z\\.?\\s?o\\.?\\s?o\\.?)\\b",
    "i");

  function extractCompanies(lines) {
    var seen = {};
    var out = [];
    for (var i = 0; i < lines.length; i++) {
      var ln = lines[i];
      if (!COMPANY_LEGAL_RE.test(ln)) continue;
      var cleaned = ln.trim().replace(/^[A-Za-z ]{3,20}:\s*/, "");
      if (cleaned && !seen[cleaned]) {
        seen[cleaned] = true;
        out.push(cleaned);
      }
    }
    return out;
  }

  // ---------------------------------------------------------------------
  // validators.py: IBAN, MRZ, dates, arithmetic
  // ---------------------------------------------------------------------

  var IBAN_RE = /\b([A-Z]{2}\d{2}[A-Z0-9]{10,30})\b/g;
  var DATE_RE_SRC = "\\b(\\d{1,2})[/\\-.](\\d{1,2})[/\\-.](\\d{4}|\\d{2})\\b|\\b" +
    "(\\d{4})[/\\-.](\\d{1,2})[/\\-.](\\d{1,2})\\b";
  var AMOUNT_RE_SRC = "(\\d{1,3}(?:[,\\s]\\d{3})*(?:\\.\\d{1,2})?)\\s*(?:USD|EUR|GBP|MNT|CNY|\\$|\\u00a3|\\u20ac)?";
  var VIZ_DOC_RE = /\b([A-Z]{2}\d{6,9})\b/g;

  function ibanOk(iban) {
    iban = iban.replace(/ /g, "").toUpperCase();
    if (!/^[A-Z]{2}\d{2}[A-Z0-9]{10,30}$/.test(iban)) return false;
    var rearranged = iban.slice(4) + iban.slice(0, 4);
    // Same arithmetic as the Python original, which builds a numeric string
    // (a letter becomes its two digit value, A=10 .. Z=35) and takes mod 97.
    var rem = 0;
    for (var i = 0; i < rearranged.length; i++) {
      var ch = rearranged.charAt(i);
      if (ch >= "0" && ch <= "9") {
        rem = (rem * 10 + (ch.charCodeAt(0) - 48)) % 97;
      } else {
        rem = (rem * 100 + (ch.charCodeAt(0) - 55)) % 97;
      }
    }
    return rem === 1;
  }

  function mrzCheckDigit(chars) {
    var weights = [7, 3, 1];
    var total = 0;
    for (var i = 0; i < chars.length; i++) {
      var ch = chars.charAt(i);
      var val;
      if (ch === "<") val = 0;
      else if (ch >= "0" && ch <= "9") val = ch.charCodeAt(0) - 48;
      else if (ch >= "A" && ch <= "Z") val = ch.charCodeAt(0) - 55;
      else return null;
      total += val * weights[i % 3];
    }
    return total % 10;
  }

  function checkMrz(lines) {
    var findings = [];
    var candidates = [];
    for (var i = 0; i < lines.length; i++) {
      var t = lines[i].trim().toUpperCase().replace(/ /g, "");
      if (t) candidates.push(t);
    }
    var mrzLines = [];
    for (i = 0; i < candidates.length; i++) {
      var ln = candidates[i];
      if (ln.length >= 20 && ln.indexOf("<") >= 0 && /^[A-Z0-9<]+$/.test(ln)) {
        mrzLines.push(ln);
      }
    }
    if (!mrzLines.length) return findings;

    var personalNumber = null;
    for (i = 0; i < mrzLines.length; i++) {
      if (mrzLines[i].indexOf("P<") === 0 && i + 1 < mrzLines.length) {
        var second = mrzLines[i + 1];
        if (second.length < 44 && second.length >= 28) {
          while (second.length < 44) second += "<";
        }
        var problems = [];
        var checks = [[9, second.slice(0, 9)], [19, second.slice(13, 19)], [27, second.slice(21, 27)]];
        for (var c = 0; c < checks.length; c++) {
          var pos = checks[c][0], payload = checks[c][1];
          if (pos >= second.length) continue;
          var expected = second.charAt(pos);
          var computed = mrzCheckDigit(payload);
          if (computed !== null && expected >= "0" && expected <= "9" && computed !== parseInt(expected, 10)) {
            problems.push("position " + pos);
          }
        }
        if (problems.length) {
          findings.push(finding(
            "MRZ check digits", "fail",
            "Machine readable zone check digits do not match the data " +
            "(" + problems.join(", ") + "). Typed or regenerated MRZs usually fail here."));
        } else {
          findings.push(finding(
            "MRZ check digits", "pass",
            "Machine readable zone check digits are consistent."));
        }
        personalNumber = second.slice(0, 9).replace(/</g, "").trim();
        break;
      }
    }

    if (personalNumber) {
      var docNumbers = {};
      var mrzSet = {};
      for (i = 0; i < mrzLines.length; i++) mrzSet[mrzLines[i]] = true;
      for (i = 0; i < lines.length; i++) {
        var up = lines[i].trim().toUpperCase();
        if (mrzSet[up] || up.indexOf("<") >= 0) continue;
        VIZ_DOC_RE.lastIndex = 0;
        var m;
        while ((m = VIZ_DOC_RE.exec(up)) !== null) docNumbers[m[1]] = true;
      }
      var nums = Object.keys(docNumbers);
      if (nums.length) {
        if (docNumbers[personalNumber]) {
          findings.push(finding(
            "MRZ vs visual zone", "pass",
            "The document number in the visual zone matches the MRZ."));
        } else {
          findings.push(finding(
            "MRZ vs visual zone", "fail",
            "The document number printed in the visual zone (" +
            nums.slice().sort().join(", ") +
            ") does not match the MRZ personal number (" + personalNumber + "). " +
            "One of the two was regenerated or swapped."));
        }
      }
    }
    return findings;
  }

  function validYMD(y, mo, d) {
    if (mo < 1 || mo > 12) return false;
    var dim = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][mo - 1];
    if (mo === 2 && ((y % 4 === 0 && y % 100 !== 0) || y % 400 === 0)) dim = 29;
    return d >= 1 && d <= dim;
  }

  function checkDates(lines) {
    var findings = [];
    var bad = [];
    var future = [];
    var today = new Date();
    today.setHours(0, 0, 0, 0);
    var dateRe = new RegExp(DATE_RE_SRC, "gi");
    for (var i = 0; i < lines.length; i++) {
      dateRe.lastIndex = 0;
      var m;
      while ((m = dateRe.exec(lines[i])) !== null) {
        var d, mo, y;
        if (m[1]) {
          d = parseInt(m[1], 10); mo = parseInt(m[2], 10); y = parseInt(m[3], 10);
          if (d > 31 || mo > 31 || (d > 12 && mo > 12)) continue;
        } else {
          y = parseInt(m[4], 10); mo = parseInt(m[5], 10); d = parseInt(m[6], 10);
        }
        if (isNaN(d) || isNaN(mo) || isNaN(y)) continue;
        if (y < 100) y += (y < 70 ? 2000 : 1900);
        if (!validYMD(y, mo, d)) {
          bad.push(m[0]);
          continue;
        }
        var dt = new Date(y, mo - 1, d);
        if (dt.getTime() > today.getTime()) future.push(m[0]);
      }
    }
    function uniqSorted(list) {
      var seen = {};
      var out = [];
      for (var k = 0; k < list.length; k++) {
        if (!seen[list[k]]) { seen[list[k]] = true; out.push(list[k]); }
      }
      return out.sort().slice(0, 5);
    }
    if (bad.length) {
      findings.push(finding(
        "Date sanity", "fail",
        "Impossible calendar dates found: " + uniqSorted(bad).join(", ") + "."));
    }
    if (future.length) {
      findings.push(finding(
        "Date sanity", "warn",
        "Dates in the future found: " + uniqSorted(future).join(", ") + ". " +
        "Check whether these are expiry dates."));
    }
    return findings;
  }

  function amountMatches(ln) {
    var re = new RegExp(AMOUNT_RE_SRC, "gi");
    var nums = [];
    var m;
    while ((m = re.exec(ln)) !== null) {
      if (m.index > 0) {
        var prev = ln.charAt(m.index - 1);
        if (/[\w.]/.test(prev)) continue; // emulate the (?<![\w.]) guard
      }
      var n = parseFloat(m[1].replace(/,/g, "").replace(/\s/g, ""));
      if (!isNaN(n) && n > 0 && n < 10000000) nums.push(n);
    }
    return nums;
  }

  function checkArithmetic(lines) {
    var findings = [];
    function amounts(keyword) {
      for (var i = 0; i < lines.length; i++) {
        var ln = lines[i];
        if (ln.toLowerCase().indexOf(keyword) >= 0) {
          var nums = amountMatches(ln);
          if (nums.length) return Math.max.apply(null, nums);
        }
      }
      return null;
    }
    function fmtMoney(v) {
      return v.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
    }
    var gross = amounts("gross");
    var net = amounts("net");
    var deduction = amounts("deduction");
    if (deduction === null) deduction = amounts("tax");
    if (gross === null || net === null || deduction === null) return findings;
    var expected = gross - deduction;
    if (Math.abs(expected - net) > Math.max(1.0, gross * 0.01)) {
      findings.push(finding(
        "Arithmetic", "fail",
        "Gross " + fmtMoney(gross) + " minus deductions " + fmtMoney(deduction) +
        " gives " + fmtMoney(expected) + " but the document states net " + fmtMoney(net) + "."));
    } else {
      findings.push(finding(
        "Arithmetic", "pass",
        "Gross minus deductions matches the stated net figure."));
    }
    return findings;
  }

  function validateText(lines) {
    var findings = [];
    for (var i = 0; i < lines.length; i++) {
      var ln = lines[i];
      // MRZ lines carry angle bracket padding and are not IBAN carriers.
      if (ln.indexOf("<") >= 0) continue;
      IBAN_RE.lastIndex = 0;
      var m;
      var up = ln.toUpperCase();
      while ((m = IBAN_RE.exec(up)) !== null) {
        var iban = m[1];
        if (ibanOk(iban)) {
          findings.push(finding("IBAN", "pass", "IBAN " + iban + " passes the mod-97 checksum."));
        } else {
          findings.push(finding(
            "IBAN", "fail",
            "IBAN " + iban + " fails the mod-97 checksum. Typos and fabricated " +
            "numbers almost always fail here."));
        }
      }
    }
    findings = findings.concat(checkMrz(lines));
    findings = findings.concat(checkDates(lines));
    findings = findings.concat(checkArithmetic(lines));
    var seen = {};
    var out = [];
    for (i = 0; i < findings.length; i++) {
      var f = findings[i];
      var key = f.check + "|" + f.status + "|" + f.detail.slice(0, 60);
      if (seen[key]) continue;
      seen[key] = true;
      out.push(f);
    }
    return out;
  }

  // ---------------------------------------------------------------------
  // region.py: jurisdiction hints and UAE identifier format checks
  // ---------------------------------------------------------------------

  var AE_SIGNALS = [
    [/emirates\s*id/i, "'Emirates ID' reference"],
    [/emirati|dirham/i, "'Emirati' / 'Dirham' currency wording"],
    [/united\s+arab\s+emirates|\bUAE\b/i, "'United Arab Emirates' / 'UAE' wording"],
    [/\bdubai\b|\babu\s+dhabi\b|\bsharjah\b|\bajman\b|\bfujairah\b|\brasp?alkhaimah\b|\bras\s+al\s+khaimah\b|\bumm\s+al\s+quwain\b/i, "UAE emirate name (Dubai, Abu Dhabi, Sharjah, ...)"],
    [/unified\s+registration\s+no/i, "'Unified Registration No.' field"],
    [/economic\s+licen[cs]e/i, "'Economic Licence' field (UAE National Economic Register wording)"],
    [/customs\s+registration/i, "'Customs Registration No.' field"],
    [/trade\s+name/i, "'Trade Name' field (UAE company certificate wording)"],
    [/licen[cs]e\s+type/i, "'Licence Type' field"],
    [/[\u0600-\u06ff]/, "Arabic-script text present"]
  ];
  var AE_CORROBORATING = [
    [/\bl\.?\s?l\.?\s?c\b|\bs\.?\s?p\.?\s?c\.?\b/i, "L.L.C / S.P.C company suffixes"]
  ];
  var GB_SIGNALS = [
    [/companies\s+house/i, "'Companies House' reference"],
    [/\bengland\b|\bwales\b|\bnorthern\s+ireland\b|\bscotland\b/i, "UK nation name (England, Wales, Scotland, ...)"],
    [/united\s+kingdom|\bUK\b/i, "'United Kingdom' / 'UK' wording"],
    [/\b(?:[A-Z]{1,2}\d[A-Z\d]?\s*\d[A-Z]{2})\b/, "UK postcode shape"],
    [/\bgb\d{9,12}\b|\b\d{9}\s*vat\b/i, "GB VAT number shape"],
    [/\bh\.?m\.?r\.?c\.?\b|royal\s+mail\s+courier|\bhmrc\b/i, "HMRC reference"]
  ];
  var GB_CORROBORATING = [
    [/\bltd\b|\bllp\b|\bplc\b|\blimited\b|\binc\b|\bcorp(?:oration)?\b/i, "UK company suffix (Ltd, LLP, PLC)"]
  ];
  var US_SIGNALS = [
    [/\bdelaware\b/i, "'Delaware' incorporation wording"],
    [/internal\s+revenue\s+service|\bIRS\b|\bEIN\b/i, "US tax authority reference"],
    [/united\s+states|\bUSA\b|\bU\.S\.A\./i, "'United States' wording"],
    [/\b(?:alabama|alaska|arizona|arkansas|california|colorado|connecticut|florida|georgia|hawaii|idaho|indiana|iowa|kansas|kentucky|louisiana|maine|maryland|massachusetts|michigan|minnesota|mississippi|missouri|montana|nebraska|nevada|new\s+hampshire|new\s+jersey|new\s+mexico|new\s+york|north\s+carolina|north\s+dakota|ohio|oklahoma|oregon|pennsylvania|rhode\s+island|south\s+carolina|south\s+dakota|tennessee|texas|utah|vermont|virginia|washington|west\s+virginia|wisconsin|wyoming)\b/i, "US state name"]
  ];
  var US_CORROBORATING = [
    [/\bllc\b|\binc\b|\bincorporated\b|\bcorp(?:oration)?\b|\bco\.\s*,?\s*ltd\b/i, "US company suffix (LLC, Inc)"]
  ];
  var CH_SIGNALS = [
    [/\bCHE[-\s]?\d{3}\.?\d{3}\.?\d{3}\b/i, "Swiss UID (CHE-xxx.xxx.xxx) format"],
    [/\bzefix\b|\bshab\b|\bsogc\b|\bhandelsregister\b/i, "'Zefix' / 'SHAB' / 'SOGC' / 'Handelsregister' reference"],
    [/\bschweiz\b|\bsuisse\b|\bsvizzera\b|\bswitzerland\b|\bhelvet/i, "'Switzerland' wording (Schweiz / Suisse / Svizzera)"],
    [/\bchf\b|swiss\s+franc/i, "CHF / Swiss franc currency wording"],
    [/\b(?:zurich|z\u00fcrich|bern|basel|bale|geneva|gen\u00e8ve|lausanne|winterthur|lucerne|luzern|ticino|lugano|bellinzona|chur|glarus|appenzell|schwyz|obwalden|nidwalden|uri|valais|wallis|vaud|fribourg|freiburg|neuchatel|neuch\u00e2tel|solothurn|aargau|zug|schaffhausen|thurgau|jura|st\.?\s*gallen|sankt\s*gallen)\b/i, "Swiss canton or city name (Zurich, Geneva, Basel, ...)"],
    [/\bcompany\s+register\b|\bcommercial\s+register\b|\bregistre\s+du\s+commerce\b|\bregistro\s+commerciale\b/i, "'company register' / 'commercial register' wording"]
  ];
  var CH_CORROBORATING = [
    [/\bag\b|\bgmbh\b|\bs\.?\s?c\.?\s?a\.?\b|\bs\u00e0rl\b|\bsarl\b|\bs\.?\s?a\.?\b/i, "Swiss company suffix (AG, GmbH, SA, S\u00e0rl, SCA)"]
  ];
  var HK_SIGNALS = [
    [/\bcompan(?:y|ies)\s+registry\b/i, "'Companies Registry' reference (HK register)"],
    [/\bhong\s+kong\b|\bHK\b|\bhksar\b/i, "'Hong Kong' / 'HK' wording"],
    [/\bicris\b/i, "'ICRIS' reference (HK company search)"],
    [/\bbusiness\s+registration\s+(?:number|no)\b|\bbrn\b|\bubi\b|unique\s+business\s+identifier/i, "'Business Registration Number' / 'BRN' / 'UBI' field"],
    [/\bhk\$|\bhkd\b|hong\s+kong\s+dollars?/i, "HK$ / HKD currency wording"],
    [/\b\d{8}-\d{3}\b/, "HK BRN shape (8 digits with branch suffix, e.g. 12345678-000)"]
  ];
  var HK_CORROBORATING = [
    [/\blimited\b|\bllp\b/i, "HK company suffix (Limited, LLP)"],
    [/\b\d{8}\b/, "8-digit number (possible HK BRN)"],
    [/[\u4e00-\u9fff\u3400-\u4dbf]/, "Chinese (CJK) characters present"]
  ];
  var SG_SIGNALS = [
    [/\bacra\b|accounting\s+and\s+corporate\s+regulatory\s+authority/i, "'ACRA' / Accounting and Corporate Regulatory Authority reference"],
    [/\bbizfile\b/i, "'BizFile' reference (ACRA portal)"],
    [/\bsingapore\b/i, "'Singapore' wording"],
    [/\buen\b|unique\s+entity\s+number/i, "'UEN' / 'Unique Entity Number' field"],
    [/\bs\$|\bsgd\b|singapore\s+dollars?/i, "S$ / SGD currency wording"]
  ];
  var SG_CORROBORATING = [
    [/\bpte\.?\s*ltd\.?|\bprivate\s+limited\b|\bllp\b|\bpte\b/i, "Singapore company suffix (Pte. Ltd., Private Limited, LLP)"],
    [/\b(?:\d{8,9}[A-Z]|[A-Z]\d{2}[A-Z]{2}\d{4}[A-Z])\b/, "UEN-shaped token (9-10 alphanumeric characters)"]
  ];

  var EU_VAT_PREFIXES = ["at", "be", "bg", "hr", "cy", "cz", "dk", "ee", "fi", "fr",
    "de", "gr", "el", "hu", "ie", "it", "lv", "lt", "lu", "mt",
    "nl", "pl", "pt", "ro", "sk", "si", "es", "se"];
  var EU_COUNTRY_NAMES = "austria|belgium|bulgaria|croatia|cyprus|czechia|czech|" +
    "denmark|estonia|finland|france|germany|greece|hungary|" +
    "ireland|italy|latvia|lithuania|luxembourg|malta|" +
    "netherlands|poland|portugal|romania|slovakia|slovenia|" +
    "spain|sweden";

  var JURISDICTION_NAMES = {
    AE: "United Arab Emirates", GB: "United Kingdom", US: "United States",
    EU: "European Union", CH: "Switzerland", HK: "Hong Kong", SG: "Singapore"
  };

  function scanSignals(text, signals) {
    var fired = [];
    for (var i = 0; i < signals.length; i++) {
      if (signals[i][0].test(text)) fired.push(signals[i][1]);
    }
    return fired;
  }

  function detectJurisdiction(text) {
    if (!text || !text.trim()) return null;
    var results = {};

    var aeStrong = scanSignals(text, AE_SIGNALS);
    if (aeStrong.length) {
      results.AE = [aeStrong.concat(scanSignals(text, AE_CORROBORATING)),
        aeStrong.length >= 3 ? "high" : "medium"];
    }
    var gbStrong = scanSignals(text, GB_SIGNALS);
    if (gbStrong.length) {
      results.GB = [gbStrong.concat(scanSignals(text, GB_CORROBORATING)),
        gbStrong.length >= 2 ? "high" : "medium"];
    }
    var usStrong = scanSignals(text, US_SIGNALS);
    if (usStrong.length) {
      results.US = [usStrong.concat(scanSignals(text, US_CORROBORATING)),
        usStrong.length >= 2 ? "high" : "medium"];
    }
    var euHits = [];
    for (var p = 0; p < EU_VAT_PREFIXES.length; p++) {
      var prefixRe = new RegExp("\\b" + EU_VAT_PREFIXES[p] + "\\d{8,12}\\b", "i");
      if (prefixRe.test(text)) {
        euHits.push("EU VAT number with country prefix " + EU_VAT_PREFIXES[p].toUpperCase());
        break;
      }
    }
    var countryRe = new RegExp("\\b(?:" + EU_COUNTRY_NAMES + ")\\b", "i");
    if (countryRe.test(text)) euHits.push("EU member state name");
    if (euHits.length) results.EU = [euHits, "medium"];

    var chStrong = scanSignals(text, CH_SIGNALS);
    if (chStrong.length) {
      results.CH = [chStrong.concat(scanSignals(text, CH_CORROBORATING)),
        chStrong.length >= 2 ? "high" : "medium"];
    }
    var hkStrong = scanSignals(text, HK_SIGNALS);
    if (hkStrong.length) {
      results.HK = [hkStrong.concat(scanSignals(text, HK_CORROBORATING)),
        hkStrong.length >= 2 ? "high" : "medium"];
    }
    var sgStrong = scanSignals(text, SG_SIGNALS);
    if (sgStrong.length) {
      results.SG = [sgStrong.concat(scanSignals(text, SG_CORROBORATING)),
        sgStrong.length >= 2 ? "high" : "medium"];
    }

    var codes = ["AE", "GB", "US", "EU", "CH", "HK", "SG"];
    var rank = { low: 0, medium: 1, high: 2 };
    var bestCode = null, bestRank = -1, bestLen = -1;
    for (var ci = 0; ci < codes.length; ci++) {
      var code = codes[ci];
      if (!results[code]) continue;
      var r = rank[results[code][1]];
      var len = results[code][0].length;
      if (bestCode === null || r > bestRank || (r === bestRank && len > bestLen)) {
        bestCode = code; bestRank = r; bestLen = len;
      }
    }
    if (!bestCode) return null;
    var signals = results[bestCode][0];
    var seen = {};
    var unique = [];
    for (var s = 0; s < signals.length; s++) {
      if (!seen[signals[s]]) { seen[signals[s]] = true; unique.push(signals[s]); }
    }
    return {
      code: bestCode,
      name: JURISDICTION_NAMES[bestCode],
      signals: unique,
      confidence: results[bestCode][1]
    };
  }

  var UAE_UNIFIED_RE = /\b(\d{3})-(\d{4})-(\d{7,12})\b/;
  var UAE_ECON_RE = /economic\s+licen[cs]e\s*no\.?\s*[:\-]?\s*([A-Z0-9\-]{4,})/i;
  var UAE_REGISTRY_RE = /registry\s*no\.?\s*[:\-]?\s*(\d{4,})/i;
  var UAE_CUSTOMS_RE = /customs\s+registration\s*no\.?\s*[:\-]?\s*(\d{4,})/i;
  var UAE_EID_RE = /emirates\s*id/i;

  function validateUaeIdentifiers(text) {
    var findings = [];
    if (!text) return findings;
    var unified = UAE_UNIFIED_RE.exec(text);
    if (unified) {
      var prefix = unified[1], yearPart = unified[2], serial = unified[3];
      var year = parseInt(yearPart, 10);
      var currentYear = new Date().getUTCFullYear();
      var detail = "UAE Unified Registration No. " + prefix + "-" + yearPart + "-" + serial +
        " matches the expected shape (NNN-YYYY-NNNNNNN).";
      var status = "pass";
      if (!(year >= 2000 && year <= currentYear + 5)) {
        detail = "UAE Unified Registration No. " + prefix + "-" + yearPart + "-" + serial +
          " has the right shape but an implausible year segment.";
        status = "warn";
      }
      findings.push(finding("UAE identifiers", status, detail));
    } else {
      findings.push(finding(
        "UAE identifiers", "info",
        "No UAE Unified Registration No. (NNN-YYYY-NNNNNNN) was found in the " +
        "extracted text, so its format could not be checked. This is not a failure; " +
        "the number may be on a part of the document the text extraction missed."));
    }

    var econ = UAE_ECON_RE.exec(text);
    if (econ) {
      findings.push(finding(
        "UAE identifiers", "pass",
        "Economic Licence No. " + econ[1].trim() + " is present and has a plausible " +
        "format for a UAE National Economic Register licence number."));
    } else {
      findings.push(finding(
        "UAE identifiers", "info",
        "No 'Economic Licence No.' field was found in the extracted text."));
    }

    var registry = UAE_REGISTRY_RE.exec(text);
    if (registry) {
      findings.push(finding(
        "UAE identifiers", "pass",
        "Registry No. " + registry[1] + " is present, consistent with a UAE free " +
        "zone or DED registry number."));
    }
    var customs = UAE_CUSTOMS_RE.exec(text);
    if (customs) {
      findings.push(finding(
        "UAE identifiers", "pass",
        "Customs Registration No. " + customs[1] + " is present, consistent with a " +
        "UAE customs registration."));
    }
    if (UAE_EID_RE.test(text)) {
      findings.push(finding(
        "UAE identifiers", "pass",
        "An Emirates ID is referenced in the document, consistent with a UAE record."));
    }

    findings.push(finding(
      "UAE registry lookup", "info",
      "A live UAE trade-licence lookup was not run: there is no keyless UAE registry " +
      "API to call. Real options to wire later: the Dubai Pulse DED licence API " +
      "(free API key and secret at dubaipulse.gov.ae), the Dubai DED eServices " +
      "licence search, or the Ministry of Economy National Economic Register. The " +
      "checks above are format and consistency findings on the document text, not " +
      "a registry hit."));
    return findings;
  }

  // ---------------------------------------------------------------------
  // Claims: the identifiers the server worker takes to the registries.
  // Shapes come from pipeline.py (_collect_online_inputs, _collect_region_ids)
  // and region.py; the jurisdiction pick follows the same normalisation.
  // ---------------------------------------------------------------------

  var UID_RE = /\bCHE[-\s]?(\d{3})\.?(\d{3})\.?(\d{3})\b/i;
  var HK_BRN_LABEL_RE = /\b(?:brn|ubi|unique\s+business\s+identifier|business\s+registration\s+(?:number|no))\s*[:#.\-]?\s*([0-9A-Z]{6,10}(?:-\d{3})?)/i;
  var HK_BRN_SHAPE_RE = /\b((?:\d{8}|[A-Z]\d{7})(?:-\d{3})?)\b/;
  var HK_CONTEXT_RE = /\b(?:brn|ubi|hong\s+kong|hk|companies\s+registry|icris)\b/i;
  var SG_UEN_LABEL_RE = /\b(?:uen|unique\s+entity\s+number)\s*[:#.\-]?\s*([0-9A-Z]{8,10})/i;
  var SG_UEN_SHAPE_RE = /\b(?:\d{8,9}[A-Z]|[A-Z]\d{2}[A-Z]{2}\d{4}[A-Z])\b/;
  var SG_CONTEXT_RE = /\b(?:uen|acra|bizfile|singapore|unique\s+entity\s+number)\b/i;

  function extractClaims(lines, jurisdictionCode) {
    var claims = {};
    var joined = lines.join("\n");
    var leiRe = /\b([0-9A-Z]{20})\b/;
    var vatRe = /\b([A-Z]{2})(\d{9,12})\b/;
    var m;
    for (var i = 0; i < lines.length; i++) {
      var up = lines[i].toUpperCase();
      m = leiRe.exec(up);
      if (m && !claims.lei) { claims.lei = m[1]; }
      m = vatRe.exec(up);
      if (m && !claims.vat) { claims.vat = m[1] + m[2]; }
      if (lines[i].indexOf("<") < 0) {
        IBAN_RE.lastIndex = 0;
        var mb = IBAN_RE.exec(up);
        if (mb && !claims.iban) claims.iban = mb[1];
      }
      if (claims.lei && claims.vat && claims.iban) break;
    }

    var reg;
    if (jurisdictionCode === "CH") {
      var uid = UID_RE.exec(joined);
      if (uid) reg = "CHE" + uid[1] + uid[2] + uid[3];
    }
    if (!reg && jurisdictionCode === "HK") {
      var labeled = HK_BRN_LABEL_RE.exec(joined);
      if (labeled) {
        reg = labeled[1].split("-")[0].toUpperCase();
      } else if (HK_CONTEXT_RE.test(joined)) {
        var shape = HK_BRN_SHAPE_RE.exec(joined);
        if (shape) reg = shape[1].split("-")[0].toUpperCase();
      }
    }
    if (!reg && jurisdictionCode === "SG") {
      var uenLabel = SG_UEN_LABEL_RE.exec(joined);
      if (uenLabel) {
        reg = uenLabel[1].toUpperCase();
      } else if (SG_CONTEXT_RE.test(joined)) {
        var uenShape = SG_UEN_SHAPE_RE.exec(joined);
        if (uenShape) reg = uenShape[0];
      }
    }
    if (!reg) {
      var unified = UAE_UNIFIED_RE.exec(joined);
      if (unified) reg = unified[0];
    }
    if (!reg) {
      var registryNo = UAE_REGISTRY_RE.exec(joined);
      if (registryNo) reg = registryNo[1];
    }
    if (!reg) {
      var econNo = UAE_ECON_RE.exec(joined);
      if (econNo) reg = econNo[1].trim();
    }
    if (reg) claims.registration_number = reg;
    return claims;
  }

  // ---------------------------------------------------------------------
  // scoring.py: the risk score and the material gap routing rule
  // ---------------------------------------------------------------------

  var FAIL_WEIGHT = 18;
  var WARN_WEIGHT = 7;

  function scoreCase(allFindings, materialGaps) {
    var fails = 0, warns = 0;
    for (var i = 0; i < allFindings.length; i++) {
      if (allFindings[i].status === "fail") fails++;
      else if (allFindings[i].status === "warn") warns++;
    }
    var score = Math.min(100, fails * FAIL_WEIGHT + warns * WARN_WEIGHT);
    var sanctionsHit = false;
    for (i = 0; i < allFindings.length; i++) {
      if (allFindings[i].status === "fail" &&
          allFindings[i].check.toLowerCase().indexOf("sanctions") >= 0) {
        sanctionsHit = true;
      }
    }
    var routing;
    if (sanctionsHit || fails >= 2 || (fails >= 1 && warns >= 1)) {
      routing = "escalate";
    } else if (fails >= 1 || warns >= 1 || score >= 14) {
      // Any single flagged signal, including a document that was edited or
      // re-saved after creation, earns a human look. It is never silently
      // routed clean just because the weighted score stays low.
      routing = "review";
    } else if (materialGaps && materialGaps.length) {
      // Nothing was flagged, but material checks could not run, so the tool
      //cannot honestly claim a clean bill of health.
      routing = "review";
    } else {
      routing = "clean";
    }
    return { score: score, routing: routing };
  }

  // ---------------------------------------------------------------------
  // The engine
  // ---------------------------------------------------------------------

  async function analyzeFile(file) {
    var findings = [];
    var result = {
      files: [],
      text: "",
      metadata: { editor_signatures: [] },
      pdf: { revised: false, xref_generations: null, signals: [] },
      images: [],
      people: [],
      companies: [],
      jurisdiction: null,
      claims: {},
      local_findings: findings,
      coverage: [],
      risk_score: 0,
      routing: "review"
    };

    function cov(layer, ran, detail) {
      return { layer: layer, ran: !!ran, detail: detail };
    }

    var name = (file && file.name) ? String(file.name) : "upload";
    var size = (file && typeof file.size === "number") ? file.size : 0;

    // --- read the file ---
    var u8 = null;
    try {
      u8 = new Uint8Array(await readFileBuffer(file));
    } catch (e) {
      findings.push(finding(
        "File integrity", "fail",
        "File could not be read (" + errName(e) + "). Nothing else could be checked."));
      result.files = [{ name: name, sha256: null, kind: "unknown", mime: "application/octet-stream", size: size }];
      result.coverage = [
        cov("File integrity and metadata forensics", false, "The file could not be read, so nothing ran on it."),
        cov("PDF structure forensics", false, "The file could not be read."),
        cov("Pixel tamper forensics (ELA, noise)", false, "The file could not be read."),
        cov("Text extraction (OCR or embedded text)", false, "The file could not be read."),
        cov("OCR (tesseract.js)", false, "OCR did not run: the file could not be read."),
        cov("Content validators (IBAN, MRZ, dates, arithmetic)", false, "Nothing to validate: no text was extracted."),
        cov("Jurisdiction detection", false, "No text was extracted, so no jurisdiction could be detected."),
        cov("Cross-file consistency", false, "Only one file, nothing to compare.")
      ];
      var failed = scoreCase(findings, ["text extraction", "pixel tamper forensics"]);
      result.risk_score = failed.score;
      result.routing = failed.routing;
      return result;
    }

    // --- intake: hash, sniff, extension cross check ---
    var sha256 = null;
    try {
      sha256 = size ? await sha256Hex(u8) : null;
    } catch (e) {
      sha256 = null;
    }
    var sniff = sniffType(u8);
    var ext = extensionOf(name);
    var expected = EXT_KIND[ext];

    if (sniff.kind === "unknown") {
      findings.push(finding(
        "File type", "warn",
        "Content does not match any known document or image signature. " +
        "Could be an unusual format or a corrupted file."));
    } else if (expected && expected !== sniff.kind && !(expected === "heic" && sniff.kind === "mp4")) {
      findings.push(finding(
        "File type", "warn",
        "Extension claims ." + ext + " but the content is " + sniff.label + ". " +
        "Renamed files are a common way to disguise formats."));
    } else {
      findings.push(finding("File type", "pass", "Content matches a " + sniff.label + "."));
    }
    if (size === 0) {
      findings.push(finding("File integrity", "fail", "File is empty (0 bytes)."));
    } else if (size < 512) {
      findings.push(finding(
        "File integrity", "warn",
        "Very small for its type (" + size + " bytes). Could be a thumbnail or a truncated file."));
    }
    if (sha256) {
      findings.push(finding(
        "Audit hash", "info",
        "SHA-256 " + sha256.slice(0, 32) + "... recorded for the audit trail."));
    }

    result.files = [{
      name: name,
      sha256: sha256,
      kind: sniff.kind,
      mime: KIND_MIME[sniff.kind] || (file && file.type) || "application/octet-stream",
      size: size
    }];
    result.metadata.editor_signatures = scanEditorSignatures(u8);

    var kind = sniff.kind;
    var embeddedRecords = [];
    var embeddedSignals = [];
    var textLines = [];
    var ocrResult = { available: false, text: "", lines: [], reason: "Not attempted." };
    var ocrCoverage = { ran: false, detail: "No OCR was attempted for this file type." };
    var pixelCoverage = null;
    var jurisdictionInfo = null;
    var pdfJsDoc = null;
    var standaloneCanvas = null;

    try {
      if (kind === "pdf") {
        // --- pdf_forensics.py: raw byte scan first, it works even when the
        // full parser chokes ---
        var raw = rawScanPdf(u8);
        if (raw.eof_count > 1) {
          findings.push(finding(
            "PDF revisions", "warn",
            "File contains " + raw.eof_count + " generations (%%EOF markers), meaning it " +
            "was re-saved or edited after it was first created. Fine for a form, " +
            "suspicious for a certificate or statement."));
        } else {
          findings.push(finding(
            "PDF revisions", "pass",
            "Single generation, no evidence of post-creation editing at the file level."));
        }
        result.pdf.revised = raw.eof_count > 1;
        result.pdf.xref_generations = raw.eof_count;
        if (raw.eof_count > 1) {
          result.pdf.signals.push(raw.eof_count + " generations (%%EOF markers): re-saved or edited after first creation");
        }
        if (raw.js) {
          findings.push(finding(
            "Embedded JavaScript", "warn",
            "PDF carries JavaScript. Scanned IDs and statements never need it; " +
            "interactive forms sometimes do."));
          result.pdf.signals.push("carries JavaScript");
        }
        if (raw.openaction) {
          findings.push(finding("Open action", "info", "PDF has an OpenAction, it does something when opened."));
          result.pdf.signals.push("has an OpenAction");
        }
        if (raw.embedded_file) {
          findings.push(finding("Embedded files", "info", "PDF contains embedded attachments."));
          result.pdf.signals.push("contains embedded attachments");
        }
        if (raw.signature) {
          findings.push(finding(
            "Digital signature", "info",
            "PDF contains a signature field. Verify the certificate chain separately; " +
            "presence alone does not prove validity."));
          result.pdf.signals.push("contains a signature field");
        }
        if (raw.acroform) result.pdf.signals.push("is an interactive form (AcroForm)");
        if (raw.xfa) result.pdf.signals.push("uses XFA forms");

        // --- pdf.js: metadata, text and embedded images ---
        try {
          var pdfjsLib = ensurePdfJs();
          pdfJsDoc = await pdfjsLib.getDocument({ data: new Uint8Array(u8) }).promise;
          var info = null;
          try {
            var md = await pdfJsDoc.getMetadata();
            info = (md && md.info) || null;
          } catch (e) { info = null; }
          info = info || {};

          var producer = raw.producer || info.Producer || null;
          var creator = raw.creator || info.Creator || null;
          var created = info.CreationDate || null;
          var modified = info.ModDate || null;
          if (producer) result.metadata.producer = String(producer);
          if (created) result.metadata.creation_date = String(created);
          if (modified) result.metadata.mod_date = String(modified);
          if (info.Author) result.metadata.author = String(info.Author);
          if (producer) result.pdf.signals.push("Producer: " + producer);
          if (creator) result.pdf.signals.push("Creator: " + creator);

          var authoringFields = [["Producer", producer], ["Creator", creator]];
          for (var af = 0; af < authoringFields.length; af++) {
            if (!authoringFields[af][1]) continue;
            var described = describeAuthoringSoftware(String(authoringFields[af][1]), "PDF " + authoringFields[af][0]);
            if (described) {
              findings.push(finding("Authoring software", described.status, described.detail));
            }
          }

          var cDate = parsePdfDate(created ? String(created) : "");
          var mDate = parsePdfDate(modified ? String(modified) : "");
          if (cDate && mDate && mDate - cDate > 100) {
            findings.push(finding(
              "Document dates", "warn",
              "Modified date is much later than creation date, the file was edited " +
              "after the day it was made."));
            result.pdf.signals.push("Modified date is much later than creation date");
          }
          if (cDate) {
            var year = Math.floor(cDate / 10000);
            if (year > 2100 || year < 1990) {
              findings.push(finding(
                "Document dates", "warn",
                "Creation date year (" + year + ") looks implausible."));
              result.pdf.signals.push("Creation date year (" + year + ") looks implausible");
            }
          }
          if (!created && !modified) {
            findings.push(finding(
              "Document dates", "info",
              "No creation or modification dates in the file. Dates are often stripped " +
              "by editors, treat as a mild signal, not proof."));
            result.pdf.signals.push("No creation or modification dates");
          }

          // Text from every page (the validators and jurisdiction detection
          // need the whole document), embedded images pulled out per page.
          var pagesToScan = Math.min(pdfJsDoc.numPages || 0, MAX_PDF_PAGES_SCANNED);
          for (var p = 1; p <= pagesToScan; p++) {
            var page = null;
            try { page = await pdfJsDoc.getPage(p); } catch (e) { continue; }
            try {
              var tc = await page.getTextContent();
              var pageLines = textItemsToLines(tc.items || []);
              for (var li = 0; li < pageLines.length; li++) textLines.push(pageLines[li]);
            } catch (e) { /* a page without a text layer is simply skipped */ }
            if (embeddedRecords.length < MAX_EMBEDDED_IMAGES_ANALYSED) {
              try {
                var opList = await page.getOperatorList();
                var budget = MAX_EMBEDDED_IMAGES_ANALYSED - embeddedRecords.length;
                var pageImages = await collectPageImages(page, opList, p, budget);
                for (var pi = 0; pi < pageImages.length; pi++) {
                  embeddedRecords.push(pageImages[pi]);
                }
              } catch (e) { /* operator list problems skip the page's images */ }
            }
          }
          result.text = textLines.join("\n");
          if (!result.text.trim()) {
            ocrResult = { available: false, text: "", lines: [], reason: "Not attempted." };
          } else {
            ocrResult = {
              available: true, text: result.text, lines: textLines,
              reason: "Embedded PDF text."
            };
            ocrCoverage = {
              ran: false,
              detail: "The PDF carries an embedded text layer, so OCR was not needed."
            };
          }
        } catch (e) {
          findings.push(finding(
            "PDF structure", "warn",
            "pdf.js could not fully parse the file (" + errName(e) + "). " +
            "Byte level checks above still apply."));
        }

        // --- embedded image forensics (pipeline.py _add_embedded_findings) ---
        if (embeddedRecords.length) {
          var embEditorHits = result.metadata.editor_signatures;
          for (var er = 0; er < embeddedRecords.length; er++) {
            var rec = embeddedRecords[er];
            var core = null;
            try {
              core = await analyzeImageCore(rec.canvas, {
                formatLabel: "PNG", forceEla: true, exif: null
              });
            } catch (e) { core = null; }
            var recSignals = [];
            var noiseFlag = false;
            if (core) {
              for (var cf = 0; cf < core.findings.length; cf++) {
                var f = core.findings[cf];
                if ((f.status === "warn" || f.status === "fail") && f.check !== "Image format") {
                  recSignals.push(f.detail);
                  embeddedSignals.push({ page: rec.page, detail: f.detail });
                }
                if (f.check === "Noise consistency" && f.status === "warn") noiseFlag = true;
              }
            }
            var imgEntry = {
              page: rec.page,
              index: rec.index,
              label: rec.index > 1 ? "Embedded image, page " + rec.page + " #" + rec.index
                                   : "Embedded image, page " + rec.page,
              width: rec.canvas.width,
              height: rec.canvas.height,
              ela_max: core && core.meta.ela_max !== undefined ? core.meta.ela_max : null,
              noise_flag: noiseFlag,
              signals: recSignals
            };
            if (recSignals.length) {
              var evidence = buildEvidenceDataUrl(rec.canvas, core && core.meta.ela_band_bbox);
              if (evidence) imgEntry.evidence_dataurl = evidence;
            }
            result.images.push(imgEntry);
          }
          var nEmb = embeddedRecords.length;
          var checked = "Checked " + nEmb + " embedded image(s) inside the PDF (logos, " +
            "signatures, stamps) for pasted regions, noise that does not match the " +
            "rest of the image, and editing-software traces.";
          if (embeddedSignals.length || embEditorHits.length) {
            for (var es = 0; es < embeddedSignals.length; es++) {
              findings.push(finding(
                "Embedded image tamper check", "warn",
                "Embedded image on page " + embeddedSignals[es].page + ": " + embeddedSignals[es].detail));
            }
            if (embEditorHits.length) {
              findings.push(finding(
                "Embedded image tamper check", "warn",
                "The file's bytes carry a marker for " + embEditorHits.join(", ") +
                ", so the document was likely produced or last saved by an editing " +
                "tool rather than a scanner or a camera. Note: the browser scan " +
                "covers the whole file, so a marker may sit in the metadata rather " +
                "than inside an image."));
            }
            findings.push(finding("Embedded image review", "info", checked));
          } else {
            findings.push(finding(
              "Embedded image review", "info",
              checked + " None of them showed a tamper signal."));
          }
          pixelCoverage = {
            ran: true,
            detail: "Ran on the " + nEmb + " embedded image(s) inside the PDF (logos, " +
              "signatures, stamps), which is where edits hide in a text-only document."
          };
        }
      } else if (IMAGE_KINDS.indexOf(kind) >= 0) {
        // --- image file: EXIF, ELA (JPEG originals only, as in Python),
        // noise consistency, screenshot hint ---
        var canvas = null;
        try {
          canvas = await decodeFileToCanvas(file, u8);
        } catch (e) {
          canvas = null;
        }
        if (canvas) {
          var exif = parseExifBytes(u8, kind);
          var coreImg = await analyzeImageCore(canvas, {
            formatLabel: kind.toUpperCase(), forceEla: false, exif: exif
          });
          for (var iff = 0; iff < coreImg.findings.length; iff++) {
            findings.push(coreImg.findings[iff]);
          }
          var imgSignals = [];
          var imgNoise = false;
          for (iff = 0; iff < coreImg.findings.length; iff++) {
            var inf = coreImg.findings[iff];
            if ((inf.status === "warn" || inf.status === "fail") && inf.check !== "Image format") {
              imgSignals.push(inf.detail);
            }
            if (inf.check === "Noise consistency" && inf.status === "warn") imgNoise = true;
          }
          var standaloneEntry = {
            page: 0,
            index: 0,
            label: "Uploaded image (" + kind.toUpperCase() + ")",
            width: canvas.width,
            height: canvas.height,
            ela_max: coreImg.meta.ela_max !== undefined ? coreImg.meta.ela_max : null,
            noise_flag: imgNoise,
            signals: imgSignals
          };
          if (imgSignals.length) {
            var standaloneEvidence = buildEvidenceDataUrl(canvas, coreImg.meta.ela_band_bbox);
            if (standaloneEvidence) standaloneEntry.evidence_dataurl = standaloneEvidence;
          }
          result.images.push(standaloneEntry);
          if (exif && exif["Artist"]) result.metadata.author = String(exif["Artist"]);
          if (exif && exif["Make"]) result.metadata.producer = String(exif["Make"]);
          if (exif) {
            var exifCreated = exif["DateTimeOriginal"] || exif["DateTimeDigitized"] || exif["DateTime"];
            if (exifCreated) result.metadata.creation_date = String(exifCreated);
            if (exif["DateTime"]) result.metadata.mod_date = String(exif["DateTime"]);
          }
          pixelCoverage = kind === "jpeg"
            ? { ran: true, detail: "Error Level Analysis and noise checks ran on the image file." }
            : {
                ran: true,
                detail: "The noise consistency check ran on the image file. Error Level " +
                  "Analysis was skipped because the original is not a JPEG."
              };
          standaloneCanvas = canvas;
        } else {
          findings.push(finding(
            "Image readability", "fail",
            "Image could not be opened (ImageDecodeError)."));
          pixelCoverage = {
            ran: false,
            detail: "The image could not be decoded in this browser, so the pixel checks " +
              "could not run."
          };
        }
      } else {
        findings.push(finding(
          "Specialised checks", "info",
          "No forensics module for the '" + kind + "' type yet. Intake checks above still ran."));
      }
    } catch (e) {
      findings.push(finding(
        "Analysis engine", "warn",
        "The browser analysis hit an unexpected problem (" + errName(e) + "). " +
        "The checks that already ran above still stand; the rest are marked as " +
        "not run in the coverage list."));
    }

    // --- OCR: image files always, scanned PDFs as a fallback ---
    var ocrAttempted = false;
    try {
      if (kind === "pdf" && !ocrResult.available) {
        if (pdfJsDoc) {
          ocrAttempted = true;
          var ocrCanvases = await renderPdfPagesForOcr(pdfJsDoc, OCR_PDF_PAGE_LIMIT);
          if (ocrCanvases.length) {
            ocrResult = await runOcr(ocrCanvases);
          } else {
            ocrResult = {
              available: false, text: "", lines: [],
              reason: "OCR could not render any page of the PDF."
            };
          }
        } else {
          ocrResult = {
            available: false, text: "", lines: [],
            reason: "OCR could not run because pdf.js could not open the PDF."
          };
        }
      } else if (IMAGE_KINDS.indexOf(kind) >= 0) {
        ocrAttempted = true;
        // Reuse the canvas the forensics stage already decoded when it is
        // there; otherwise try one more decode. Best effort throughout.
        try {
          var ocrCanvas = standaloneCanvas || await decodeFileToCanvas(file, u8);
          ocrResult = await runOcr([ocrCanvas]);
        } catch (e) {
          ocrResult = {
            available: false, text: "", lines: [],
            reason: "OCR failed: " + errName(e)
          };
        }
      }
    } catch (e) {
      ocrResult = {
        available: false, text: "", lines: [],
        reason: "OCR failed: " + errName(e)
      };
    }

    if (ocrAttempted) {
      if (ocrResult.available && ocrResult.text.trim()) {
        ocrCoverage = { ran: true, detail: "tesseract.js OCR ran and produced text." };
      } else if (ocrResult.available) {
        ocrCoverage = { ran: true, detail: "tesseract.js OCR ran but found no readable text." };
      } else {
        ocrCoverage = { ran: false, detail: "OCR did not run to completion: " + (ocrResult.reason || "no text found.") };
      }
    }

    // --- text driven checks (pipeline.py) ---
    var lines = [];
    if (ocrResult.available && ocrResult.text.trim()) {
      lines = ocrResult.lines;
      if (kind !== "pdf" || !result.text.trim()) result.text = ocrResult.text;
      // Push into the same array result.local_findings points at, never
      // rebind, or the validator findings would be scored but lost.
      Array.prototype.push.apply(findings, validateText(lines));
      result.people = extractNames(lines);
      result.companies = extractCompanies(lines);
      jurisdictionInfo = detectJurisdiction(result.text);
      if (jurisdictionInfo) {
        result.jurisdiction = jurisdictionInfo.code;
        if (jurisdictionInfo.code === "AE") {
          Array.prototype.push.apply(findings, validateUaeIdentifiers(result.text));
        }
      }
      result.claims = extractClaims(lines, result.jurisdiction);
    } else {
      if (ocrResult.reason && ocrResult.reason !== "Not attempted.") {
        findings.push(finding("OCR", "info", "OCR skipped: " + ocrResult.reason));
      }
    }

    // --- coverage, material gaps, scoring ---
    var textAvailable = !!(result.text && result.text.trim());
    if (pixelCoverage === null) {
      if (kind === "pdf") {
        pixelCoverage = {
          ran: false,
          detail: "Error Level Analysis needs a JPEG or PNG original or embedded " +
            "images; this file has neither."
        };
      } else if (IMAGE_KINDS.indexOf(kind) >= 0) {
        pixelCoverage = { ran: false, detail: "The pixel checks could not run on this file." };
      } else {
        pixelCoverage = {
          ran: false,
          detail: "Pixel forensics applies to images and to images embedded in PDFs; " +
            "this file has neither."
        };
      }
    }

    result.coverage = [
      cov("File integrity and metadata forensics", true,
        "1 file hashed and type-checked."),
      cov("PDF structure forensics", kind === "pdf",
        kind === "pdf"
          ? "Byte structure, revisions and metadata checked."
          : "This file is not a PDF."),
      cov("Pixel tamper forensics (ELA, noise)", pixelCoverage.ran, pixelCoverage.detail),
      cov("Text extraction (OCR or embedded text)", textAvailable,
        textAvailable
          ? "Text was extracted from the document and fed to the validators."
          : "No text could be extracted from this file."),
      cov("OCR (tesseract.js)", ocrCoverage.ran, ocrCoverage.detail),
      cov("Content validators (IBAN, MRZ, dates, arithmetic)", textAvailable,
        textAvailable
          ? "Checksum and consistency validators ran on the extracted text."
          : "Nothing to validate: no text was extracted."),
      cov("Jurisdiction detection", textAvailable,
        !textAvailable
          ? "No text was extracted, so no jurisdiction could be detected."
          : jurisdictionInfo
            ? "Detected " + jurisdictionInfo.name + " (" + jurisdictionInfo.confidence +
              " confidence) from the document text: " + jurisdictionInfo.signals.slice(0, 8).join("; ") + "."
            : "The text was scanned for regional signals but none was strong enough, " +
              "so the jurisdiction is undetermined."),
      cov("Cross-file consistency", false, "Only one file, nothing to compare.")
    ];

    // Material gaps (pipeline.py _material_coverage_gaps): text extraction
    // when nothing could be read, pixel forensics when the file could carry
    // images but no pixel check produced a finding. Fed to scoring so an
    // incompletely examined document is never routed clean.
    var materialGaps = [];
    if (!textAvailable) materialGaps.push("text extraction");
    var imageable = IMAGE_KINDS.indexOf(kind) >= 0 || embeddedRecords.length > 0;
    var pixelRan = false;
    for (var mf = 0; mf < findings.length; mf++) {
      var chk = findings[mf].check;
      if (chk === "Error Level Analysis" || chk === "Noise consistency" ||
          chk.indexOf("Embedded image") === 0) {
        pixelRan = true;
      }
    }
    if (imageable && !pixelRan) materialGaps.push("pixel tamper forensics");

    var scored = scoreCase(findings, materialGaps);
    result.risk_score = scored.score;
    result.routing = scored.routing;
    return result;
  }

  root.AssayAnalysis = { analyzeFile: analyzeFile };
})(typeof window !== "undefined" ? window : globalThis);