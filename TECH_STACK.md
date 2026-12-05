# Technology Stack & Architecture — ksp-pdf

This document provides an overview of the technology stack, system dependencies, and architectural decisions powering **ksp-pdf** (`v1.0.0`).

---

## 1. Core Language & Zero-Dependency Policy

* **Language**: **Python 3 (`3.10+`)**
  * **Standard Library Only**: Deliberately avoids third-party PyPI dependencies (`pip`, `virtualenv`, `python-gnupg`, `qrcode`, `weasyprint`, `reportlab`) so the script runs directly on standard Linux workstations with zero supply-chain packaging friction.
  * **Modules Used**: `argparse`, `dataclasses`, `datetime`, `html`, `os`, `pathlib`, `re`, `shutil`, `subprocess`, `sys`, `tempfile`, `time`, `urllib.error`, `urllib.parse`, `urllib.request`.

---

## 2. Keyserver Retrieval Layer

* **VKS API (`keys.openpgp.org`)**:
  * Queries `GET https://keys.openpgp.org/vks/v1/by-email/<url_encoded_email>` using `urllib.request` with explicit timeouts (`15s`) and `User-Agent` identification.
  * Handles `404 Not Found` (missing or unverified email bindings) cleanly and implements `Retry-After` backoff on `429 Too Many Requests`.
* **HKP / HKPS Compatibility**:
  * For custom `--keyserver` hosts (`hkp://` / `hkps://` normalized to `http://` / `https://`), queries standard machine-readable HKP lookup endpoints: `GET /pks/lookup?op=get&options=mr&search=<email>`.

---

## 3. OpenPGP Parsing & Keyring Isolation

* **GnuPG (`gpg --batch --with-colons`)**:
  * Avoids fragile custom binary OpenPGP packet parsing by delegating cryptographic certificate parsing to the system `gpg` binary.
  * **Ephemeral `GNUPGHOME`**: Each invocation runs inside an isolated `tempfile.TemporaryDirectory` (`0700` permissions) cleared between email lookups, guaranteeing that the user's personal `~/.gnupg` keyring is never read or modified.
  * **Certificate Selection**: Parses `pub`, `fpr`, `uid`, and `sub` colon-delimited records, selecting the UID matching the queried email and ranking active (non-revoked, non-expired) certificates by newest creation timestamp.

---

## 4. QR Code Generation (`OPENPGP4FPR`)

* **QR Encoder (`qrencode`)**:
  * Generates inline SVG QR codes (`qrencode -t SVG -m 4 -l M`) encoding the standard uppercase URI scheme `OPENPGP4FPR:<40_HEX_FINGERPRINT>` for direct scanning by **OpenKeychain** (Android) and **Kleopatra** (Desktop).
  * Enforces a 4-module quiet zone (`-m 4`) and `shape-rendering="crispEdges"` on inline SVGs to prevent subpixel blur during PDF rasterization and printing.

---

## 5. A4 PDF Rendering & Layout

* **HTML5 / CSS Print Engine + Headless Chromium**:
  * Builds a self-contained HTML5 document (`@page { size: A4 portrait; margin: 10mm; }`) with HTML-escaped dynamic metadata (`html.escape`) and renders it to PDF via `google-chrome` / `chromium` (`--headless --disable-gpu --no-pdf-header-footer --print-to-pdf`).
  * **Page 1**: Full verification cards (UID, algorithm/subkeys, validity range, Long Key ID, full 4-hex-grouped fingerprint, `96px` QR code, physical verification checkboxes, and post-event signing protocol).
  * **Pages 2+**: Full-width dashed cut-out slips (`5` slips per A4 sheet by default for up to 3 keys, `10` total copies by default, auto-scaled when more keys are provided) with `64px` inline QR codes.
  * **Validation Tooling**: Output PDFs and QR readability are verified with `pdfinfo`, `pdftoppm`, and `zbarimg`.
