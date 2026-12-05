# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-05

### Added
- **Initial Release (`ksp_pdf.py`)**:
  - Zero-Python-dependency CLI tool using only the Python 3 standard library (`urllib.request`, `subprocess`, `tempfile`, `argparse`, `dataclasses`, `html`) plus standard system binaries (`gpg`, `qrencode`, `google-chrome`/`chromium`).
  - Live public key retrieval by email from `https://keys.openpgp.org` (VKS API `/vks/v1/by-email/`) and generic HKP/HKPS keyservers (`/pks/lookup?op=get&options=mr`), with `404` handling and `429 Retry-After` backoff.
  - Ephemeral, isolated `GNUPGHOME` (`0700` temporary directory) parsing via `gpg --batch --with-colons`, leaving the user's `~/.gnupg` untouched and prioritizing active (non-revoked, non-expired) certificates.
  - Printable A4 PDF generation featuring:
    - **Page 1**: Full verification cards (algorithm & subkey capability flags, validity window, Long Key ID, full spaced fingerprint, `96px` `OPENPGP4FPR:` SVG QR code, photo-ID/fingerprint checkboxes, and post-event signing protocol).
    - **Pages 2+**: Full-width dashed cut-out slips (`--copies 10`, `--per-page 5` default) with `64px` `OPENPGP4FPR:` QR codes (`-m 4` quiet zone and `shape-rendering="crispEdges"`).
  - CLI options: positional emails, `-f/--file`, `-o/--output`, `-k/--keyserver`, `--copies`, `--per-page`, `--owner`, `--title`, `--strict`, and `-V/--version`.
- **Documentation & Project Governance**:
  - Added English `README.md` with usage examples, CLI reference, security notes, and PayPal/PIX support details (`pix_qr.png`).
  - Added `LICENSE` (GNU GPLv3), `AUTHORS.md`, `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`, `DEVELOPMENT_PHILOSOPHY.md`, `SECURITY.md`, `TECH_STACK.md`, and `CHANGELOG.md`.
