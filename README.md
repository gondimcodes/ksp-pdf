# ksp-pdf

**ksp-pdf** (`v1.0.0`) is a zero-Python-dependency CLI tool that queries public OpenPGP keys by email address from a keyserver (`https://keys.openpgp.org` by default, or any HKP/HKPS server) and generates a printable A4 **Key Signing Party (KSP)** PDF containing:

* **Page 1 — Full Verification Sheet:** Key holder details, algorithm & capability flags, creation/expiration dates, Long Key ID, full spaced 40-character fingerprint, `OPENPGP4FPR:` QR codes (readable by OpenKeychain and Kleopatra), in-person verification checkboxes, and post-event signing instructions.
* **Pages 2+ — Cut-Out Slips:** Full-width dashed slips (5 per A4 sheet, 10 copies by default) with compact fingerprints and `OPENPGP4FPR:` QR codes ready to cut and hand out at KSP events.

---

### ☕ Support the Project

If **ksp-pdf** is useful for your OpenPGP workflows or Key Signing Party events, consider supporting the continuous development and maintenance of the tool:

#### 🌐 Donate via PayPal (International / Credit Card)
[![Donate with PayPal](https://img.shields.io/badge/Donate-PayPal-00457C?style=for-the-badge&logo=paypal&logoColor=white)](https://www.paypal.com/donate/?business=7LD8SPXNF2KH2&no_recurring=0&item_name=Support+ksp-pdf+development&currency_code=BRL)

#### ⚡ Donate via PIX (Brazil - Instant Payment)

<img src="pix_qr.png" width="220" alt="PIX QR Code — gondim@gmail.com" />

* **PIX Key (Email):** `gondim@gmail.com`
* **Beneficiary:** Marcelo Gondim

<details>
<summary>📋 <i>Click to reveal and copy the raw <b>PIX Copy and Paste code</b> (EMV payload)</i></summary>

```text
00020126380014br.gov.bcb.pix0116gondim@gmail.com5204000053039865802BR5914MARCELO GONDIM6014RIO DE JANEIRO62070503***6304AF6F
```
</details>

---

## ⚙️ Requirements

`ksp_pdf.py` uses **Python 3 standard library only** (`pip install` / virtualenvs are not required). You only need these standard Linux CLI tools installed in `PATH`:

* **Python 3.10+** (`python3`)
* **GnuPG** (`gpg`) — parses OpenPGP keys inside an ephemeral isolated `GNUPGHOME` without touching your `~/.gnupg`
* **qrencode** (`qrencode`) — generates crisp SVG `OPENPGP4FPR:` QR codes
* **Google Chrome or Chromium** (`google-chrome`, `chromium`, or `chromium-browser`) — renders the A4 PDF headlessly

Example installation on Debian/Ubuntu:

```bash
sudo apt install python3 gnupg qrencode chromium
```

---

## 🚀 Usage

Make sure `ksp_pdf.py` is executable (or invoke it with `python3`):

```bash
chmod +x ksp_pdf.py
```

### 1. Query Emails Directly from CLI

```bash
./ksp_pdf.py alice@example.org bob@example.com -o ksp-handout.pdf
```

### 2. Read Emails from a File

Create an `emails.txt` file (one address per line; empty lines and `#` comments are ignored):

```text
# Personal & corporate identities
alice@example.org
alice@company.example
alice@isp.example
```

Run:

```bash
./ksp_pdf.py -f emails.txt -o ksp-alice-2026.pdf
```

### 3. Customize Cut-Out Slips, Keyserver, and Headers

```bash
# Generate 15 cut-out slips (3 sheets of 5) using a custom HKPS keyserver
./ksp_pdf.py -f emails.txt --copies 15 --keyserver hkps://keyserver.ubuntu.com -o ksp-ubuntu.pdf

# Generate only Page 1 (no cut-out slips) and fail if any email is missing
./ksp_pdf.py -f emails.txt --copies 0 --strict -o ksp-sheet-only.pdf

# Override header title and owner name
./ksp_pdf.py -f emails.txt --title "DebConf KSP 2026" --owner "Alice Example"
```

---

## 📄 Example Output

Download the sample 3-page A4 PDF generated with fictitious keys (`Alice Example`): **[examples/ksp-alice-2026.pdf](examples/ksp-alice-2026.pdf)**

### Page 1 — Full Verification Sheet
![Example Page 1 — Full Verification Sheet](examples/example-page-1.png)

### Pages 2 & 3 — Printable Cut-Out Slips (5 per A4 sheet)
![Example Page 2 — Cut-Out Slips](examples/example-page-2.png)

---

## 📖 CLI Options Reference

| Flag | Default | Description |
| :--- | :--- | :--- |
| `emails` | `—` | Positional list of email addresses to query |
| `-f`, `--file` | `None` | Text file containing one email address per line |
| `-o`, `--output` | `ksp-keys-YYYY-MM-DD.pdf` | Output PDF file path |
| `-k`, `--keyserver` | `https://keys.openpgp.org` | Keyserver URL (uses VKS `/vks/v1/by-email/` for `keys.openpgp.org`, HKP `/pks/lookup` for others) |
| `--copies` | `10` | Number of cut-out slips to generate (`0` disables slip pages) |
| `--per-page` | `5` (auto-scales for `> 3` keys) | Number of cut-out slips per A4 page |
| `--owner` | Auto-detected from UIDs | Owner name displayed in the document header |
| `--title` | `Key Signing Party (KSP)` | Main document title |
| `--strict` | `False` | Abort with exit code `1` if any requested email is not found |
| `-V`, `--version` | `—` | Print version, date, and authors |
| `-h`, `--help` | `—` | Show help message |

---

## 🔒 Security & Privacy Notes

* **Zero local keyring mutation:** Every downloaded public key is imported into a temporary `GNUPGHOME` (`tempfile.TemporaryDirectory`) that is wiped immediately after extracting metadata. Your personal `~/.gnupg` keyring is never read or modified.
* **Key selection:** If an HKP server returns multiple certificates for an email, `ksp_pdf.py` prioritizes active (non-revoked, non-expired) certificates ordered by newest creation timestamp, and logs a warning to `stderr` if only a revoked or expired key is available.
* **`OPENPGP4FPR:` QR codes:** Built-in smartphone camera apps often report *"no usable data found"* for `OPENPGP4FPR:` URIs. Scan the QR codes directly from inside **OpenKeychain** (Android) or **Kleopatra** (Desktop).

---

## 👥 Authors & Version

* **Version:** `1.0.0` (`2026-12-05`)
* **Authors:** Marcelo Gondim, Daemon
