#!/usr/bin/env python3
"""ksp-pdf — Printable OpenPGP Key Signing Party (KSP) PDF sheet and cut-out slip generator.

Version: 1.0.0
Date: 2026-12-05
Authors: Marcelo Gondim, Daemon

Queries public OpenPGP keys by email from a keyserver (default:
https://keys.openpgp.org via VKS API, with HKP/HKPS support as well),
extracts key metadata with `gpg --with-colons` inside an ephemeral isolated
GNUPGHOME, and renders an A4 PDF containing full key cards and cut-out slips
with `OPENPGP4FPR:` QR codes.

Zero external Python dependencies (Python 3 standard library only).
System requirements: `gpg`, `qrencode`, and `google-chrome` (or `chromium`).
"""

from __future__ import annotations

__version__ = "1.0.0"
__authors__ = ["Marcelo Gondim", "Daemon"]
__date__ = "2026-12-05"

import argparse
import html
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

DEFAULT_KEYSERVER = "https://keys.openpgp.org"
HTTP_TIMEOUT_SECONDS = 15

ALGO_NAMES = {
    "1": "RSA",
    "2": "RSA",
    "3": "RSA",
    "16": "ElGamal",
    "17": "DSA",
    "18": "ECDH",
    "19": "ECDSA",
    "20": "ElGamal",
    "22": "EdDSA",
}

CURVE_NAMES = {
    "ed25519": "Ed25519",
    "cv25519": "Curve25519",
    "x25519": "Curve25519",
    "ed448": "Ed448",
    "cv448": "Curve448",
    "nistp256": "NIST P-256",
    "nistp384": "NIST P-384",
    "nistp521": "NIST P-521",
    "brainpoolp256r1": "Brainpool P-256",
    "brainpoolp384r1": "Brainpool P-384",
    "brainpoolp512r1": "Brainpool P-512",
}


@dataclass
class KeyRecord:
    """Public metadata extracted from an OpenPGP certificate."""

    email: str
    uid: str
    fpr: str
    key_id: str
    algo_desc: str
    created: str
    expires: str
    created_ts: int
    revoked: bool = False
    expired: bool = False
    subkeys_desc: list[str] = field(default_factory=list)

    @property
    def fpr_fmt(self) -> str:
        """Format fingerprint into 4-hex blocks (with double space in the middle)."""
        groups = [self.fpr[i : i + 4] for i in range(0, len(self.fpr), 4)]
        if len(groups) == 10:
            left = " ".join(groups[:5])
            right = " ".join(groups[5:])
            return f"{left}&nbsp;&nbsp;{right}"
        return " ".join(groups)

    @property
    def full_algo(self) -> str:
        if self.subkeys_desc:
            return f"{self.algo_desc} + {' + '.join(self.subkeys_desc)}"
        return self.algo_desc

    @property
    def owner_name(self) -> str:
        match = re.match(r"^\s*([^<(]+?)\s*(?:<|\(|$)", self.uid)
        return match.group(1).strip() if match else self.uid


def find_browser() -> str | None:
    """Locate an available Chrome/Chromium binary for headless PDF rendering."""
    for candidate in ("google-chrome", "chromium", "chromium-browser"):
        path = shutil.which(candidate)
        if path:
            return path
    return None


def check_system_tools() -> str:
    """Validate that required system CLI tools are available in PATH."""
    missing = [tool for tool in ("gpg", "qrencode") if not shutil.which(tool)]
    browser = find_browser()
    if not browser:
        missing.append("google-chrome (or chromium)")
    if missing:
        raise RuntimeError(
            "Missing required system tools: " + ", ".join(missing)
        )
    return browser


def normalize_keyserver_base(keyserver: str) -> str:
    """Normalize hkp/hkps schemes to http/https without trailing slash."""
    ks = keyserver.strip().rstrip("/")
    if ks.startswith("hkps://"):
        return "https://" + ks[len("hkps://") :]
    if ks.startswith("hkp://"):
        return "http://" + ks[len("hkp://") :]
    if "://" not in ks:
        return "https://" + ks
    return ks


def fetch_key_from_server(email: str, keyserver: str) -> bytes:
    """Download the ASCII-armored public key block from a keyserver."""
    base = normalize_keyserver_base(keyserver)
    encoded_email = urllib.parse.quote(email, safe="")

    # keys.openpgp.org uses the VKS API; other servers use standard HKP /pks/lookup.
    if "keys.openpgp.org" in urllib.parse.urlparse(base).netloc.lower():
        url = f"{base}/vks/v1/by-email/{encoded_email}"
    else:
        query = urllib.parse.urlencode({"op": "get", "options": "mr", "search": email})
        url = f"{base}/pks/lookup?{query}"

    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": f"ksp-pdf/{__version__} (+https://keys.openpgp.org)",
            "Accept": "application/pgp-keys, text/plain, */*",
        },
    )

    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECONDS) as resp:
                data = resp.read()
                if b"BEGIN PGP PUBLIC KEY BLOCK" not in data:
                    raise RuntimeError(
                        f"Unexpected server response for {email} (no PGP key block)."
                    )
                return data
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                raise KeyError(
                    f"Key not found or email unverified on server for: {email}"
                ) from exc
            if exc.code == 429 and attempt < 2:
                retry_after = exc.headers.get("Retry-After", "5")
                wait_s = max(1, min(30, int(retry_after) if retry_after.isdigit() else 5))
                print(
                    f"[warning] Rate limited (HTTP 429) for {email}; waiting {wait_s}s...",
                    file=sys.stderr,
                )
                time.sleep(wait_s)
                continue
            raise RuntimeError(
                f"HTTP {exc.code} error querying {email} on {base}: {exc.reason}"
            ) from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"Network error querying {base}: {exc.reason}") from exc

    raise RuntimeError(f"Exceeded retry attempts querying {email} on {base}")


def format_algo(bits: str, algo_id: str, curve: str, caps: str) -> str:
    """Format algorithm name and capability flags (e.g. 'Ed25519 [SC]')."""
    curve_clean = curve.strip()
    if curve_clean:
        base = CURVE_NAMES.get(curve_clean.lower(), curve_clean)
    else:
        algo_name = ALGO_NAMES.get(algo_id, f"Algo({algo_id})")
        base = f"{algo_name} {bits}" if algo_name in ("RSA", "DSA", "ElGamal") and bits else algo_name

    # Lowercase capability letters represent the capabilities of that specific key/subkey.
    flag_chars = [ch.upper() for ch in caps if ch in ("s", "c", "e", "a")]
    seen: set[str] = set()
    flags = "".join(c for c in flag_chars if not (c in seen or seen.add(c)))
    return f"{base} [{flags}]" if flags else base


def ts_to_date(ts_str: str, default: str = "No expiration") -> str:
    """Convert Unix timestamp string to YYYY-MM-DD."""
    if not ts_str or ts_str == "0":
        return default
    try:
        return datetime.fromtimestamp(int(ts_str)).strftime("%Y-%m-%d")
    except ValueError:
        return default


def parse_keys_with_gpg(key_blobs: list[tuple[str, bytes]]) -> list[KeyRecord]:
    """Import PGP key blocks in an isolated temporary GNUPGHOME and parse --with-colons."""
    results: list[KeyRecord] = []

    with tempfile.TemporaryDirectory(prefix="ksp-gpg-") as tmpdir:
        os.chmod(tmpdir, 0o700)
        env = os.environ.copy()
        env["GNUPGHOME"] = tmpdir

        for email, blob in key_blobs:
            # Clear temporary keyring between lookups so keys from different emails never mix.
            for item in Path(tmpdir).iterdir():
                if item.is_dir():
                    shutil.rmtree(item, ignore_errors=True)
                else:
                    item.unlink(missing_ok=True)

            imp = subprocess.run(
                ["gpg", "--batch", "--quiet", "--import"],
                input=blob,
                env=env,
                capture_output=True,
                check=False,
            )
            if imp.returncode != 0:
                stderr = imp.stderr.decode("utf-8", errors="replace").strip()
                raise RuntimeError(f"Failed to import key for {email}: {stderr}")

            listed = subprocess.run(
                ["gpg", "--batch", "--with-colons", "--list-keys"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            parsed = parse_colons_output(listed.stdout, email)
            if not parsed:
                raise RuntimeError(f"No valid public key extracted for {email}.")

            # Prefer active (non-revoked, non-expired) and newest key.
            parsed.sort(key=lambda k: (not k.revoked, not k.expired, k.created_ts), reverse=True)
            chosen = parsed[0]
            if chosen.revoked or chosen.expired:
                status = "REVOKED" if chosen.revoked else "EXPIRED"
                print(
                    f"[warning] Selected key for {email} ({chosen.fpr}) is {status}.",
                    file=sys.stderr,
                )
            results.append(chosen)

    return results


def parse_colons_output(output: str, target_email: str) -> list[KeyRecord]:
    """Parse GnuPG `--with-colons` listing output."""
    records: list[KeyRecord] = []
    current: KeyRecord | None = None
    expecting_primary_fpr = False
    candidate_uids: list[str] = []
    target_lower = target_email.lower()

    def finalize_current() -> None:
        nonlocal current, candidate_uids
        if current is None:
            return
        matched_uid = next(
            (u for u in candidate_uids if f"<{target_lower}>" in u.lower()),
            next((u for u in candidate_uids if target_lower in u.lower()), None),
        )
        if matched_uid:
            current.uid = matched_uid
        elif candidate_uids:
            current.uid = candidate_uids[0]
        if current.fpr:
            records.append(current)
        current = None
        candidate_uids = []

    for line in output.splitlines():
        fields = line.split(":")
        rtype = fields[0]

        if rtype == "pub":
            finalize_current()
            validity = fields[1] if len(fields) > 1 else ""
            bits = fields[2] if len(fields) > 2 else ""
            algo_id = fields[3] if len(fields) > 3 else ""
            key_id = fields[4] if len(fields) > 4 else ""
            created_str = fields[5] if len(fields) > 5 else ""
            expires_str = fields[6] if len(fields) > 6 else ""
            caps = fields[11] if len(fields) > 11 else ""
            curve = fields[16] if len(fields) > 16 else ""
            created_ts = int(created_str) if created_str.isdigit() else 0

            current = KeyRecord(
                email=target_email,
                uid=target_email,
                fpr="",
                key_id=key_id,
                algo_desc=format_algo(bits, algo_id, curve, caps),
                created=ts_to_date(created_str, default="-"),
                expires=ts_to_date(expires_str, default="No expiration"),
                created_ts=created_ts,
                revoked=("r" in validity),
                expired=("e" in validity),
            )
            expecting_primary_fpr = True
            candidate_uids = []

        elif rtype == "fpr" and current is not None and expecting_primary_fpr:
            current.fpr = (fields[9] if len(fields) > 9 else "").upper()
            if not current.key_id and len(current.fpr) >= 16:
                current.key_id = current.fpr[-16:]
            expecting_primary_fpr = False

        elif rtype == "uid" and current is not None:
            uid_validity = fields[1] if len(fields) > 1 else ""
            uid_text = fields[9] if len(fields) > 9 else ""
            if "r" not in uid_validity and uid_text:
                candidate_uids.append(uid_text)

        elif rtype == "sub" and current is not None:
            expecting_primary_fpr = False
            sub_validity = fields[1] if len(fields) > 1 else ""
            if "r" in sub_validity or "e" in sub_validity:
                continue
            bits = fields[2] if len(fields) > 2 else ""
            algo_id = fields[3] if len(fields) > 3 else ""
            caps = fields[11] if len(fields) > 11 else ""
            curve = fields[16] if len(fields) > 16 else ""
            sub_desc = format_algo(bits, algo_id, curve, caps)
            if sub_desc not in current.subkeys_desc:
                current.subkeys_desc.append(sub_desc)

    finalize_current()
    return records


def make_qr_svg(fpr: str) -> str:
    """Generate inline SVG QR code for the standard OPENPGP4FPR:<FPR> URI."""
    payload = f"OPENPGP4FPR:{fpr}"
    res = subprocess.run(
        ["qrencode", "-t", "SVG", "-m", "4", "-l", "M", "-o", "-", payload],
        check=True,
        capture_output=True,
        text=True,
    )
    lines = [
        ln.replace("<svg ", '<svg shape-rendering="crispEdges" ')
        for ln in res.stdout.splitlines()
        if not ln.strip().startswith("<?xml") and not ln.strip().startswith("<!DOCTYPE")
    ]
    return "\n".join(lines)


def short_label_for_email(email: str) -> str:
    """Extract a short domain label shown below each compact QR code."""
    domain = email.split("@")[-1].lower()
    if domain == "gmail.com":
        return "Gmail"
    first = domain.split(".")[0]
    return first[:12].upper() if len(first) <= 4 else first[:12].capitalize()


def render_page1_cards(keys: list[KeyRecord], qr_cache: dict[str, str]) -> str:
    """Render full key verification cards for Page 1."""
    cards = []
    for k in keys:
        qr = qr_cache[k.fpr]
        domain_tag = html.escape(k.email.split("@")[-1])
        cards.append(
            f"""
            <section class="key-card">
              <div class="key-main">
                <div class="key-header">
                  <span class="badge">{domain_tag}</span>
                  <span class="meta">Algorithm: <strong>{html.escape(k.full_algo)}</strong></span>
                  <span class="meta">Validity: <strong>{html.escape(k.created)}</strong> to <strong>{html.escape(k.expires)}</strong></span>
                </div>
                <div class="uid">{html.escape(k.uid)}</div>
                <div class="fpr-box">
                  <div class="fpr-label">FULL FINGERPRINT (LONG KEY ID: 0x{html.escape(k.key_id)})</div>
                  <div class="fpr-value">{k.fpr_fmt}</div>
                </div>
                <div class="checks">
                  <label><span class="box"></span> Government photo ID verified</label>
                  <label><span class="box"></span> Fingerprint verified character-by-character</label>
                </div>
              </div>
              <div class="qr-wrap" title="OPENPGP4FPR:{html.escape(k.fpr)}">
                {qr}
                <div class="qr-cap">OPENPGP4FPR<br>(OpenKeychain / Kleopatra)</div>
              </div>
            </section>
            """
        )
    return "\n".join(cards)


def render_slip_pages(
    keys: list[KeyRecord],
    qr_cache: dict[str, str],
    owner_label: str,
    keyserver_display: str,
    copies: int,
    per_page: int,
) -> str:
    """Render full-width cut-out slip pages."""
    if copies <= 0:
        return ""

    pages = []
    total_pages = (copies + per_page - 1) // per_page
    remaining = copies

    for page_idx in range(1, total_pages + 1):
        count = min(per_page, remaining)
        remaining -= count
        slips = []
        for _ in range(count):
            rows = []
            qrs = []
            for k in keys:
                rows.append(
                    f"""
                    <div class="slip-info-row">
                      <div class="slip-email">{html.escape(k.email)} <span class="slip-exp">(exp. {html.escape(k.expires)})</span></div>
                      <div class="slip-fpr">{k.fpr_fmt}</div>
                    </div>
                    """
                )
                qrs.append(
                    f"""
                    <div class="slip-qr-item">
                      {qr_cache[k.fpr]}
                      <span>{html.escape(short_label_for_email(k.email))}</span>
                    </div>
                    """
                )
            slips.append(
                f"""
                <article class="slip">
                  <div class="slip-head">
                    <div>
                      <strong>{html.escape(owner_label)}</strong>
                      <span class="slip-sub">KSP OpenPGP</span>
                    </div>
                    <div class="slip-check">
                      <span>&#9744; ID OK</span>
                      <span>&#9744; FPR OK</span>
                    </div>
                  </div>
                  <div class="slip-body">
                    <div class="slip-rows">
                      {"".join(rows)}
                    </div>
                    <div class="slip-qrs">
                      {"".join(qrs)}
                    </div>
                  </div>
                  <div class="slip-foot">
                    Fetch: <code>gpg --keyserver {html.escape(keyserver_display)} --recv-keys &lt;FPR&gt;</code> &bull;
                    Sign: <code>gpg --ask-cert-level --sign-key &lt;FPR&gt;</code>
                  </div>
                </article>
                """
            )

        pages.append(
            f"""
            <div class="page page-break">
              <p class="cut-title">&#9986; KSP Cut-Out Slips &mdash; Sheet {page_idx}/{total_pages} ({count} copies per A4 sheet) &#9986;</p>
              <div class="slip-grid">
                {"".join(slips)}
              </div>
            </div>
            """
        )

    return "\n".join(pages)


def build_html(
    keys: list[KeyRecord],
    owner_label: str,
    title: str,
    keyserver: str,
    copies: int,
    per_page: int,
) -> str:
    """Build the full HTML document for A4 PDF rendering."""
    today = datetime.now().strftime("%Y-%m-%d")
    ks_host = urllib.parse.urlparse(normalize_keyserver_base(keyserver)).netloc or keyserver
    keyserver_display = f"hkps://{ks_host}" if not keyserver.startswith(("http://", "hkp://")) else keyserver
    qr_cache = {k.fpr: make_qr_svg(k.fpr) for k in keys}

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{html.escape(title)} - {html.escape(owner_label)}</title>
<style>
  @page {{
    size: A4 portrait;
    margin: 10mm;
  }}
  * {{
    box-sizing: border-box;
  }}
  body {{
    margin: 0;
    font-family: "Liberation Sans", "DejaVu Sans", Arial, sans-serif;
    color: #111827;
    font-size: 9.5pt;
    line-height: 1.35;
  }}
  .page {{
    width: 100%;
  }}
  .page-break {{
    page-break-before: always;
  }}
  .doc-header {{
    border-bottom: 2px solid #0f172a;
    padding-bottom: 8px;
    margin-bottom: 12px;
    display: flex;
    justify-content: space-between;
    align-items: flex-end;
  }}
  .doc-header h1 {{
    margin: 0;
    font-size: 14.5pt;
    letter-spacing: -0.02em;
    color: #0f172a;
  }}
  .doc-header .subtitle {{
    margin: 2px 0 0 0;
    font-size: 9.5pt;
    color: #475569;
  }}
  .doc-header .date-box {{
    text-align: right;
    font-size: 8.5pt;
    color: #334155;
  }}
  .key-card {{
    border: 1px solid #cbd5e1;
    border-left: 4px solid #0f172a;
    border-radius: 4px;
    padding: 10px 12px;
    margin-bottom: 10px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 14px;
    background: #ffffff;
    page-break-inside: avoid;
  }}
  .key-main {{
    flex: 1;
    min-width: 0;
  }}
  .key-header {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
    margin-bottom: 5px;
    font-size: 7.7pt;
    color: #334155;
  }}
  .badge {{
    background: #0f172a;
    color: #ffffff;
    font-weight: 700;
    padding: 2px 7px;
    border-radius: 3px;
    font-size: 7.8pt;
    text-transform: uppercase;
    letter-spacing: 0.03em;
  }}
  .uid {{
    font-size: 11pt;
    font-weight: 700;
    color: #0f172a;
    margin-bottom: 7px;
    word-break: break-word;
  }}
  .fpr-box {{
    background: #f8fafc;
    border: 1px solid #e2e8f0;
    border-radius: 3px;
    padding: 6px 9px;
    margin-bottom: 7px;
  }}
  .fpr-label {{
    font-size: 7pt;
    font-weight: 700;
    color: #64748b;
    letter-spacing: 0.04em;
    margin-bottom: 2px;
  }}
  .fpr-value {{
    font-family: "Liberation Mono", "DejaVu Sans Mono", monospace;
    font-size: 10.5pt;
    font-weight: 700;
    color: #0f172a;
    letter-spacing: 0.02em;
  }}
  .checks {{
    display: flex;
    gap: 16px;
    font-size: 8.5pt;
    color: #1e293b;
  }}
  .checks label {{
    display: inline-flex;
    align-items: center;
    gap: 5px;
  }}
  .box {{
    display: inline-block;
    width: 11px;
    height: 11px;
    border: 1.4px solid #0f172a;
    border-radius: 1.5px;
  }}
  .qr-wrap {{
    width: 102px;
    text-align: center;
    flex-shrink: 0;
  }}
  .qr-wrap svg {{
    width: 96px;
    height: 96px;
    display: block;
    margin: 0 auto;
  }}
  .qr-cap {{
    font-size: 6.5pt;
    color: #64748b;
    margin-top: 2px;
    letter-spacing: 0.04em;
  }}
  .instructions {{
    border: 1px solid #cbd5e1;
    background: #f8fafc;
    border-radius: 4px;
    padding: 10px 12px;
    margin-top: 10px;
    page-break-inside: avoid;
  }}
  .instructions h2 {{
    margin: 0 0 6px 0;
    font-size: 10pt;
    color: #0f172a;
  }}
  .instructions ol {{
    margin: 0;
    padding-left: 18px;
    font-size: 8.5pt;
  }}
  .instructions li {{
    margin-bottom: 4px;
  }}
  code {{
    font-family: "Liberation Mono", "DejaVu Sans Mono", monospace;
    font-size: 8pt;
    background: #e2e8f0;
    padding: 1px 4px;
    border-radius: 2px;
  }}
  .cut-title {{
    font-size: 8.8pt;
    font-weight: 700;
    color: #475569;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    margin: 0 0 6px 0;
    text-align: center;
  }}
  .slip-grid {{
    display: grid;
    grid-template-columns: 1fr;
    gap: 8px;
  }}
  .slip {{
    border: 1.2px dashed #64748b;
    border-radius: 4px;
    padding: 7px 10px;
    background: #ffffff;
    page-break-inside: avoid;
  }}
  .slip-head {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    border-bottom: 1px solid #cbd5e1;
    padding-bottom: 3px;
    margin-bottom: 5px;
    font-size: 8.8pt;
  }}
  .slip-sub {{
    margin-left: 8px;
    font-size: 7.8pt;
    color: #475569;
  }}
  .slip-check {{
    display: flex;
    gap: 10px;
    font-size: 7.8pt;
    font-weight: 600;
  }}
  .slip-body {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 10px;
    margin: 4px 0;
  }}
  .slip-rows {{
    flex: 1;
    min-width: 0;
  }}
  .slip-info-row {{
    margin-bottom: 4px;
  }}
  .slip-info-row:last-child {{
    margin-bottom: 0;
  }}
  .slip-qrs {{
    display: flex;
    gap: 6px;
    flex-shrink: 0;
  }}
  .slip-qr-item {{
    text-align: center;
  }}
  .slip-qr-item svg {{
    width: 64px;
    height: 64px;
    display: block;
    border: 1px solid #e2e8f0;
  }}
  .slip-qr-item span {{
    display: block;
    font-size: 6.5pt;
    font-weight: 700;
    color: #334155;
    margin-top: 2px;
  }}
  .slip-email {{
    font-size: 7.8pt;
    font-weight: 700;
    color: #0f172a;
    line-height: 1.2;
  }}
  .slip-exp {{
    font-weight: 400;
    color: #475569;
    font-size: 7.2pt;
  }}
  .slip-fpr {{
    font-family: "Liberation Mono", "DejaVu Sans Mono", monospace;
    font-size: 8.8pt;
    font-weight: 700;
    color: #1e293b;
    line-height: 1.25;
  }}
  .slip-foot {{
    border-top: 1px solid #e2e8f0;
    margin-top: 3px;
    padding-top: 3px;
    font-size: 7pt;
    color: #475569;
  }}
  .slip-foot code {{
    font-size: 6.8pt;
  }}
</style>
</head>
<body>
  <div class="page">
    <header class="doc-header">
      <div>
        <h1>{html.escape(title)} &mdash; OpenPGP Key Sheet</h1>
        <p class="subtitle">Owner: <strong>{html.escape(owner_label)}</strong></p>
      </div>
      <div class="date-box">
        Issued: <strong>{today}</strong><br>
        Keyserver: <strong>{html.escape(keyserver_display)}</strong>
      </div>
    </header>

    {render_page1_cards(keys, qr_cache)}

    <section class="instructions">
      <h2>Verification and Signing Protocol (Post-Event)</h2>
      <ol>
        <li><strong>In person:</strong> inspect the owner's official photo ID and verify the full fingerprints above character-by-character (or scan the <code>OPENPGP4FPR</code> QR code via OpenKeychain/Kleopatra).</li>
        <li><strong>Import key:</strong> <code>gpg --keyserver {html.escape(keyserver_display)} --recv-keys FULL_FINGERPRINT</code></li>
        <li><strong>Verify and sign:</strong> <code>gpg --fingerprint FULL_FINGERPRINT</code> then <code>gpg --ask-cert-level --sign-key FULL_FINGERPRINT</code></li>
        <li><strong>Return signature to owner:</strong> export with <code>gpg --armor --export FULL_FINGERPRINT &gt; signed.asc</code> and email it encrypted to the respective key address (<code>keys.openpgp.org</code> strips third-party signatures by design; alternatively use <code>caff</code>).</li>
      </ol>
    </section>
  </div>

  {render_slip_pages(keys, qr_cache, owner_label, keyserver_display, copies, per_page)}
</body>
</html>
"""


def collect_emails(cli_emails: list[str], file_path: Path | None) -> list[str]:
    """Merge and deduplicate email addresses from CLI args and optional input file."""
    raw: list[str] = list(cli_emails)
    if file_path is not None:
        text = file_path.read_text(encoding="utf-8")
        for line in text.splitlines():
            clean = line.strip()
            if clean and not clean.startswith("#"):
                raw.append(clean)

    seen: set[str] = set()
    unique: list[str] = []
    for item in raw:
        norm = item.strip()
        if not norm or "@" not in norm:
            raise ValueError(f"Invalid email address: {item!r}")
        key = norm.lower()
        if key not in seen:
            seen.add(key)
            unique.append(norm)
    return unique


def render_pdf(html_content: str, output_pdf: Path, browser_bin: str) -> None:
    """Write temporary HTML and render an A4 PDF via headless Chrome/Chromium."""
    output_pdf.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="ksp-html-") as tmpdir:
        html_path = Path(tmpdir) / "ksp.html"
        html_path.write_text(html_content, encoding="utf-8")
        subprocess.run(
            [
                browser_bin,
                "--headless",
                "--disable-gpu",
                "--no-pdf-header-footer",
                f"--print-to-pdf={output_pdf.resolve()}",
                html_path.as_uri(),
            ],
            check=True,
            capture_output=True,
        )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="ksp-pdf",
        description="Query OpenPGP public keys by email on a keyserver and generate a printable KSP PDF with QR codes.",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"ksp-pdf {__version__} ({__date__}) — Authors: {', '.join(__authors__)}",
    )
    parser.add_argument(
        "emails",
        nargs="*",
        help="Email addresses to query on the keyserver.",
    )
    parser.add_argument(
        "-f",
        "--file",
        type=Path,
        default=None,
        help="Text file with one email address per line (# comments ignored).",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=Path(f"ksp-keys-{datetime.now().strftime('%Y-%m-%d')}.pdf"),
        help="Output PDF file path (default: ksp-keys-YYYY-MM-DD.pdf).",
    )
    parser.add_argument(
        "-k",
        "--keyserver",
        default=DEFAULT_KEYSERVER,
        help=f"VKS/HKP keyserver URL (default: {DEFAULT_KEYSERVER}).",
    )
    parser.add_argument(
        "--copies",
        type=int,
        default=10,
        help="Number of cut-out slips in the PDF (default: 10; 0 to omit).",
    )
    parser.add_argument(
        "--per-page",
        type=int,
        default=None,
        help="Cut-out slips per A4 page (default: 5 for up to 3 keys, auto-adjusted for more keys).",
    )
    parser.add_argument(
        "--owner",
        default=None,
        help="Key holder name in header (default: detected from UIDs).",
    )
    parser.add_argument(
        "--title",
        default="Key Signing Party (KSP)",
        help="Main document title (default: 'Key Signing Party (KSP)').",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Abort if any email in the list is not found on the keyserver.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        emails = collect_emails(args.emails, args.file)
    except (OSError, ValueError) as exc:
        print(f"Invalid arguments: {exc}", file=sys.stderr)
        return 2

    if not emails:
        print("Provide at least one email address via positional arguments or --file.", file=sys.stderr)
        return 2

    try:
        browser_bin = check_system_tools()
    except RuntimeError as exc:
        print(f"Environment error: {exc}", file=sys.stderr)
        return 2

    blobs: list[tuple[str, bytes]] = []
    for email in emails:
        print(f"[query] {email} on {args.keyserver} ...", file=sys.stderr)
        try:
            blob = fetch_key_from_server(email, args.keyserver)
            blobs.append((email, blob))
        except KeyError as exc:
            print(f"[warning] {exc}", file=sys.stderr)
            if args.strict:
                return 1
        except RuntimeError as exc:
            print(f"[error] {exc}", file=sys.stderr)
            return 1

    if not blobs:
        print("No keys found to generate PDF.", file=sys.stderr)
        return 1

    try:
        keys = parse_keys_with_gpg(blobs)
    except RuntimeError as exc:
        print(f"[error] {exc}", file=sys.stderr)
        return 1

    owners = list(dict.fromkeys(k.owner_name for k in keys))
    owner_label = args.owner or (owners[0] if len(owners) == 1 else "Multiple Owners")

    if args.per_page is not None:
        per_page = max(1, args.per_page)
    else:
        # Up to 3 keys fit comfortably at 5 slips/sheet; more keys scale down to avoid page splits.
        per_page = 5 if len(keys) <= 3 else max(1, 15 // len(keys))

    html_content = build_html(
        keys=keys,
        owner_label=owner_label,
        title=args.title,
        keyserver=args.keyserver,
        copies=max(0, args.copies),
        per_page=per_page,
    )

    try:
        render_pdf(html_content, args.output, browser_bin)
    except subprocess.CalledProcessError as exc:
        err = exc.stderr.decode("utf-8", errors="replace") if exc.stderr else str(exc)
        print(f"[error] Failed to generate PDF via {browser_bin}: {err}", file=sys.stderr)
        return 1

    print(f"Generated PDF with {len(keys)} key(s) and {max(0, args.copies)} slip(s): {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
