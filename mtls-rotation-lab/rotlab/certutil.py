"""Certificate / PEM helpers built only on the Python standard library.

No ``cryptography`` package is required: PEM blocks are split manually and
X.509 metadata is read through ``ssl._ssl._test_decode_cert`` (the same decoder
used by the stdlib test suite) plus a hand-rolled DER SHA-256 fingerprint.
"""
from __future__ import annotations

import base64
import hashlib
import json
import ssl
import tempfile
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_STATE = PROJECT_ROOT / "state"


def pem_blocks(path: str | Path) -> list[str]:
    """Return the individual PEM CERTIFICATE blocks in a bundle file."""
    text = Path(path).read_text()
    blocks: list[str] = []
    current: list[str] = []
    in_cert = False
    for line in text.splitlines():
        if line.startswith("-----BEGIN CERTIFICATE-----"):
            in_cert = True
            current = [line]
        elif line.startswith("-----END CERTIFICATE-----"):
            current.append(line)
            blocks.append("\n".join(current) + "\n")
            in_cert = False
            current = []
        elif in_cert:
            current.append(line)
    return blocks


def fingerprint_sha256_from_pem(pem_text: str) -> str:
    b64 = "".join(
        line for line in pem_text.splitlines()
        if not line.startswith("-----")
    )
    der = base64.b64decode(b64)
    return hashlib.sha256(der).hexdigest()


def cert_summary_from_pem(pem_text: str) -> dict[str, Any]:
    """Decode one PEM certificate block into a compact summary dict."""
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as tmp:
        tmp.write(pem_text)
        tmp_path = tmp.name
    try:
        decoded = ssl._ssl._test_decode_cert(tmp_path)  # type: ignore[attr-defined]
    finally:
        Path(tmp_path).unlink(missing_ok=True)
    return {
        "serial_hex": str(decoded.get("serialNumber", "")).upper(),
        "subject": decoded.get("subject"),
        "issuer": decoded.get("issuer"),
        "not_before": decoded.get("notBefore"),
        "not_after": decoded.get("notAfter"),
        "subject_alt_name": decoded.get("subjectAltName"),
        "fingerprint_sha256": fingerprint_sha256_from_pem(pem_text),
    }


def bundle_summaries(path: str | Path) -> list[dict[str, Any]]:
    return [cert_summary_from_pem(block) for block in pem_blocks(path)]


def load_manifest(pki_dir: str | Path) -> dict[str, Any]:
    return json.loads(Path(pki_dir, "manifest.json").read_text())


def manifest_by_serial(manifest: dict[str, Any]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for entry in manifest["entries"]:
        out[entry["serial_hex"].upper()] = entry
    return out


def describe_peer_cert(peer_cert: dict[str, Any] | None,
                      by_serial: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    """Enrich an ``SSLSocket.getpeercert()`` dict with manifest identity."""
    if not peer_cert:
        return None
    serial_hex = str(peer_cert.get("serialNumber", "")).upper()
    entry = by_serial.get(serial_hex)
    result = {
        "serial_hex": serial_hex,
        "subject": peer_cert.get("subject"),
        "issuer": peer_cert.get("issuer"),
        "not_after": peer_cert.get("notAfter"),
    }
    if entry:
        result.update({
            "kind": entry["kind"],
            "generation": entry["generation"],
            "node_id": entry.get("node_id"),
            "group": entry.get("group"),
            "server_id": entry.get("server_id"),
            "ca_id": entry.get("ca_id"),
            "fingerprint_sha256": entry.get("fingerprint_sha256"),
        })
    return result
