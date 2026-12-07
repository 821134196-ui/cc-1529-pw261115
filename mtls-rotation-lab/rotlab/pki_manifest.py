#!/usr/bin/env python3
"""Build manifest.json for the generated PKI.

Usage: python3 -I pki_manifest.py <pki-dir> > manifest.json

For every certificate under <pki-dir> it records the identity metadata
(role, node id, group, generation) derived from its path and the authoritative
X.509 serial/subject/fingerprint read with the openssl CLI.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path


def openssl_text(args: list[str]) -> str:
    out = subprocess.run(
        ["openssl", "x509", "-noout", *args],
        check=True, capture_output=True, text=True,
    )
    return out.stdout


def cert_info(cert: Path) -> dict:
    serial = openssl_text(["-serial", "-in", str(cert)]).strip().split("=", 1)[1]
    subject = openssl_text(["-subject", "-nameopt", "RFC2253", "-in", str(cert)]).strip()
    fingerprint = openssl_text(["-fingerprint", "-sha256", "-in", str(cert)]).strip().split("=", 1)[1]
    enddate = openssl_text(["-enddate", "-in", str(cert)]).strip().split("=", 1)[1]
    return {
        "serial_dec": str(int(serial, 16)) if all(c in "0123456789ABCDEFabcdef" for c in serial) else serial,
        "serial_hex": serial.upper(),
        "subject_rfc2253": subject.split("=", 1)[1],
        "fingerprint_sha256": fingerprint.replace(":", ""),
        "not_after": enddate,
    }


def main() -> int:
    pki = Path(sys.argv[1]).resolve()
    entries: list[dict] = []

    def add(kind: str, gen: str, cert: Path, **meta) -> None:
        info = cert_info(cert)
        entries.append({
            "kind": kind,                 # ca | server | client
            "generation": gen,            # v1 (old) | v2 (new)
            "cert_path": str(cert),
            **meta,
            **info,
        })

    add("ca", "v1", pki / "ca-old/ca.crt.pem", ca_id="ca-old", cn="Lab Rotation Old CA (v1)")
    add("ca", "v2", pki / "ca-new/ca.crt.pem", ca_id="ca-new", cn="Lab Rotation New CA (v2)")

    add("server", "v1", pki / "server/old/server.crt.pem", server_id="server-old")
    add("server", "v2", pki / "server/new/server.crt.pem", server_id="server-new")

    groups = {"c01": "g-canary", "c02": "g-canary",
              "c03": "g-core", "c04": "g-core", "c05": "g-core", "c06": "g-core",
              "c07": "g-late", "c08": "g-late"}
    for cid, group in groups.items():
        for gen, tag in (("v1", "old"), ("v2", "new")):
            add("client", gen, pki / "clients" / cid / tag / "client.crt.pem",
                node_id=cid, group=group)

    manifest = {
        "version": 1,
        "note": "serial keys are decimal strings matching SSLSocket.getpeercert()['serialNumber'] normalization",
        "groups": groups,
        "trust_bundles": {
            "server_client_old": str(pki / "trust/server-client-old.pem"),
            "server_client_dual": str(pki / "trust/server-client-dual.pem"),
            "server_client_new": str(pki / "trust/server-client-new.pem"),
            "client_server_old": str(pki / "trust/client-server-old.pem"),
            "client_server_dual": str(pki / "trust/client-server-dual.pem"),
            "client_server_new": str(pki / "trust/client-server-new.pem"),
        },
        "entries": entries,
    }
    print(json.dumps(manifest, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
