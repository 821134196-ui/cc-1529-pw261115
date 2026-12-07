"""Handshake-stage classification and one-shot real mTLS probes.

The stage taxonomy is the heart of the drill report: every failure is mapped
to the exact step of the TLS handshake at which it is detected, with the
OpenSSL verify code / TLS alert preserved as evidence.

Handshake order relevant to mutual auth (TLS 1.2 / 1.3 are equivalent for
these decision points):

  1. TCP connect                         (tcp_connect)
  2. ClientHello / ServerHello
  3. Server sends its Certificate
  4. CLIENT verifies the server chain   -> client_verify_server_cert
  5. Server sends CertificateRequest
  6. Client sends its Certificate
  7. SERVER verifies the client chain   -> server_verify_client_cert
     (server aborts with alert unknown_ca / certificate_unknown / ...)
  8. key exchange / Finished
  9. HTTP request/response              (http_exchange)
"""
from __future__ import annotations

import http.client
import json
import re
import socket
import ssl
import time
import urllib.parse
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

# Stable stage identifiers used in reports and the runbook decision table.
STAGE_OK = "ok"
STAGE_TCP = "tcp_connect"
STAGE_CLIENT_VERIFY_SERVER = "client_verify_server_cert"
STAGE_SERVER_VERIFY_CLIENT = "server_verify_client_cert"
STAGE_TLS_OTHER = "tls_handshake_other"
STAGE_LOCAL_MATERIAL = "local_material"
STAGE_HTTP = "http_exchange"

STAGE_ORDER = [
    (STAGE_TCP, 1, "TCP 连接建立 (connect() to target:port)"),
    (STAGE_CLIENT_VERIFY_SERVER, 4, "客户端校验服务器证书链 (verify server Certificate against local trust)"),
    (STAGE_SERVER_VERIFY_CLIENT, 7, "服务器校验客户端证书链 (mTLS client Certificate verification)"),
    (STAGE_TLS_OTHER, 8, "TLS 密钥交换/Finished 或协议层"),
    (STAGE_HTTP, 9, "HTTP 请求/响应交换"),
]

# TLS alert descriptions that mean "the peer rejected OUR certificate".
CLIENT_CERT_ALERTS = {
    "unknown_ca", "certificate_unknown", "bad_certificate",
    "unsupported_certificate", "certificate_revoked",
    "certificate_expired", "certificate_required",
}

# X509 verify codes that mean the *presented server* chain is not trusted.
SERVER_CERT_VERIFY_CODES = {
    10: "certificate has expired",
    18: "self-signed certificate",
    19: "self-signed certificate in certificate chain",
    20: "unable to get local issuer certificate",
    21: "unable to verify the first certificate",
    24: "invalid certificate purpose",
    26: "certificate is not valid for the specified hostname",
    27: "certificate is not valid for this purpose",
}

REMEDIATION = {
    STAGE_TCP: "目标端口不可达：检查服务进程/监听端口、安全组与本机防火墙；若处于退役阶段则属预期。",
    STAGE_CLIENT_VERIFY_SERVER: (
        "客户端不信任服务器当前证书的签发 CA：把对应代际 CA 加入客户端 trust bundle "
        "（先扩信任集合），或确认服务器重载的证书代际与客户端信任匹配。"
    ),
    STAGE_SERVER_VERIFY_CLIENT: (
        "服务器不信任客户端证书的签发 CA（典型：客户端已换新证书而服务器 trust 仍是旧 CA-only，"
        "或旧 trust 被过早删除）：在服务器 client-trust 中保留/加入对应 CA，完成分组切换后再收缩。"
    ),
    STAGE_LOCAL_MATERIAL: "本地证书/密钥文件无法加载（缺失或 cert/key 不匹配）：检查推送的物料完整性。",
    STAGE_TLS_OTHER: "其他 TLS 协议错误：记录 OpenSSL 原始错误与协商版本，检查版本/密码套件/配置。",
    STAGE_HTTP: "TLS 已建立但 HTTP 交换失败：检查应用健康、超时与请求路径。",
}


@dataclass
class ProbeResult:
    ok: bool
    stage: str
    stage_step: int
    stage_label: str
    direction: str                 # client-local | server-advertised | local
    node_id: str | None = None
    actor: str | None = None
    url: str | None = None
    material_dir: str | None = None
    cert_serial_hex: str | None = None
    cert_generation: str | None = None
    trust_bundle: str | None = None
    tls_version: str | None = None
    cipher: str | None = None
    http_status: int | None = None
    server_report: dict[str, Any] | None = None
    error_type: str | None = None
    error: str | None = None
    verify_code: int | None = None
    verify_message: str | None = None
    tls_alert: str | None = None
    elapsed_ms: int | None = None
    attempts: int = 1
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def one_line(self) -> str:
        if self.ok:
            srv = (self.server_report or {}).get("server_presented", {})
            peer = (self.server_report or {}).get("peer", {})
            return (f"OK  {self.node_id or self.actor or '?'} -> {self.url} "
                    f"TLS={self.tls_version} server_gen={srv.get('generation')} "
                    f"peer_gen={peer.get('generation')} conn={((self.server_report or {}).get('conn_id'))}")
        return (f"FAIL {self.node_id or self.actor or '?'} -> {self.url} @step{self.stage_step} "
                f"{self.stage} alert={self.tls_alert} code={self.verify_code} "
                f"{(self.error or '')[:110]}")


def stage_meta(stage: str) -> tuple[int, str]:
    for sid, step, label in STAGE_ORDER:
        if sid == stage:
            return step, label
    return 0, stage


def _alert_from_message(msg: str) -> str | None:
    m = re.search(r"TLSV1_ALERT_([A-Z0-9_]+)", msg)
    if not m:
        m = re.search(r"ALERT[ _]([A-Z0-9_]+)", msg)
    if m:
        return m.group(1).lower()
    return None


def classify_tls_exception(exc: BaseException) -> dict[str, Any]:
    """Classify an exception raised by ``SSLSocket.wrap_socket`` on a client."""
    msg = str(exc)
    if isinstance(exc, ssl.SSLCertVerificationError):
        code = getattr(exc, "verify_code", None)
        vmsg = getattr(exc, "verify_message", msg)
        return {
            "stage": STAGE_CLIENT_VERIFY_SERVER,
            "direction": "client-local",
            "verify_code": code,
            "verify_message": vmsg,
            "tls_alert": None,
            "error_type": type(exc).__name__,
            "error": f"{type(exc).__name__}: {msg}",
        }
    if isinstance(exc, ssl.SSLError):
        alert = _alert_from_message(msg)
        if "KEY_VALUES_MISMATCH" in msg or "key values mismatch" in msg.lower():
            return {"stage": STAGE_LOCAL_MATERIAL, "direction": "local",
                    "verify_code": None, "verify_message": None, "tls_alert": alert,
                    "error_type": type(exc).__name__, "error": f"{type(exc).__name__}: {msg}"}
        if alert in CLIENT_CERT_ALERTS:
            return {"stage": STAGE_SERVER_VERIFY_CLIENT, "direction": "server-advertised",
                    "verify_code": None, "verify_message": None, "tls_alert": alert,
                    "error_type": type(exc).__name__, "error": f"{type(exc).__name__}: {msg}"}
        if alert == "handshake_failure" or "HANDSHAKE_FAILURE" in msg:
            # Could be either side; mTLS cert rejections usually carry a specific
            # alert; keep as other but preserve raw text.
            return {"stage": STAGE_TLS_OTHER, "direction": "server-advertised",
                    "verify_code": None, "verify_message": None, "tls_alert": alert,
                    "error_type": type(exc).__name__, "error": f"{type(exc).__name__}: {msg}"}
        if "WRONG_VERSION_NUMBER" in msg:
            return {"stage": STAGE_TLS_OTHER, "direction": "client-local",
                    "verify_code": None, "verify_message": None, "tls_alert": alert,
                    "error_type": type(exc).__name__, "error": f"{type(exc).__name__}: {msg}"}
        return {"stage": STAGE_TLS_OTHER, "direction": "unknown",
                "verify_code": None, "verify_message": None, "tls_alert": alert,
                "error_type": type(exc).__name__, "error": f"{type(exc).__name__}: {msg}"}
    if isinstance(exc, (ConnectionRefusedError, socket.gaierror)):
        return {"stage": STAGE_TCP, "direction": "client-local",
                "verify_code": None, "verify_message": None, "tls_alert": None,
                "error_type": type(exc).__name__, "error": f"{type(exc).__name__}: {msg}"}
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return {"stage": STAGE_TCP, "direction": "client-local",
                "verify_code": None, "verify_message": None, "tls_alert": None,
                "error_type": type(exc).__name__, "error": f"{type(exc).__name__}: {msg}"}
    return {"stage": STAGE_TLS_OTHER, "direction": "unknown",
            "verify_code": None, "verify_message": None, "tls_alert": None,
            "error_type": type(exc).__name__, "error": f"{type(exc).__name__}: {msg}"}


def build_client_context(cert_path: str | Path | None,
                         key_path: str | Path | None,
                         trust_path: str | Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=str(trust_path))
    if cert_path and key_path:
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    if hasattr(ssl, "OP_NO_RENEGOTIATION"):
        ctx.options |= ssl.OP_NO_RENEGOTIATION
    return ctx


def probe_once(*,
               url: str,
               material_dir: str | Path | None = None,
               cert_path: str | Path | None = None,
               key_path: str | Path | None = None,
               trust_path: str | Path | None = None,
               node_id: str | None = None,
               actor: str | None = None,
               path: str = "/v1/whoami",
               timeout: float = 8.0,
               server_hostname: str = "mtls-lab-target.local") -> ProbeResult:
    """Open one real mTLS connection and GET ``path``; classify any failure."""
    t0 = time.monotonic()
    if material_dir is not None:
        md = Path(material_dir)
        cert_path = md / "cert.pem"
        key_path = md / "key.pem"
        trust_path = md / "trust.pem"
    assert cert_path and key_path and trust_path, "need material_dir or explicit cert/key/trust"

    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 443
    base = dict(node_id=node_id, actor=actor, url=url,
                material_dir=str(material_dir) if material_dir else None,
                trust_bundle=str(trust_path))

    # Local material inspection (serial/generation from the cert we present).
    presented_serial = None
    presented_gen = None
    try:
        from rotlab.certutil import cert_summary_from_pem, pem_blocks
        blocks = pem_blocks(cert_path)
        if blocks:
            summ = cert_summary_from_pem(blocks[0])
            presented_serial = summ["serial_hex"]
            # generation is encoded in the manifest; caller can enrich later.
    except Exception:
        pass

    # --- Phase 1: TCP -------------------------------------------------------
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
    except BaseException as exc:  # noqa: BLE001 - classified, never raised
        c = classify_tls_exception(exc)
        step, label = stage_meta(c["stage"])
        return ProbeResult(ok=False, stage=c["stage"], stage_step=step, stage_label=label,
                           cert_serial_hex=presented_serial, cert_generation=presented_gen,
                           elapsed_ms=int((time.monotonic() - t0) * 1000), **base, **{
                               k: c[k] for k in ("direction", "error_type", "error",
                                                 "verify_code", "verify_message", "tls_alert")})

    # --- Phase 2: TLS handshake --------------------------------------------
    try:
        ctx = build_client_context(cert_path, key_path, trust_path)
        try:
            tls = ctx.wrap_socket(raw, server_hostname=server_hostname)
        except BaseException as exc:  # noqa: BLE001
            try:
                raw.close()
            except Exception:
                pass
            c = classify_tls_exception(exc)
            step, label = stage_meta(c["stage"])
            return ProbeResult(ok=False, stage=c["stage"], stage_step=step, stage_label=label,
                              cert_serial_hex=presented_serial, cert_generation=presented_gen,
                              elapsed_ms=int((time.monotonic() - t0) * 1000), **base, **{
                                  k: c[k] for k in ("direction", "error_type", "error",
                                                    "verify_code", "verify_message", "tls_alert")})
    except BaseException as exc:  # context build / local material failure
        try:
            raw.close()
        except Exception:
            pass
        c = classify_tls_exception(exc)
        stage = STAGE_LOCAL_MATERIAL if "KEY_VALUES_MISMATCH" in str(exc) or isinstance(exc, ssl.SSLError) else STAGE_LOCAL_MATERIAL
        step, label = stage_meta(stage)
        return ProbeResult(ok=False, stage=stage, stage_step=step, stage_label=label,
                           cert_serial_hex=presented_serial, cert_generation=presented_gen,
                           elapsed_ms=int((time.monotonic() - t0) * 1000), direction="local",
                           error_type=type(exc).__name__, error=f"{type(exc).__name__}: {exc}")

    # --- Phase 3: HTTP exchange over the established TLS conn --------------
    try:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.sock = tls  # reuse the handshaked socket
        conn.request("GET", path, headers={"Host": server_hostname, "Connection": "close",
                                           "Accept": "application/json"})
        resp = conn.getresponse()
        body = resp.read()
        status = resp.status
        server_report = None
        if "application/json" in (resp.getheader("Content-Type") or ""):
            server_report = json.loads(body.decode("utf-8"))
        tls_version = tls.version()
        cipher = (tls.cipher() or [None])[0]
        conn.close()
        elapsed = int((time.monotonic() - t0) * 1000)
        if status != 200:
            step, label = stage_meta(STAGE_HTTP)
            return ProbeResult(ok=False, stage=STAGE_HTTP, stage_step=step, stage_label=label,
                               direction="server-advertised", http_status=status,
                               server_report=server_report, tls_version=tls_version, cipher=cipher,
                               cert_serial_hex=presented_serial, cert_generation=presented_gen,
                               elapsed_ms=elapsed,
                               error_type="HTTPError", error=f"HTTP {status}: {body[:200]!r}", **base)
        return ProbeResult(ok=True, stage=STAGE_OK, stage_step=0, stage_label="握手与请求成功",
                           direction="client-local", http_status=status, server_report=server_report,
                           tls_version=tls_version, cipher=cipher,
                           cert_serial_hex=presented_serial, cert_generation=presented_gen,
                           elapsed_ms=elapsed, **base)
    except BaseException as exc:  # noqa: BLE001
        try:
            tls.close()
        except Exception:
            pass
        c = classify_tls_exception(exc)
        stage = c["stage"]
        # TLS 1.3 note: the server's rejection of the client Certificate can
        # arrive as an alert on the first post-handshake read; the alert
        # classification (step 7) still wins over the HTTP phase. Only a pure
        # HTTP-layer failure after a healthy TLS session is staged at step 9.
        if isinstance(exc, http.client.HTTPException) and not isinstance(exc, ssl.SSLError):
            stage = STAGE_HTTP
        elif isinstance(exc, (socket.timeout, TimeoutError)) and c["stage"] == STAGE_TLS_OTHER:
            stage = STAGE_HTTP
        step, label = stage_meta(stage)
        return ProbeResult(ok=False, stage=stage, stage_step=step, stage_label=label,
                           direction="client-local", tls_version=None,
                           cert_serial_hex=presented_serial, cert_generation=presented_gen,
                           elapsed_ms=int((time.monotonic() - t0) * 1000), **base, **{
                               k: c[k] for k in ("error_type", "error", "verify_code",
                                                 "verify_message", "tls_alert")})


def classify_server_handshake_error(exc: BaseException) -> dict[str, Any]:
    """Classify the exception raised server-side when a client handshake fails."""
    msg = str(exc)
    if isinstance(exc, ssl.SSLCertVerificationError):
        code = getattr(exc, "verify_code", None)
        return {"stage": STAGE_SERVER_VERIFY_CLIENT, "direction": "server-local",
                "verify_code": code, "verify_message": getattr(exc, "verify_message", msg),
                "tls_alert": _alert_from_message(msg),
                "error_type": type(exc).__name__, "error": f"{type(exc).__name__}: {msg}"}
    alert = _alert_from_message(msg)
    if alert in CLIENT_CERT_ALERTS or "unknown ca" in msg.lower():
        return {"stage": STAGE_SERVER_VERIFY_CLIENT, "direction": "server-local",
                "verify_code": None, "verify_message": None, "tls_alert": alert or "unknown_ca",
                "error_type": type(exc).__name__, "error": f"{type(exc).__name__}: {msg}"}
    return {"stage": STAGE_TLS_OTHER, "direction": "server-local",
            "verify_code": None, "verify_message": None, "tls_alert": alert,
            "error_type": type(exc).__name__, "error": f"{type(exc).__name__}: {msg}"}
