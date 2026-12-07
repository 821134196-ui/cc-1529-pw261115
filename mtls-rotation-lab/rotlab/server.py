"""The mTLS target application used by the rotation lab.

A single process serves HTTPS + mutual TLS on loopback. Its TLS configuration
(certificate / key / client-trust bundle / app config) is reloadable through
``POST /admin/reload``. Reload is *validate-first*: a candidate configuration is
built into a brand-new ``SSLContext`` and the app config is parsed before the
live context is swapped. Any failure leaves the running context — and every
connection already established on it — completely untouched.

Endpoints
---------
GET  /v1/whoami   -> full certificate-version report for server + peer client
GET  /v1/ping     -> light keep-alive probe carrying conn_id + generations
GET  /admin/state -> current generation, cert summaries, event tail
POST /admin/reload -> {"cert","key","trust","app_config"?} -> swap or 400
POST /admin/shutdown -> stop the server
"""
from __future__ import annotations

import json
import threading
import time
import uuid
from collections import deque
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any

import ssl

from rotlab.certutil import bundle_summaries, describe_peer_cert, load_manifest, manifest_by_serial
from rotlab.probe import classify_server_handshake_error


class ReloadError(Exception):
    def __init__(self, stage: str, message: str):
        super().__init__(message)
        self.stage = stage
        self.message = message


class ConfigHolder:
    """Holds the live SSLContext + app config; reloads are atomic swaps."""

    def __init__(self, *, cert: str | Path, key: str | Path, trust: str | Path,
                 app_config: dict[str, Any] | None = None,
                 manifest: dict[str, Any] | None = None):
        self._lock = threading.RLock()
        self.manifest = manifest or {"entries": []}
        self.by_serial = manifest_by_serial(self.manifest)
        self.generation = 0
        self.app_config: dict[str, Any] = app_config or {}
        self.config: dict[str, str] = {}
        self._ctx: ssl.SSLContext | None = None
        # Install the initial configuration through the same validation path.
        self.reload(cert=cert, key=key, trust=trust, app_config=app_config,
                    initial=True)

    def _build_context(self, cert: str, key: str, trust: str) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        # Validate cert/key FIRST: a mismatch raises here, before any swap.
        try:
            ctx.load_cert_chain(certfile=cert, keyfile=key)
        except ssl.SSLError as exc:
            raise ReloadError("tls_load_cert_chain",
                              f"cert/key load failed: {exc}") from exc
        except (FileNotFoundError, OSError) as exc:
            raise ReloadError("tls_load_cert_chain", f"cert/key unreadable: {exc}") from exc
        try:
            ctx.load_verify_locations(cafile=trust)
        except ssl.SSLError as exc:
            raise ReloadError("tls_load_trust", f"trust bundle load failed: {exc}") from exc
        except (FileNotFoundError, OSError) as exc:
            raise ReloadError("tls_load_trust", f"trust bundle unreadable: {exc}") from exc
        ctx.verify_mode = ssl.CERT_REQUIRED
        if hasattr(ssl, "OP_NO_RENEGOTIATION"):
            ctx.options |= ssl.OP_NO_RENEGOTIATION
        return ctx

    def reload(self, *, cert: str | Path, key: str | Path, trust: str | Path,
               app_config: dict[str, Any] | None = None,
               app_config_path: str | Path | None = None,
               initial: bool = False) -> dict[str, Any]:
        # 1) Validate application config (the "application reload" gate).
        new_app = self.app_config if app_config is None else app_config
        if app_config_path is not None:
            try:
                raw = Path(app_config_path).read_text()
                new_app = json.loads(raw)
            except FileNotFoundError as exc:
                raise ReloadError("app_config_read", f"app config missing: {app_config_path}") from exc
            except json.JSONDecodeError as exc:
                raise ReloadError("app_config_parse",
                                  f"app config is not valid JSON: {exc}") from exc
            if not isinstance(new_app, dict):
                raise ReloadError("app_config_parse", "app config must be a JSON object")
        # 2) Build + validate the new TLS context (no live state touched yet).
        new_ctx = self._build_context(str(cert), str(key), str(trust))
        # 3) Atomic swap.
        with self._lock:
            self._ctx = new_ctx
            self.generation += 1
            self.app_config = new_app or {}
            self.config = {"cert": str(cert), "key": str(key), "trust": str(trust)}
            return self.state_locked()

    def context(self) -> ssl.SSLContext:
        with self._lock:
            assert self._ctx is not None
            return self._ctx

    def state_locked(self) -> dict[str, Any]:
        cert_infos = []
        trust_infos = []
        try:
            cert_infos = bundle_summaries(self.config["cert"])
        except Exception as exc:  # noqa: BLE001
            cert_infos.append({"error": str(exc)})
        try:
            trust_infos = bundle_summaries(self.config["trust"])
        except Exception as exc:  # noqa: BLE001
            trust_infos.append({"error": str(exc)})
        server_cert = cert_infos[0] if cert_infos else None
        server_meta = None
        if server_cert and "serial_hex" in server_cert:
            server_meta = describe_peer_cert(
                {"serialNumber": server_cert["serial_hex"]}, self.by_serial)
        return {
            "config_generation": self.generation,
            "app_config": self.app_config,
            "paths": dict(self.config),
            "server_cert": {**(server_cert or {}), "manifest": server_meta},
            "trust_cas": [
                {"serial_hex": t.get("serial_hex"),
                 "subject": t.get("subject"),
                 "manifest": describe_peer_cert({"serialNumber": t.get("serial_hex", "")},
                                                  self.by_serial) if t.get("serial_hex") else None}
                for t in trust_infos
            ],
        }

    def state(self) -> dict[str, Any]:
        with self._lock:
            return self.state_locked()


class LabHTTPHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "mtls-lab-target/1.0"

    @property
    def shim(self) -> "ConnShim":
        # BaseRequestHandler stores the object passed as ``server``.
        return self.server  # type: ignore[return-value]

    def log_message(self, fmt: str, *args: Any) -> None:  # silence default stderr logging
        self.shim.target.record_event("http_log", message=f"{self.address_string()} {fmt % args}")

    # -- helpers -------------------------------------------------------------
    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, indent=2, sort_keys=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Lab-Conn-Id", self.shim.conn_id)
        self.end_headers()
        self.wfile.write(body)

    def _cert_report(self) -> dict[str, Any]:
        tls: ssl.SSLSocket = self.connection  # type: ignore[assignment]
        peer_dict = tls.getpeercert()
        peer = describe_peer_cert(peer_dict, self.shim.holder.by_serial)
        peer_fingerprint = None
        der = tls.getpeercert(binary_form=True)
        if der:
            import hashlib
            peer_fingerprint = hashlib.sha256(der).hexdigest()
            if peer is not None:
                peer["fingerprint_sha256"] = peer_fingerprint
        st = self.shim.holder.state()
        return {
            "service": "mtls-lab-target",
            "conn_id": self.shim.conn_id,
            "ts": time.time(),
            "server_config_generation": st["config_generation"],
            "app_config": st["app_config"],
            "server_presented": st["server_cert"].get("manifest") or {
                "serial_hex": st["server_cert"].get("serial_hex"),
                "subject": st["server_cert"].get("subject"),
            },
            "server_cert_fingerprint": st["server_cert"].get("fingerprint_sha256"),
            "peer": peer,
            "tls": {"version": tls.version(), "cipher": (tls.cipher() or [None])[0]},
        }

    # -- routes --------------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/v1/whoami":
            try:
                self._send_json(200, self._cert_report())
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"ok": False, "error": repr(exc)})
        elif path == "/v1/ping":
            try:
                report = self._cert_report()
                self._send_json(200, {
                    "ok": True,
                    "conn_id": self.shim.conn_id,
                    "server_config_generation": report["server_config_generation"],
                    "app_generation": report["app_config"].get("config_generation"),
                    "server_generation": report["server_presented"].get("generation"),
                    "peer_generation": (report["peer"] or {}).get("generation"),
                    "peer_node_id": (report["peer"] or {}).get("node_id"),
                    "tls_version": report["tls"]["version"],
                    "ts": report["ts"],
                })
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"ok": False, "error": repr(exc)})
        elif path == "/admin/state":
            self._send_json(200, {"ok": True, **self.shim.holder.state(),
                                  "events": list(self.shim.target.events)[-50:]})
        elif path == "/admin/events":
            self._send_json(200, {"ok": True, "events": list(self.shim.target.events)[-200:]})
        else:
            self._send_json(404, {"ok": False, "error": f"unknown path {path}"})

    def do_POST(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/admin/reload":
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b"{}"
            try:
                payload = json.loads(raw.decode("utf-8") or "{}")
            except json.JSONDecodeError as exc:
                self._send_json(400, {"ok": False, "stage": "request_json", "error": str(exc)})
                return
            try:
                reload_kwargs: dict[str, Any] = {
                    "cert": payload["cert"], "key": payload["key"], "trust": payload["trust"]}
                if "app_config_path" in payload:
                    reload_kwargs["app_config_path"] = payload["app_config_path"]
                elif isinstance(payload.get("app_config"), str):
                    reload_kwargs["app_config_path"] = payload["app_config"]
                elif isinstance(payload.get("app_config"), dict):
                    reload_kwargs["app_config"] = payload["app_config"]
                if isinstance(payload.get("app_inline"), dict):
                    reload_kwargs["app_config"] = payload["app_inline"]
                state = self.shim.holder.reload(**reload_kwargs)
            except ReloadError as exc:
                self.shim.target.record_event("reload_failed", stage=exc.stage,
                                              error=exc.message, request=payload)
                self._send_json(400, {"ok": False, "stage": exc.stage, "error": exc.message,
                                      "current_generation": self.shim.holder.generation})
                return
            self.shim.target.record_event("reload_ok", generation=state["config_generation"],
                                          cert=payload["cert"], trust=payload["trust"])
            self._send_json(200, {"ok": True, **state})
        elif path == "/admin/shutdown":
            self._send_json(200, {"ok": True, "shutdown": True})
            threading.Thread(target=self.shim.target.stop, daemon=True).start()
        else:
            self._send_json(404, {"ok": False, "error": f"unknown path {path}"})


class ConnShim:
    """Per-connection object exposed to the handler as ``self.server``."""

    def __init__(self, target: "TargetServer", conn_id: str):
        self.target = target
        self.conn_id = conn_id
        self.holder = target.holder


class TargetServer:
    def __init__(self, *, host: str = "127.0.0.1", port: int = 0,
                 cert: str | Path, key: str | Path, trust: str | Path,
                 app_config: dict[str, Any] | None = None,
                 manifest: dict[str, Any] | None = None,
                 name: str = "target"):
        self.host = host
        self.port_arg = port
        self.name = name
        self.holder = ConfigHolder(cert=cert, key=key, trust=trust,
                                   app_config=app_config, manifest=manifest)
        self.events: deque[dict[str, Any]] = deque(maxlen=2000)
        self._stop = threading.Event()
        self._sock = None
        self._bound_port: int | None = None
        self._thread: threading.Thread | None = None
        self._live: set[ssl.SSLSocket] = set()
        self._live_lock = threading.Lock()
        self.conn_count = 0
        self._conn_lock = threading.Lock()

    @property
    def port(self) -> int:
        # Cached at bind time so callers can read the port even after stop()
        # has closed the listening socket (e.g. post-retirement evidence).
        return self._bound_port if self._bound_port is not None else self.port_arg

    @property
    def url(self) -> str:
        return f"https://{self.host}:{self.port}"

    def record_event(self, kind: str, **fields: Any) -> dict[str, Any]:
        ev = {"ts": time.time(), "server": self.name, "kind": kind, **fields}
        self.events.append(ev)
        return ev

    def start(self) -> "TargetServer":
        import socket as socket_mod
        self._sock = socket_mod.socket(socket_mod.AF_INET, socket_mod.SOCK_STREAM)
        self._sock.setsockopt(socket_mod.SOL_SOCKET, socket_mod.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port_arg))
        self._sock.listen(128)
        self._bound_port = self._sock.getsockname()[1]
        self._sock.settimeout(0.5)  # allow the accept loop to notice stop
        self._thread = threading.Thread(target=self._accept_loop, name=f"mTLS-{self.name}",
                                        daemon=True)
        self._thread.start()
        self.record_event("server_start", url=self.url,
                          generation=self.holder.generation)
        return self

    def _accept_loop(self) -> None:
        import socket as socket_mod
        while not self._stop.is_set():
            try:
                raw, addr = self._sock.accept()
            except socket_mod.timeout:
                continue
            except OSError:
                if self._stop.is_set():
                    break
                continue
            with self._conn_lock:
                self.conn_count += 1
                cid = f"{self.name}-{self.conn_count:04d}-{uuid.uuid4().hex[:8]}"
            threading.Thread(target=self._conn_thread, args=(raw, addr, cid),
                             name=f"conn-{cid}", daemon=True).start()

    def _conn_thread(self, raw: Any, addr: tuple[str, int], conn_id: str) -> None:
        ctx = self.holder.context()  # snapshot of the live context
        try:
            tls = ctx.wrap_socket(raw, server_side=True)
        except BaseException as exc:  # noqa: BLE001 - expected handshake rejects
            info = classify_server_handshake_error(exc)
            self.record_event("handshake_failure", conn_id=conn_id, peer=addr[0],
                              **info)
            try:
                raw.close()
            except Exception:
                pass
            return
        with self._live_lock:
            self._live.add(tls)
        self.record_event("connection_established", conn_id=conn_id, peer=addr[0],
                          tls=tls.version(),
                          peer_serial=(tls.getpeercert() or {}).get("serialNumber"))
        shim = ConnShim(self, conn_id)
        try:
            LabHTTPHandler(tls, addr, shim)
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError, OSError) as exc:
            self.record_event("connection_error", conn_id=conn_id, error=repr(exc))
        except Exception as exc:  # noqa: BLE001
            self.record_event("handler_exception", conn_id=conn_id, error=repr(exc))
        finally:
            with self._live_lock:
                self._live.discard(tls)
            try:
                tls.close()
            except Exception:
                pass
            self.record_event("connection_closed", conn_id=conn_id)

    def stop(self, timeout: float = 5.0) -> None:
        if self._stop.is_set():
            return
        self._stop.set()
        try:
            if self._sock:
                self._sock.close()
        except Exception:
            pass
        with self._live_lock:
            for tls in list(self._live):
                try:
                    tls.close()
                except Exception:
                    pass
        if self._thread:
            self._thread.join(timeout=timeout)
        self.record_event("server_stop", name=self.name)

    # -- admin helpers used by the orchestrator -----------------------------
    def admin_reload(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """In-process equivalent of POST /admin/reload (same validation path)."""
        try:
            state = self.holder.reload(**payload)
        except ReloadError as exc:
            self.record_event("reload_failed", stage=exc.stage, error=exc.message,
                              request={k: v for k, v in payload.items()
                                       if k not in ("app_inline",)})
            return 400, {"ok": False, "stage": exc.stage, "error": exc.message,
                         "current_generation": self.holder.generation}
        self.record_event("reload_ok", generation=state["config_generation"],
                          cert=payload.get("cert"), trust=payload.get("trust"))
        return 200, {"ok": True, **state}

    def admin_state(self) -> dict[str, Any]:
        return {"ok": True, **self.holder.state(),
                "events": list(self.events)[-50:]}


def start_server_from_manifest(*, name: str, pki: Path, profile: str,
                               state_root: Path) -> TargetServer:
    """Convenience factory for standalone ``labctl serve``.

    profile: 'a' / 'b-old' -> old server cert + old client trust
             'b-new'     -> new server cert + new client trust
    """
    manifest = load_manifest(pki)
    if profile in ("a", "b-old", "old"):
        cert = pki / "server/old/server.crt.pem"
        key = pki / "server/old/server.key.pem"
        trust = pki / "trust/server-client-old.pem"
        app = {"service": "mtls-lab-target", "profile": profile, "config_generation": 1,
               "build": "26.11.1529-old"}
    elif profile in ("b-new", "new"):
        cert = pki / "server/new/server.crt.pem"
        key = pki / "server/new/server.key.pem"
        trust = pki / "trust/server-client-new.pem"
        app = {"service": "mtls-lab-target", "profile": profile, "config_generation": 1,
               "build": "26.11.1529-new"}
    else:
        raise ValueError(f"unknown profile {profile!r}")
    return TargetServer(name=name, cert=cert, key=key, trust=trust,
                        app_config=app, manifest=manifest).start()
