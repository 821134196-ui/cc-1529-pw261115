#!/usr/bin/env python3
"""Persistent mTLS session worker.

Holds ONE keep-alive HTTPS connection to the target and issues ``GET /v1/ping``
on a fixed interval, appending one JSON event per tick to ``--out``. The SSL
context (and therefore the presented certificate + trust anchors) is loaded
once at startup; overwriting material files on disk later cannot change the
established connection — which is exactly the "old connections keep serving"
property the drill measures.

A SIGTERM/SIGINT triggers a graceful stop: the loop exits and the TLS socket
is closed (the server logs connection_closed).

Usage:
  python -m rotlab.session_worker --node c01 --material-dir state/nodes/c01 \
      --url https://127.0.0.1:9443 --out runs/.../sessions/c01.jsonl \
      --duration 120 --interval 1
"""
from __future__ import annotations

import argparse
import http.client
import json
import signal
import ssl
import sys
import time
import urllib.parse
from pathlib import Path

from rotlab.probe import build_client_context, classify_tls_exception


class SessionWorker:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.stop = False
        self.conn: http.client.HTTPSConnection | None = None
        self.seq = 0
        self.out_f = Path(args.out).open("a", encoding="utf-8")
        parsed = urllib.parse.urlparse(args.url)
        self.host = parsed.hostname or "127.0.0.1"
        self.port = parsed.port or 443
        md = Path(args.material_dir)
        self.ctx = build_client_context(md / "cert.pem", md / "key.pem", md / "trust.pem")
        signal.signal(signal.SIGTERM, self._handle_signal)
        signal.signal(signal.SIGINT, self._handle_signal)

    def _handle_signal(self, signum, frame):  # noqa: ANN001
        self.stop = True

    def emit(self, event: dict) -> None:
        event["t"] = round(time.time(), 3)
        event["seq"] = self.seq
        self.out_f.write(json.dumps(event, ensure_ascii=False) + "\n")
        self.out_f.flush()

    def _connect(self) -> None:
        self._close_conn()
        self.conn = http.client.HTTPSConnection(
            self.host, self.port, context=self.ctx, timeout=self.args.timeout)

    def _close_conn(self) -> None:
        if self.conn is not None:
            try:
                self.conn.close()
            except Exception:
                pass
            self.conn = None

    def ping(self) -> None:
        self.seq += 1
        try:
            if self.conn is None:
                self._connect()
                self.emit({"kind": "connected", "node": self.args.node,
                           "material_dir": self.args.material_dir})
            assert self.conn is not None
            self.conn.request("GET", "/v1/ping",
                             headers={"Host": "mtls-lab-target.local",
                                      "Connection": "keep-alive"})
            resp = self.conn.getresponse()
            body = resp.read()
            if resp.status != 200:
                self.emit({"kind": "ping", "ok": False, "node": self.args.node,
                           "http_status": resp.status, "body": body[:200].decode("utf-8", "replace")})
                self._close_conn()
                return
            data = json.loads(body.decode("utf-8"))
            self.emit({"kind": "ping", "ok": True, "node": self.args.node, **data})
        except BaseException as exc:  # noqa: BLE001 - log and reconnect next tick
            info = classify_tls_exception(exc)
            self.emit({"kind": "ping", "ok": False, "node": self.args.node,
                       "error": f"{type(exc).__name__}: {exc}", **info})
            self._close_conn()

    def run(self) -> int:
        start = time.monotonic()
        self.emit({"kind": "start", "node": self.args.node, "url": self.args.url,
                   "material_dir": self.args.material_dir, "pid": __import__("os").getpid()})
        try:
            while not self.stop and (time.monotonic() - start) < self.args.duration:
                self.ping()
                # Interruptible wait in 0.1s slices for prompt SIGTERM drain.
                waited = 0.0
                while waited < self.args.interval and not self.stop:
                    time.sleep(0.1)
                    waited += 0.1
        finally:
            self._close_conn()
            self.emit({"kind": "stop", "node": self.args.node,
                       "final_seq": self.seq, "reason": "signal" if self.stop else "duration"})
            self.out_f.close()
        return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Persistent mTLS session worker")
    p.add_argument("--node", required=True)
    p.add_argument("--material-dir", required=True)
    p.add_argument("--url", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--duration", type=float, default=120)
    p.add_argument("--interval", type=float, default=1.0)
    p.add_argument("--timeout", type=float, default=8.0)
    args = p.parse_args(argv)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    return SessionWorker(args).run()


if __name__ == "__main__":
    sys.exit(main())
