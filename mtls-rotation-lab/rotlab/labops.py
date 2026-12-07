"""Shared operations helpers for the rotation drills and the runbook CLI."""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from rotlab.certutil import load_manifest

PROJECT_ROOT = Path(__file__).resolve().parent.parent


@dataclass
class LabEnv:
    state_root: Path
    drill_name: str
    run_id: str
    run_dir: Path
    evidence_dir: Path
    sessions_dir: Path
    pki: Path
    manifest: dict[str, Any]

    def __init__(self, state_root: str | Path | None = None,
                 drill_name: str = "drill", run_id: str | None = None):
        self.state_root = Path(state_root) if state_root else PROJECT_ROOT / "state"
        self.drill_name = drill_name
        self.run_id = run_id or time.strftime("%Y%m%d-%H%M%S")
        self.run_dir = self.state_root / "runs" / f"{drill_name}-{self.run_id}"
        self.evidence_dir = self.run_dir / "evidence"
        self.sessions_dir = self.run_dir / "sessions"
        self.pki = self.state_root / "pki"
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        self.sessions_dir.mkdir(parents=True, exist_ok=True)
        self.manifest = load_manifest(self.pki)

    # -- PKI path helpers ----------------------------------------------------
    def trust_bundle(self, domain: str, trust_set: str) -> Path:
        """domain: 'server-client' (server trusts client CAs) or
        'client-server' (clients trust server CAs). trust_set: old|dual|new."""
        return self.pki / "trust" / f"{domain}-{trust_set}.pem"

    def client_cert(self, node_id: str, gen: str) -> Path:  # gen: old|new
        return self.pki / "clients" / node_id / gen / "client.crt.pem"

    def client_key(self, node_id: str, gen: str) -> Path:
        return self.pki / "clients" / node_id / gen / "client.key.pem"

    def server_cert(self, gen: str) -> Path:  # gen: old|new
        return self.pki / "server" / gen / "server.crt.pem"

    def server_key(self, gen: str) -> Path:
        return self.pki / "server" / gen / "server.key.pem"

    def bad_server_key(self) -> Path:
        return self.pki / "server/new/server-badkey.key.pem"

    def node_dir(self, node_id: str) -> Path:
        return self.state_root / "nodes" / node_id

    # -- material distribution ----------------------------------------------
    def push_material(self, node_id: str, material_dir: str | Path, *,
                      cert_gen: str | None = None,
                      trust_set: str | None = None) -> list[str]:
        """Atomically write a client's active cert/key and/or trust bundle.

        This is the lab's stand-in for the config/certificate delivery channel.
        Returns the list of material versions actually written.
        """
        return push_node_material(
            self.state_root, node_id, material_dir,
            cert_gen=cert_gen, trust_set=trust_set)


def _atomic_copy(src: Path, dst: Path, mode: int | None = None) -> None:
    tmp = dst.with_name(dst.name + f".tmp-{os.getpid()}")
    shutil.copyfile(src, tmp)
    if mode is not None:
        os.chmod(tmp, mode)
    os.replace(tmp, dst)


def push_node_material(state_root: str | Path, node_id: str,
                       material_dir: str | Path | None = None, *,
                       cert_gen: str | None = None,
                       trust_set: str | None = None) -> list[str]:
    """Atomically deliver ``cert_gen``/``trust_set`` material for one identity.

    Default destination is ``<state_root>/nodes/<node_id>`` — the active
    material directory consumed by ``labctl probe --material-dir`` and
    ``labctl session --material-dir``. An explicit ``material_dir`` is used
    for recovery/staging directories (e.g. frozen late-node snapshots).

    The write is temp-file + ``os.replace`` so a reader (probe/session) never
    observes a half-written PEM; the private key is installed mode 0600.
    """
    root = Path(state_root)
    pki = root / "pki"
    md = Path(material_dir) if material_dir is not None else root / "nodes" / node_id
    md.mkdir(parents=True, exist_ok=True)
    changed: list[str] = []
    if cert_gen is not None:
        _atomic_copy(pki / "clients" / node_id / cert_gen / "client.crt.pem",
                    md / "cert.pem")
        _atomic_copy(pki / "clients" / node_id / cert_gen / "client.key.pem",
                     md / "key.pem", mode=0o600)
        changed.append(f"cert={cert_gen}")
    if trust_set is not None:
        _atomic_copy(pki / "trust" / f"client-server-{trust_set}.pem",
                     md / "trust.pem")
        changed.append(f"trust={trust_set}")
    meta = {
        "node_id": node_id,
        "cert_gen": cert_gen or "unchanged",
        "trust_set": trust_set or "unchanged",
        "pushed_at": time.time(),
    }
    tmp = md / "material.json.tmp"
    tmp.write_text(json.dumps(meta, indent=2))
    os.replace(tmp, md / "material.json")
    return changed

    def write_json(self, name: str, payload: Any) -> Path:
        path = self.run_dir / name
        path.write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str))
        return path


# ---------------------------------------------------------------------------
# OpenSSL cross-check evidence
# ---------------------------------------------------------------------------
def openssl_s_client_evidence(*, label: str, port: int,
                             cert: Path | str | None = None,
                             key: Path | str | None = None,
                             trust: Path | str | None = None,
                             tls12: bool = False,
                             out_dir: Path,
                             servername: str = "mtls-lab-target.local") -> dict[str, Any]:
    """Run real ``openssl s_client`` against the target and save full output.

    This provides an independent, tool-level account of where the handshake
    fails (Verify return code / TLS alert) alongside the Python classifier.
    """
    cmd = ["openssl", "s_client", "-connect", f"127.0.0.1:{port}",
           "-servername", servername, "-showcerts", "-verify_return_error"]
    if tls12:
        cmd.append("-tls1_2")
    if cert is not None:
        cmd += ["-cert", str(cert), "-key", str(key)]
    if trust is not None:
        cmd += ["-CAfile", str(trust)]
    request = (b"GET /v1/whoami HTTP/1.1\r\nHost: mtls-lab-target.local\r\n"
               b"Accept: application/json\r\nConnection: close\r\n\r\n")
    timed_out = False
    try:
        proc = subprocess.run(cmd, input=request, capture_output=True, timeout=25)
        output = (proc.stdout or b"").decode("utf-8", "replace") + \
                 (proc.stderr or b"").decode("utf-8", "replace")
        rc = proc.returncode
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        output = ((exc.stdout or b"").decode("utf-8", "replace") +
                  (exc.stderr or b"").decode("utf-8", "replace") + "\n[opensssl s_client timed out]")
        rc = -1
    out_path = Path(out_dir) / f"{label}.openssl-sclient.txt"
    header = "$ " + " ".join(cmd) + f"\n\nreturncode={rc} timed_out={timed_out}\n\n"
    out_path.write_text(header + output)

    highlights: list[str] = []
    for line in output.splitlines():
        stripped = line.strip()
        if any(k in stripped for k in (
                "Verify return code", "Verify error", "alert", "Alert number",
                "Protocol  ", "Cipher is", "handshake failure", "CONNECTED",
                "errno=", "error:", "depth=", "s:=", "i:=")):
            highlights.append(stripped)

    # Parse the authoritative failure facts out of the raw OpenSSL trace.
    # Note: with -verify_return_error a client-side verification abort can
    # still leave a session-block "Verify return code: 0 (ok)" line; the
    # callback's "verify error:num=N" line + process exit code are authoritative.
    verdict: dict[str, Any] = {}
    m = re.search(r"verify error:num=(\d+):\s*([^\r\n]*)", output)
    if m:
        verdict["client_verify_code"] = int(m.group(1))
        verdict["client_verify_message"] = m.group(2).strip()
    else:
        m2 = re.search(r"Verify return code:\s*(\d+)\s*\(([^)]*)\)", output)
        if m2 and int(m2.group(1)) != 0:
            verdict["client_verify_code"] = int(m2.group(1))
            verdict["client_verify_message"] = m2.group(2).strip()
    ma = re.search(r"SSL alert number\s+(\d+)", output)
    if ma:
        verdict["alert_number"] = int(ma.group(1))
    mn = re.search(r"tlsv1 alert (.+?):", output)
    if mn:
        verdict["alert_name"] = mn.group(1).strip().replace(" ", "_")
    if "Connection refused" in output or "errno=111" in output:
        verdict["connect_refused"] = True

    return {"label": label, "path": str(out_path), "returncode": rc,
            "timed_out": timed_out, "highlights": highlights[:40],
            "verdict": verdict, "command": " ".join(cmd)}


# ---------------------------------------------------------------------------
# Persistent session worker processes
# ---------------------------------------------------------------------------
@dataclass
class SessionHandle:
    node: str
    label: str
    material_dir: Path
    url: str
    event_path: Path
    stderr_path: Path
    proc: subprocess.Popen | None = None
    started_at: float = field(default_factory=time.time)

    def start(self) -> "SessionHandle":
        self.event_path.parent.mkdir(parents=True, exist_ok=True)
        if self.event_path.exists():
            self.event_path.unlink()
        self.stderr_path.write_text("")
        env = dict(os.environ)
        env["PYTHONPATH"] = str(PROJECT_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "rotlab.session_worker",
             "--node", self.node, "--material-dir", str(self.material_dir),
             "--url", self.url, "--out", str(self.event_path),
             "--duration", "600", "--interval", "1", "--timeout", "8"],
            cwd=str(PROJECT_ROOT), env=env,
            stdout=open(self.stderr_path, "w", encoding="utf-8"),
            stderr=subprocess.STDOUT,
            # New process group so we can signal the worker alone.
            start_new_session=True,
        )
        return self

    def stop_graceful(self, wait: float = 8.0) -> None:
        if self.proc is None or poll(self.proc) is not None:
            return
        try:
            os.killpg(self.proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        try:
            self.proc.wait(timeout=wait)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            self.proc.wait(timeout=5)

    @staticmethod
    def read_events(path: Path) -> list[dict[str, Any]]:
        if not Path(path).exists():
            return []
        events = []
        for line in Path(path).read_text().splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return events

    def events(self) -> list[dict[str, Any]]:
        return self.read_events(self.event_path)

    def summary(self) -> dict[str, Any]:
        evs = self.events()
        pings = [e for e in evs if e.get("kind") == "ping"]
        ok = [e for e in pings if e.get("ok")]
        fail = [e for e in pings if not e.get("ok")]
        conn_ids = []
        gen_pairs = []
        for e in ok:
            cid = e.get("conn_id")
            if cid and cid not in conn_ids:
                conn_ids.append(cid)
            gen_pairs.append((e.get("server_config_generation"), e.get("server_generation"),
                              e.get("peer_generation"), cid))
        return {
            "node": self.node, "label": self.label,
            "material_dir": str(self.material_dir), "url": self.url,
            "event_file": str(self.event_path), "stderr_file": str(self.stderr_path),
            "pid": self.proc.pid if self.proc else None,
            "ping_count": len(pings), "ok_count": len(ok), "fail_count": len(fail),
            "distinct_conn_ids": conn_ids,
            "generation_trace": gen_pairs,
            "failures": [{"t": e.get("t"), "error": e.get("error"), "stage": e.get("stage"),
                          "tls_alert": e.get("tls_alert")} for e in fail[-5:]],
            "stopped": poll(self.proc) is not None if self.proc else None,
        }


def poll(proc: subprocess.Popen) -> int | None:
    return proc.poll()


# ---------------------------------------------------------------------------
# Removal gate — the operational decision core
# ---------------------------------------------------------------------------
@dataclass
class GateObservation:
    actor: str
    node_id: str | None
    group: str | None
    ok: bool
    ts: float
    server_generation: str | None
    peer_generation: str | None
    url: str
    stage: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def evaluate_removal_gate(observations: list[GateObservation], *,
                          identities: list[dict[str, str]],
                          ttl_seconds: float = 300.0,
                          now: float | None = None,
                          legacy_sessions_open: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Decide whether old trust / the old target may be removed.

    ``identities`` is the fleet registry: [{node_id, group, must_observe: 'v2'}].
    The gate is EVIDENCE-BASED: each identity must have at least one successful
    REAL connection within the TTL that reports both the presented server cert
    and the observed peer client cert as generation v2. A node that only has a
    config-push record does NOT count.

    A second, connection-inventory condition reports long-lived sessions that
    were authenticated with v1 material: trust removal does not kill an already
    established TLS connection, so such sessions must either be drained or
    explicitly accepted as out-of-band.
    """
    now = now if now is not None else time.time()
    criteria: list[dict[str, Any]] = []
    blockers: list[str] = []

    recent = [o for o in observations if (now - o.ts) <= ttl_seconds]
    by_node: dict[str, list[GateObservation]] = {}
    for o in recent:
        key = o.node_id or o.actor
        by_node.setdefault(key, []).append(o)

    covered: list[str] = []
    missing: list[str] = []
    wrong_gen: list[str] = []
    for ident in identities:
        nid = ident["node_id"]
        obs = by_node.get(nid, [])
        good = [o for o in obs if o.ok and o.server_generation == "v2"
                and o.peer_generation == "v2"]
        if good:
            covered.append(nid)
            criteria.append({
                "criterion": f"node {nid} ({ident.get('group')}) has a recent successful "
                             f"v2<->v2 real connection",
                "status": "pass",
                "evidence_count": len(good),
                "last_ts": max(o.ts for o in good),
            })
        else:
            if obs and any(o.ok for o in obs):
                wrong_gen.append(nid)
                criteria.append({
                    "criterion": f"node {nid} has a recent success but not on v2/v2",
                    "status": "fail", "observations": [o.to_dict() for o in obs[-3:]],
                })
            else:
                missing.append(nid)
                criteria.append({
                    "criterion": f"node {nid} ({ident.get('group')}) has NO recent successful connection",
                    "status": "fail",
                    "last_stage": obs[-1].stage if obs else None,
                    "last_error": (obs[-1].stage if obs else "never probed"),
                })
            blockers.append(f"{nid}: no verified v2/v2 connection")

    sessions = legacy_sessions_open or []
    open_legacy = [s for s in sessions if s.get("peer_generation") == "v1"
                   and s.get("still_open", True)]
    session_criterion = {
        "criterion": "no undrained long-lived session authenticated with v1 cert",
        "status": "pass" if not open_legacy else "warn",
        "open_legacy_sessions": open_legacy,
        "meaning": ("old trust removal affects only NEW handshakes; established v1 "
                    "connections keep working until closed. Drain them or accept explicitly."),
    }
    criteria.append(session_criterion)
    if open_legacy:
        blockers.append("undrained v1-authenticated sessions: "
                        + ",".join(s.get("node", "?") for s in open_legacy))

    green = not missing and not wrong_gen
    return {
        "green": green,
        "decided_at": now,
        "ttl_seconds": ttl_seconds,
        "covered": covered,
        "missing": missing,
        "wrong_generation": wrong_gen,
        "blockers": blockers,
        "criteria": criteria,
        "decision": ("REMOVE_OLD_TRUST" if green and not open_legacy
                     else ("HOLD_UNTIL_NODES_CATCH_UP" if green else "DO_NOT_REMOVE")),
    }
