"""labctl — operations entry point for the mTLS rotation lab.

Subcommands
-----------
init          Generate the two-generation PKI and per-node material layout.
serve         Run a standalone mTLS target (foreground) for manual inspection.
probe         Run one real mTLS probe and print the classified JSON report.
session       Run a persistent keep-alive session worker.
push          Atomically deliver a cert generation / trust bundle to a node.
gate          Probe all identities; evaluate the old-trust removal gate.
drill-a       Run the trust-expansion-first drill (strategy A).
drill-b       Run the grouped drain-and-switch drill (strategy B).
run-all       init + drill-a + drill-b.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

from rotlab.certutil import PROJECT_ROOT, DEFAULT_STATE
from rotlab.probe import probe_once
from rotlab.session_worker import main as session_main


def _state(args: argparse.Namespace) -> Path:
    return Path(args.state) if getattr(args, "state", None) else DEFAULT_STATE


def cmd_init(args: argparse.Namespace) -> int:
    state = _state(args)
    state.mkdir(parents=True, exist_ok=True)
    script = PROJECT_ROOT / "rotlab" / "pki_init.sh"
    print(f"[labctl] generating PKI under {state}/pki ...")
    proc = subprocess.run(["bash", str(script), str(state)], cwd=str(PROJECT_ROOT))
    return proc.returncode


def cmd_serve(args: argparse.Namespace) -> int:
    from rotlab.server import start_server_from_manifest
    state = _state(args)
    pki = state / "pki"
    if not (pki / "manifest.json").exists():
        print("[labctl] PKI not found; running init first ...", file=sys.stderr)
        if cmd_init(argparse.Namespace(state=str(state))) != 0:
            return 1
    server = start_server_from_manifest(
        name=f"serve-{args.profile}", pki=pki, profile=args.profile, state_root=state)
    if args.port:
        # The factory binds port 0; restart on the requested fixed port if given.
        server.stop()
        from rotlab.server import TargetServer
        from rotlab.certutil import load_manifest
        manifest = load_manifest(pki)
        if args.profile in ("a", "b-old", "old"):
            cert, key, trust = (pki / "server/old/server.crt.pem",
                                pki / "server/old/server.key.pem",
                                pki / "trust/server-client-old.pem")
            app = {"service": "mtls-lab-target", "profile": args.profile,
                   "config_generation": 1}
        else:
            cert, key, trust = (pki / "server/new/server.crt.pem",
                                pki / "server/new/server.key.pem",
                                pki / "trust/server-client-new.pem")
            app = {"service": "mtls-lab-target", "profile": args.profile,
                   "config_generation": 1}
        server = TargetServer(name=f"serve-{args.profile}", host=args.host, port=args.port,
                              cert=cert, key=key, trust=trust, app_config=app,
                              manifest=manifest).start()
    print(f"[labctl] mTLS target '{args.profile}' listening on {server.url}")
    print("[labctl] endpoints: GET /v1/whoami, GET /v1/ping, GET /admin/state, "
          "POST /admin/reload, POST /admin/shutdown")
    print("[labctl] Ctrl-C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[labctl] stopping ...")
        server.stop()
    return 0


def cmd_probe(args: argparse.Namespace) -> int:
    kwargs = dict(url=args.url, node_id=args.node, actor=args.actor,
                  timeout=args.timeout, path=args.path)
    if args.material_dir:
        kwargs["material_dir"] = args.material_dir
    else:
        if not (args.cert and args.key and args.trust):
            print("error: provide --material-dir or all of --cert/--key/--trust", file=sys.stderr)
            return 2
        kwargs.update(cert_path=args.cert, key_path=args.key, trust_path=args.trust)
    result = probe_once(**kwargs)
    print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False, default=str))
    return 0 if result.ok else 3


def cmd_session(args: argparse.Namespace) -> int:
    return session_main([
        "--node", args.node, "--material-dir", args.material_dir, "--url", args.url,
        "--out", args.out, "--duration", str(args.duration),
        "--interval", str(args.interval), "--timeout", str(args.timeout)])


def cmd_push(args: argparse.Namespace) -> int:
    """Operator delivery channel: atomically install cert/trust material."""
    from rotlab.labops import push_node_material
    if args.cert_gen is None and args.trust_set is None:
        print("error: specify at least one of --cert-gen {old,new} or "
              "--trust-set {old,dual,new}", file=sys.stderr)
        return 2
    state = _state(args)
    material_dir = args.material_dir or (state / "nodes" / args.node)
    changed = push_node_material(
        state, args.node, material_dir,
        cert_gen=args.cert_gen, trust_set=args.trust_set)
    print(json.dumps({"node": args.node,
                      "material_dir": str(Path(material_dir).resolve()),
                      "changed": changed}, indent=2, ensure_ascii=False))
    return 0


def cmd_gate(args: argparse.Namespace) -> int:
    """Evidence-based old-trust removal gate over REAL per-identity probes."""
    from rotlab.certutil import load_manifest
    from rotlab.labops import GateObservation, evaluate_removal_gate
    state = _state(args)
    manifest = load_manifest(state / "pki")
    groups = manifest.get("groups", {})
    node_ids = sorted({e.get("node_id") for e in manifest.get("entries", [])
                       if e.get("kind") == "client" and e.get("node_id")})
    identities = [{"node_id": nid, "group": groups.get(nid, "?")} for nid in node_ids]
    material_root = Path(args.material_root) if args.material_root else state / "nodes"

    observations: list[GateObservation] = []
    print(f"[labctl] gate: probing {len(node_ids)} identities against {args.url} ...",
          file=sys.stderr)
    for nid in node_ids:
        md = material_root / nid
        result = probe_once(url=args.url, material_dir=md, node_id=nid,
                            actor=f"gate-{nid}", path="/v1/whoami",
                            timeout=args.timeout)
        print(f"  {result.one_line()}", file=sys.stderr)
        sr = result.server_report or {}
        sp = sr.get("server_presented") or {}
        pr = sr.get("peer") or {}
        observations.append(GateObservation(
            actor=f"gate-{nid}", node_id=nid, group=groups.get(nid),
            ok=result.ok, ts=time.time(),
            server_generation=sp.get("generation"),
            peer_generation=pr.get("generation"),
            url=args.url,
            stage=result.stage if not result.ok else None))

    legacy_open = [{"node": nid, "peer_generation": "v1", "still_open": True}
                   for nid in (args.legacy_open or [])]
    decision = evaluate_removal_gate(
        observations, identities=identities,
        ttl_seconds=args.ttl, legacy_sessions_open=legacy_open)
    print(json.dumps(decision, indent=2, ensure_ascii=False, default=str))
    return 0 if decision["decision"] == "REMOVE_OLD_TRUST" else 3


def cmd_drill_a(args: argparse.Namespace) -> int:
    from rotlab.orchestrator import run_drill_a
    state = _state(args)
    if not (state / "pki/manifest.json").exists():
        cmd_init(argparse.Namespace(state=str(state)))
    out = run_drill_a(state)
    print("\n[labctl] Drill A finished.")
    print(f"  report: {out['report_md']}")
    metrics = out["recorder"].report["metrics"]
    print(f"  probes={metrics['probes']} ok={metrics['ok']} failed={metrics['failed']} "
          f"stages={metrics['fail_stages']} incidents={metrics['incidents']}")
    return 0


def cmd_drill_b(args: argparse.Namespace) -> int:
    from rotlab.orchestrator import run_drill_b
    state = _state(args)
    if not (state / "pki/manifest.json").exists():
        cmd_init(argparse.Namespace(state=str(state)))
    out = run_drill_b(state)
    print("\n[labctl] Drill B finished.")
    print(f"  report: {out['report_md']}")
    metrics = out["recorder"].report["metrics"]
    print(f"  probes={metrics['probes']} ok={metrics['ok']} failed={metrics['failed']} "
          f"stages={metrics['fail_stages']} incidents={metrics['incidents']}")
    return 0


def cmd_run_all(args: argparse.Namespace) -> int:
    state = _state(args)
    cmd_init(argparse.Namespace(state=str(state)))
    rc_a = cmd_drill_a(argparse.Namespace(state=str(state)))
    rc_b = cmd_drill_b(argparse.Namespace(state=str(state)))
    return rc_a or rc_b


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="labctl",
                                description="mTLS certificate-rotation lab operations program")
    p.add_argument("--state", default=str(DEFAULT_STATE), help="lab state directory")
    sub = p.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("init", help="generate PKI and node material")
    sp.set_defaults(func=cmd_init)

    sp = sub.add_parser("serve", help="run a standalone mTLS target")
    sp.add_argument("--profile", choices=["a", "b-old", "b-new", "old", "new"], default="a")
    sp.add_argument("--host", default="127.0.0.1")
    sp.add_argument("--port", type=int, default=0)
    sp.set_defaults(func=cmd_serve)

    sp = sub.add_parser("probe", help="one real mTLS probe with stage classification")
    sp.add_argument("--url", required=True)
    sp.add_argument("--material-dir")
    sp.add_argument("--cert"); sp.add_argument("--key"); sp.add_argument("--trust")
    sp.add_argument("--node"); sp.add_argument("--actor")
    sp.add_argument("--path", default="/v1/whoami")
    sp.add_argument("--timeout", type=float, default=8.0)
    sp.set_defaults(func=cmd_probe)

    sp = sub.add_parser("session", help="run a persistent session worker")
    sp.add_argument("--node", required=True)
    sp.add_argument("--material-dir", required=True)
    sp.add_argument("--url", required=True)
    sp.add_argument("--out", required=True)
    sp.add_argument("--duration", type=float, default=600)
    sp.add_argument("--interval", type=float, default=1.0)
    sp.add_argument("--timeout", type=float, default=8.0)
    sp.set_defaults(func=cmd_session)

    sp = sub.add_parser("push", help="atomically deliver cert/trust material to a node")
    sp.add_argument("--node", required=True)
    sp.add_argument("--material-dir", help="default: <state>/nodes/<node>")
    sp.add_argument("--cert-gen", choices=["old", "new"], help="install this identity's cert/key")
    sp.add_argument("--trust-set", choices=["old", "dual", "new"],
                    help="install this client's server-CA trust bundle")
    sp.set_defaults(func=cmd_push)

    sp = sub.add_parser("gate", help="probe every identity and decide old-trust removal")
    sp.add_argument("--url", required=True)
    sp.add_argument("--material-root", help="default: <state>/nodes (per-node <id>/ dirs)")
    sp.add_argument("--ttl", type=float, default=300.0, help="observation TTL seconds")
    sp.add_argument("--timeout", type=float, default=8.0)
    sp.add_argument("--legacy-open", nargs="*", default=[],
                    help="node ids with undrained v1-authenticated long-lived sessions")
    sp.set_defaults(func=cmd_gate)

    sp = sub.add_parser("drill-a", help="run strategy A drill (trust expansion first)")
    sp.set_defaults(func=cmd_drill_a)

    sp = sub.add_parser("drill-b", help="run strategy B drill (grouped drain-switch)")
    sp.set_defaults(func=cmd_drill_b)

    sp = sub.add_parser("run-all", help="init + both drills")
    sp.set_defaults(func=cmd_run_all)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
