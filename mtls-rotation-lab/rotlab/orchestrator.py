"""End-to-end rotation drills.

``run_drill_a`` — Strategy A "expand the trust set first" on ONE reloadable
target: mixed cert-first / trust-first ordering, a failed app reload and a
cert/key mismatch reload (old context + established connections survive),
server cert generation switch, a deliberate premature old-trust removal that
re-interrupts the late cohort, rollback + catch-up, evidence-based gate, then
safe old-trust removal.

``run_drill_b`` — Strategy B "grouped drain-and-switch" on TWO parallel
targets (old/new): three groups cut over one at a time with drain, per-group
ordering faults at the exact handshake step, and a frozen late straggler
still served by the retained old target until the gate allows retirement.

Every verdict comes from a REAL loopback mTLS connection (probe_once or the
session workers); failures are cross-checked with ``openssl s_client``.
"""
from __future__ import annotations

import json
import shutil
import time
from pathlib import Path
from typing import Any

from rotlab.certutil import PROJECT_ROOT
from rotlab.labops import (
    GateObservation, LabEnv, SessionHandle, evaluate_removal_gate,
    openssl_s_client_evidence,
)
from rotlab.probe import ProbeResult, probe_once
from rotlab.report import write_reports
from rotlab.server import TargetServer

GROUP_OF = {
    "c01": "g-canary", "c02": "g-canary",
    "c03": "g-core", "c04": "g-core", "c05": "g-core", "c06": "g-core",
    "c07": "g-late", "c08": "g-late",
}
ALL_NODES = list(GROUP_OF)


class DrillRecorder:
    def __init__(self, drill: str, strategy_title: str, env: LabEnv):
        self.env = env
        self.report: dict[str, Any] = {
            "drill": drill,
            "run_id": env.run_id,
            "started_at_human": time.strftime("%Y-%m-%d %H:%M:%S"),
            "strategy_title": strategy_title,
            "targets": {},
            "actions": [],
            "incidents": [],
            "phase_matrices": [],
            "sessions": [],
            "gate_decisions": [],
            "ops_faults": [],
            "metrics": {"probes": 0, "ok": 0, "failed": 0,
                        "fail_stages": {}, "incidents": 0},
            "conclusion": "",
        }
        self.gate_obs: list[GateObservation] = []
        self.sessions: list[SessionHandle] = []
        self._incident_seq = 0

    # -- logging -------------------------------------------------------------
    def action(self, phase: str, action: str, detail: Any = None) -> None:
        rec = {"ts": round(time.time(), 3), "phase": phase, "action": action,
               "detail": detail}
        self.report["actions"].append(rec)
        print(f"  [{phase}] {action}" + (f" :: {detail}" if detail and not isinstance(detail, (dict, list)) else ""))

    def ops_fault(self, phase: str, title: str, response: tuple[int, dict],
                  followup: ProbeResult | None = None) -> dict:
        rec = {"phase": phase, "title": title,
               "http_status": response[0], "response": response[1],
               "followup_after_failure": followup.to_dict() if followup else None}
        self.report["ops_faults"].append(rec)
        print(f"  [OPS-FAULT] {title}: HTTP {response[0]} stage={response[1].get('stage')}")
        return rec

    # -- probing -------------------------------------------------------------
    def probe(self, *, phase: str, node_id: str | None = None, actor: str | None = None,
              material_dir: str | Path, url: str, group: str | None = None,
              material_label: str | None = None, record_gate: bool = True,
              path: str = "/v1/whoami") -> ProbeResult:
        r = probe_once(url=url, material_dir=material_dir, node_id=node_id,
                       actor=actor, path=path)
        self.report["metrics"]["probes"] += 1
        if r.ok:
            self.report["metrics"]["ok"] += 1
        else:
            self.report["metrics"]["failed"] += 1
            self.report["metrics"]["fail_stages"][r.stage] = \
                self.report["metrics"]["fail_stages"].get(r.stage, 0) + 1
        if record_gate:
            sr = (r.server_report or {}).get("server_presented") or {}
            pr = (r.server_report or {}).get("peer") or {}
            self.gate_obs.append(GateObservation(
                actor=actor or node_id or "?", node_id=node_id,
                group=group or (GROUP_OF.get(node_id) if node_id else None),
                ok=r.ok, ts=time.time(),
                server_generation=sr.get("generation"),
                peer_generation=pr.get("generation"), url=url, stage=r.stage))
        print("    " + r.one_line())
        return r

    def matrix(self, phase: str, title: str, actors: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Run a full real-connection matrix; actors: dicts with keys
        node_id/actor/material_dir/url/group/material_label."""
        rows: list[dict[str, Any]] = []
        for a in actors:
            r = self.probe(phase=phase, **{k: v for k, v in a.items()
                                           if k in ("node_id", "actor", "material_dir", "url",
                                                    "group", "material_label")})
            row = r.to_dict()
            row["group"] = a.get("group") or GROUP_OF.get(a.get("node_id") or "", "—")
            row["material_label"] = a.get("material_label") or \
                (Path(a["material_dir"]).name if a.get("material_dir") else "?")
            rows.append(row)
        self.report["phase_matrices"].append({"phase": phase, "title": title, "matrix": rows})
        ok_nodes = [r.get("node_id") or r.get("actor") for r in rows if r["ok"]]
        fail_nodes = [(r.get("node_id") or r.get("actor"), r["stage"], r["stage_step"])
                      for r in rows if not r["ok"]]
        print(f"    matrix '{title}': {len(ok_nodes)} OK {ok_nodes}; FAIL {fail_nodes}")
        return rows

    @staticmethod
    def servable_summary(rows: list[dict[str, Any]], extra_open_sessions: list[dict] | None = None) -> str:
        ok = [r.get("node_id") or r.get("actor") for r in rows if r["ok"]]
        fail = [f"{r.get('node_id') or r.get('actor')}@step{r['stage_step']}/{r['stage']}"
                for r in rows if not r["ok"]]
        s = f"新握手成功范围 {len(ok)} 个：{', '.join(ok) or '无'}；失败范围 {len(fail)} 个：{', '.join(fail) or '无'}。"
        if extra_open_sessions:
            s += " 仍在服务的既有长连接：" + ", ".join(
                f"{x['node']}({x['label']}, conn={x.get('conn_id')}, peer_gen={x.get('peer_gen')})"
                for x in extra_open_sessions) + "。"
        return s

    # -- incidents -----------------------------------------------------------
    def incident(self, *, phase: str, title: str, failure: ProbeResult,
                 matrix_rows: list[dict[str, Any]], port: int,
                 evidence_cert: Path, evidence_key: Path, evidence_trust: Path,
                 remediation: str) -> dict[str, Any]:
        self._incident_seq += 1
        prefix = "A" if self.report["drill"] == "drill-a" else "B"
        iid = f"{prefix}-INC{self._incident_seq:02d}"
        # Capture the independent OpenSSL trace over TLS 1.2: in TLS 1.2 the
        # server verifies the client Certificate before the handshake completes,
        # so the rejected step and alert number are unambiguous in s_client.
        ev = openssl_s_client_evidence(
            label=f"{iid}-{failure.stage}", port=port,
            cert=evidence_cert, key=evidence_key, trust=evidence_trust,
            tls12=True, out_dir=self.env.evidence_dir)
        inc = {
            "id": iid, "phase": phase, "title": title,
            "failure": failure.to_dict(),
            "openssl_evidence": ev,
            "matrix": matrix_rows,
            "servable_summary": self.servable_summary(matrix_rows),
            "remediation": remediation,
        }
        self.report["incidents"].append(inc)
        self.report["metrics"]["incidents"] += 1
        print(f"  !! INCIDENT {iid}: step {failure.stage_step} {failure.stage} — {title}")
        return inc

    # -- sessions ------------------------------------------------------------
    def start_session(self, *, node: str, label: str, material_dir: Path, url: str) -> SessionHandle:
        h = SessionHandle(node=node, label=label, material_dir=Path(material_dir), url=url,
                          event_path=self.env.sessions_dir / f"{label}.jsonl",
                          stderr_path=self.env.sessions_dir / f"{label}.stderr.log")
        h.start()
        self.sessions.append(h)
        time.sleep(2.2)  # let it accumulate a couple of pings
        return h

    def stop_session(self, h: SessionHandle) -> dict[str, Any]:
        h.stop_graceful()
        time.sleep(0.3)
        summ = h.summary()
        self.report["sessions"].append(summ)
        print(f"  session {h.label}: pings ok={summ['ok_count']} fail={summ['fail_count']} "
              f"conns={summ['distinct_conn_ids']}")
        return summ

    def stop_all_sessions(self) -> None:
        for h in self.sessions:
            if h.proc is not None and h.proc.poll() is None:
                h.stop_graceful()
            if not any(s.get("label") == h.label for s in self.report["sessions"]):
                self.report["sessions"].append(h.summary())

    def session_live_info(self, h: SessionHandle) -> dict[str, Any]:
        evs = h.events()
        pings = [e for e in evs if e.get("kind") == "ping" and e.get("ok")]
        last = pings[-1] if pings else {}
        conn_ids = []
        peer_gen = None
        for e in pings:
            if e.get("conn_id") and e["conn_id"] not in conn_ids:
                conn_ids.append(e["conn_id"])
            peer_gen = e.get("peer_generation", peer_gen)
        return {"node": h.node, "label": h.label,
                "conn_id": conn_ids[-1] if conn_ids else None,
                "conn_ids": conn_ids, "peer_gen": peer_gen,
                "ok_pings": len(pings), "last": last}

    # -- gate ----------------------------------------------------------------
    def gate(self, phase: str, identities: list[dict[str, str]],
             legacy_sessions_open: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        g = evaluate_removal_gate(self.gate_obs, identities=identities,
                                  legacy_sessions_open=legacy_sessions_open)
        g["phase"] = phase
        self.report["gate_decisions"].append(g)
        print(f"  [GATE @ {phase}] verdict={g['decision']} covered={g['covered']} "
              f"missing={g['missing']} blockers={g['blockers']}")
        return g

    def finalize(self, conclusion: str) -> tuple[Path, Path]:
        self.report["conclusion"] = conclusion
        self.report["finished_at_human"] = time.strftime("%Y-%m-%d %H:%M:%S")
        self.report["metrics"]["elapsed_seconds"] = round(
            time.time() - time.mktime(time.strptime(self.report["started_at_human"],
                                                    "%Y-%m-%d %H:%M:%S")), 1)
        jp, mp = write_reports(self.env.run_dir, self.report)
        print(f"\nReport written: {jp}\n                {mp}")
        return jp, mp


def reset_recovery_snapshots(env: LabEnv) -> None:
    """Restore the two frozen late-node states used by both drills."""
    rec = env.state_root / "recovery"
    c07 = rec / "c07-full-stale"
    c08 = rec / "c08-trust-expanded"
    shutil.rmtree(c07, ignore_errors=True)
    shutil.rmtree(c08, ignore_errors=True)
    c07.mkdir(parents=True)
    c08.mkdir(parents=True)
    shutil.copy(env.client_cert("c07", "old"), c07 / "cert.pem")
    shutil.copy(env.client_key("c07", "old"), c07 / "key.pem")
    os_chmod(c07 / "key.pem")
    shutil.copy(env.trust_bundle("client-server", "old"), c07 / "trust.pem")
    shutil.copy(env.client_cert("c08", "old"), c08 / "cert.pem")
    shutil.copy(env.client_key("c08", "old"), c08 / "key.pem")
    os_chmod(c08 / "key.pem")
    shutil.copy(env.trust_bundle("client-server", "dual"), c08 / "trust.pem")


def os_chmod(p: Path) -> None:
    p.chmod(0o600)


def reset_node_dirs(env: LabEnv, nodes: list[str] | None = None) -> None:
    for nid in nodes or ALL_NODES:
        env.push_material(nid, env.node_dir(nid), cert_gen="old", trust_set="old")


def identities() -> list[dict[str, str]]:
    return [{"node_id": n, "group": GROUP_OF[n]} for n in ALL_NODES]


def dump_server_events(server: TargetServer, path: Path) -> None:
    path.write_text(json.dumps(list(server.events), indent=2, default=str, ensure_ascii=False))


# ===========================================================================
# DRILL A — expand trust first
# ===========================================================================
def run_drill_a(state_root: str | Path | None = None) -> dict[str, Any]:
    env = LabEnv(state_root=state_root, drill_name="drill-a")
    rec = DrillRecorder("drill-a",
                        "策略 A：先扩大信任集合（dual-trust），再按客户端节奏换证书，最后凭门禁收缩旧信任",
                        env)
    reset_recovery_snapshots(env)
    reset_node_dirs(env)
    fault_dir = env.run_dir / "fault"
    fault_dir.mkdir(exist_ok=True)

    server = TargetServer(
        name="target-A",
        cert=env.server_cert("old"), key=env.server_key("old"),
        trust=env.trust_bundle("server-client", "old"),
        app_config={"service": "mtls-lab-target", "phase": "A0-baseline",
                    "config_generation": 1, "build": "26.11.1529-v1"},
        manifest=env.manifest).start()
    rec.report["targets"]["A"] = {"url": server.url, "role": "single reloadable mTLS target",
                                  "initial": "server-old cert + server-client-old trust"}
    url = server.url
    print(f"\n=== DRILL A start; target-A on {url} ===")

    try:
        # ---- A0 baseline ---------------------------------------------------
        rec.action("A0-baseline", "启动目标并建立基线：8 个客户端全部 v1 证书 + old 信任")
        actors = [{"node_id": n, "material_dir": env.node_dir(n), "url": url}
                  for n in ALL_NODES]
        m0 = rec.matrix("A0-baseline", "基线：全部 old/old vs old server", actors)
        assert all(r["ok"] for r in m0), "baseline must be all green"

        s_c01 = rec.start_session(node="c01", label="A-sess-c01-certfirst",
                                  material_dir=env.node_dir("c01"), url=url)
        s_c03 = rec.start_session(node="c03", label="A-sess-c03-trustfirst",
                                  material_dir=env.node_dir("c03"), url=url)
        s_c07 = rec.start_session(node="c07", label="A-sess-c07-late",
                                  material_dir=env.node_dir("c07"), url=url)
        rec.action("A0-baseline", "为 c01/c03/c07 建立持久 keep-alive 会话（旧证书认证）",
                  {h.label: rec.session_live_info(h) for h in (s_c01, s_c03, s_c07)})

        # ---- A1 heterogeneous ordering BEFORE trust expansion --------------
        rec.action("A1-ordering", "现实中的非均匀上线：c01 先换证书（new cert，信任仍 old）")
        env.push_material("c01", env.node_dir("c01"), cert_gen="new")
        f_c01 = rec.probe(phase="A1-ordering", node_id="c01",
                          material_dir=env.node_dir("c01"), url=url)
        # Full matrix at the cert-first failure moment.
        a1_actors = [
            {"node_id": "c01", "material_dir": env.node_dir("c01"), "url": url,
             "material_label": "c01: cert=NEW trust=old"},
        ] + [{"node_id": n, "material_dir": env.node_dir(n), "url": url,
              "material_label": f"{n}: cert=old trust=old"}
             for n in ALL_NODES if n != "c01"]
        m_a1 = rec.matrix("A1-ordering", "c01 证书先换、信任未扩时的全量矩阵", a1_actors)
        rec.incident(phase="A1-ordering",
                     title="c01 先换出新证书，但服务器仍只信任 ca-old：服务器在客户端证书校验步拒绝",
                     failure=f_c01, matrix_rows=m_a1, port=server.port,
                     evidence_cert=env.node_dir("c01") / "cert.pem",
                     evidence_key=env.node_dir("c01") / "key.pem",
                     evidence_trust=env.node_dir("c01") / "trust.pem",
                     remediation=("先把 ca-new 加入服务器 client-trust（扩大信任集合），"
                                   "或让该客户端先收到 dual 信任再换证书。"))

        rec.action("A1-ordering", "对照：c03 先收到 dual 信任配置、证书仍旧", )
        env.push_material("c03", env.node_dir("c03"), trust_set="dual")
        r_c03 = rec.probe(phase="A1-ordering", node_id="c03",
                          material_dir=env.node_dir("c03"), url=url)
        assert r_c03.ok and (r_c03.server_report or {})["server_presented"]["generation"] == "v1"

        # c07 goes offline (crash) before the global trust expansion.
        rec.action("A1-ordering", "c07 节点宕机/离线（停止其持久会话进程，物料冻结在 v1/old）")
        rec.stop_session(s_c07)

        # ---- A2 expand trust set globally ----------------------------------
        rec.action("A2-trust-expand", "策略 A 核心动作：服务器 client-trust 切换为 dual(old+new)，服务器证书保持 old")
        code, resp = server.admin_reload({
            "cert": env.server_cert("old"), "key": env.server_key("old"),
            "trust": env.trust_bundle("server-client", "dual"),
            "app_config": {"service": "mtls-lab-target", "phase": "A2-trust-expand",
                           "config_generation": 2, "build": "26.11.1529-v1-dual-trust"}})
        assert code == 200, resp
        rec.report["actions"][-1]["detail"] = {"http": code, "generation": resp.get("config_generation")}

        # Deliver dual trust to every ONLINE managed node (c01..c06, c08).
        for n in ["c01", "c02", "c03", "c04", "c05", "c06", "c08"]:
            env.push_material(n, env.node_dir(n), trust_set="dual")
        rec.action("A2-trust-expand", "向在线节点 c01..c06,c08 推送 dual 客户端信任；c07 离线，推送入队")

        a2_actors = [{"node_id": "c01", "material_dir": env.node_dir("c01"), "url": url,
                      "material_label": "c01: cert=NEW trust=dual（安全混合态）"}]
        for n in ["c02", "c03", "c04", "c05", "c06", "c08"]:
            a2_actors.append({"node_id": n, "material_dir": env.node_dir(n), "url": url,
                              "material_label": f"{n}: cert=old trust=dual"})
        m_a2 = rec.matrix("A2-trust-expand", "信任扩大后：任意证书代际组合均应成功", a2_actors)
        assert all(r["ok"] for r in m_a2), "dual trust must make all mixed states work"

        # c08 then crashes AFTER receiving dual trust but BEFORE cert rotation.
        rec.action("A2-trust-expand", "c08 在收到 dual 信任后、换证书前再次离线（冻结态 = old cert + dual trust）")

        # ---- A3 server cert rotation + failed reloads ----------------------
        bad_app = fault_dir / "app-bad.json"
        bad_app.write_text('{ "service": "mtls-lab-target", "config_generation": 3,  BROKEN JSON')
        good_app = fault_dir / "app-v2.json"
        good_app.write_text(json.dumps({"service": "mtls-lab-target",
                                        "phase": "A3-server-new", "config_generation": 3,
                                        "build": "26.11.1529-v2"}))

        rec.action("A3-reload", "故障注入 1/2：提交损坏的应用配置触发应用重载失败")
        code, resp = server.admin_reload({
            "cert": env.server_cert("new"), "key": env.server_key("new"),
            "trust": env.trust_bundle("server-client", "dual"),
            "app_config_path": str(bad_app)})
        followup = rec.probe(phase="A3-reload", node_id="c01",
                             material_dir=env.node_dir("c01"), url=url)
        rec.ops_fault("A3-reload", "应用配置 JSON 损坏 → 重载在 app_config_parse 阶段被拒，旧配置继续服务",
                      (code, resp), followup)
        assert code == 400 and resp["stage"] == "app_config_parse"
        assert followup.ok and followup.server_report["server_presented"]["generation"] == "v1"

        rec.action("A3-reload", "故障注入 2/2：新服务器证书配错私钥（cert/key mismatch）")
        code, resp = server.admin_reload({
            "cert": env.server_cert("new"), "key": env.bad_server_key(),
            "trust": env.trust_bundle("server-client", "dual"),
            "app_config_path": str(good_app)})
        followup2 = rec.probe(phase="A3-reload", node_id="c03",
                              material_dir=env.node_dir("c03"), url=url)
        rec.ops_fault("A3-reload", "证书与私钥不匹配 → 在 tls_load_cert_chain 阶段被拒，运行中的 SSLContext 未替换",
                      (code, resp), followup2)
        assert code == 400 and resp["stage"] == "tls_load_cert_chain"
        assert "KEY_VALUES_MISMATCH" in resp["error"]
        assert followup2.ok and followup2.server_report["server_presented"]["generation"] == "v1"

        # Evidence: the A0 sessions never dropped across both failed reloads.
        live_c01 = rec.session_live_info(s_c01)
        live_c03 = rec.session_live_info(s_c03)
        rec.action("A3-reload", "两次失败重载期间，A0 建立的 c01/c03 旧长连接持续 ping 成功",
                   {"c01": live_c01, "c03": live_c03})
        assert live_c01["ok_pings"] >= 3 and live_c03["ok_pings"] >= 3
        assert len(live_c01["conn_ids"]) == 1 and len(live_c03["conn_ids"]) == 1, \
            "old connections must keep the same conn id"

        rec.action("A3-reload", "校验通过后执行成功重载：服务器切换到 server-new(v2)，client-trust 仍为 dual")
        code, resp = server.admin_reload({
            "cert": env.server_cert("new"), "key": env.server_key("new"),
            "trust": env.trust_bundle("server-client", "dual"),
            "app_config_path": str(good_app)})
        assert code == 200, resp
        rec.report["actions"][-1]["detail"] = {"http": code, "generation": resp.get("config_generation"),
                                               "server_cert": "v2"}

        time.sleep(1.5)  # let session workers record pings against new config gen
        live_c01_after = rec.session_live_info(s_c01)
        live_c03_after = rec.session_live_info(s_c03)
        rec.action("A3-reload", "成功重载后：旧长连接 conn_id 不变、仍可 ping；响应中 server_config_generation 已推进但 peer_generation 仍为 v1",
                   {"c01": live_c01_after, "c03": live_c03_after})

        rec.action("A3-cert-rollout", "在线客户端分批换发 v2 证书（c02..c06；c01 已在 A1 换好）")
        a3_rows = []
        for n in ["c02", "c03", "c04", "c05", "c06"]:
            env.push_material(n, env.node_dir(n), cert_gen="new")
            r = rec.probe(phase="A3-cert-rollout", node_id=n,
                          material_dir=env.node_dir(n), url=url)
            a3_rows.append(r.to_dict())
        rec.report["phase_matrices"].append(
            {"phase": "A3-cert-rollout", "title": "在线客户端换发 v2 后逐条真实连接验证", "matrix": a3_rows})
        assert all(r["ok"] and r["server_report"]["server_presented"]["generation"] == "v2"
                   and r["server_report"]["peer"]["generation"] == "v2" for r in a3_rows)
        r_c01_new = rec.probe(phase="A3-cert-rollout", node_id="c01",
                               material_dir=env.node_dir("c01"), url=url)
        assert r_c01_new.ok and r_c01_new.server_report["peer"]["generation"] == "v2"

        g1 = rec.gate("A3-cert-rollout", identities(),
                      legacy_sessions_open=[{"node": "c01", "label": s_c01.label,
                                             "peer_generation": "v1", "still_open": True},
                                            {"node": "c03", "label": s_c03.label,
                                             "peer_generation": "v1", "still_open": True}])
        assert not g1["green"] or g1["decision"] != "REMOVE_OLD_TRUST"

        # ---- A4 late return + premature removal negative control -----------
        rec.action("A4-late-return", "晚到队列恢复：c08 冻结态=old cert+dual trust；c07 冻结态=old cert+old trust")
        c08_rec = env.state_root / "recovery/c08-trust-expanded"
        c07_rec = env.state_root / "recovery/c07-full-stale"

        rec.action("A4-negative", "⚠ 负面对照：在晚到节点尚未追上时，过早把服务器 client-trust 收缩为 new-only（删除旧 CA）")
        code, resp = server.admin_reload({
            "cert": env.server_cert("new"), "key": env.server_key("new"),
            "trust": env.trust_bundle("server-client", "new"),
            "app_config": {"service": "mtls-lab-target", "phase": "A4-premature-remove",
                           "config_generation": 4, "build": "26.11.1529-v2"}})
        assert code == 200, resp

        f_c08 = rec.probe(phase="A4-negative", node_id="c08", actor="late-c08-trust-expanded",
                          material_dir=c08_rec, url=url)
        m_a4_actors = [{"node_id": n, "material_dir": env.node_dir(n), "url": url,
                        "group": GROUP_OF[n], "material_label": f"{n}: cert=NEW trust=dual"}
                       for n in ["c01", "c02", "c03", "c04", "c05", "c06"]]
        m_a4_actors += [
            {"node_id": "c08", "actor": "late-c08-trust-expanded", "material_dir": c08_rec,
             "url": url, "group": "g-late", "material_label": "c08 恢复态: cert=old trust=dual"},
            {"node_id": "c07", "actor": "late-c07-full-stale", "material_dir": c07_rec,
             "url": url, "group": "g-late", "material_label": "c07 恢复态: cert=old trust=old"},
        ]
        f_c07 = rec.probe(phase="A4-negative", node_id="c07", actor="late-c07-full-stale",
                          material_dir=c07_rec, url=url)
        m_a4 = rec.matrix("A4-negative", "过早删除旧信任后的全量矩阵（含两个晚到恢复节点）", m_a4_actors)
        # The matrix re-probes everyone; locate the late failure rows.
        row_c08 = next(r for r in m_a4 if (r.get("node_id") == "c08" and r.get("actor")))
        row_c07 = next(r for r in m_a4 if (r.get("node_id") == "c07" and r.get("actor")))
        assert not row_c08["ok"] and row_c08["stage"] == "server_verify_client_cert"
        assert not row_c07["ok"] and row_c07["stage"] == "client_verify_server_cert"

        # Build incidents from the dedicated probes (same shapes; attach matrix).
        rec.incident(phase="A4-negative",
                     title="过早删除服务器旧 CA：晚到的 c08（有 dual 信任、旧证书）在步骤7 被 unknown_ca 拒绝",
                     failure=f_c08, matrix_rows=m_a4, port=server.port,
                     evidence_cert=c08_rec / "cert.pem", evidence_key=c08_rec / "key.pem",
                     evidence_trust=c08_rec / "trust.pem",
                     remediation=("立即把服务器 client-trust 回滚为 dual；为该节点补发 v2 证书后再走门禁。"
                                  "旧信任只能在所有身份都有 v2/v2 真实连接证据后删除。"))
        rec.incident(phase="A4-negative",
                     title="完全错过轮换的 c07（old 证书 + old 信任）在步骤4 校验新服务器证书链时失败",
                     failure=f_c07, matrix_rows=m_a4, port=server.port,
                     evidence_cert=c07_rec / "cert.pem", evidence_key=c07_rec / "key.pem",
                     evidence_trust=c07_rec / "trust.pem",
                     remediation=("先向节点推送 dual/new 客户端信任以通过服务器证书校验，再换发 v2 客户端证书；"
                                  "服务器侧 dual 信任期间两种旧证书都可恢复。"))

        # Rollback server trust to dual.
        rec.action("A4-rollback", "缓解：服务器 client-trust 回滚为 dual(old+new)")
        code, resp = server.admin_reload({
            "cert": env.server_cert("new"), "key": env.server_key("new"),
            "trust": env.trust_bundle("server-client", "dual"),
            "app_config": {"service": "mtls-lab-target", "phase": "A4-rollback-dual",
                           "config_generation": 5, "build": "26.11.1529-v2"}})
        assert code == 200
        rb_c08 = rec.probe(phase="A4-rollback", node_id="c08", actor="late-c08-trust-expanded",
                           material_dir=c08_rec, url=url)
        assert rb_c08.ok, "dual server trust must rescue c08's old cert immediately"
        rb_c07 = rec.probe(phase="A4-rollback", node_id="c07", actor="late-c07-full-stale",
                           material_dir=c07_rec, url=url)
        assert not rb_c07.ok and rb_c07.stage == "client_verify_server_cert", \
            "server rollback alone cannot fix a client whose own trust lacks ca-new"

        # Deliver the missing material to the recovered late nodes.
        rec.action("A4-catchup", "向恢复的晚到节点补发：c07 新证书+dual 信任；c08 补发新证书")
        env.push_material("c07", c07_rec, cert_gen="new", trust_set="dual")
        env.push_material("c08", c08_rec, cert_gen="new")
        ok_c07 = rec.probe(phase="A4-catchup", node_id="c07", actor="late-c07-recovered",
                           material_dir=c07_rec, url=url)
        ok_c08 = rec.probe(phase="A4-catchup", node_id="c08", actor="late-c08-recovered",
                           material_dir=c08_rec, url=url)
        assert ok_c07.ok and ok_c08.ok

        m_a4b = rec.matrix("A4-catchup", "晚到节点追上后：8 个身份全部 v2/v2", [
            {"node_id": n, "material_dir": env.node_dir(n), "url": url}
            for n in ["c01", "c02", "c03", "c04", "c05", "c06"]] + [
            {"node_id": "c07", "actor": "late-c07-recovered", "material_dir": c07_rec, "url": url},
            {"node_id": "c08", "actor": "late-c08-recovered", "material_dir": c08_rec, "url": url},
        ])
        assert all(r["ok"] for r in m_a4b)

        g2 = rec.gate("A4-catchup", identities(),
                      legacy_sessions_open=[{"node": "c01", "label": s_c01.label,
                                             "peer_generation": "v1", "still_open": True},
                                            {"node": "c03", "label": s_c03.label,
                                             "peer_generation": "v1", "still_open": True}])
        # Nodes are covered, but v1 long-lived sessions are still open -> HOLD/warn.
        assert g2["covered"] == ALL_NODES and g2["missing"] == []

        # ---- A5 safe removal ------------------------------------------------
        rec.action("A5-remove-old-trust", "门禁前先退流：优雅停止 A0 起建的 c01/c03 旧长连接（drain）")
        sum_c01 = rec.stop_session(s_c01)
        sum_c03 = rec.stop_session(s_c03)
        # Fresh v2 long-lived sessions to prove new connections carry v2.
        s_c01n = rec.start_session(node="c01", label="A-sess-c01-newv2",
                                   material_dir=env.node_dir("c01"), url=url)
        s_c03n = rec.start_session(node="c03", label="A-sess-c03-newv2",
                                   material_dir=env.node_dir("c03"), url=url)
        live_new_c01 = rec.session_live_info(s_c01n)
        live_new_c03 = rec.session_live_info(s_c03n)
        rec.action("A5-remove-old-trust", "新建立的 v2 长连接报告 peer_gen=v2（与旧会话 conn_id 不同）",
                   {"c01-new": live_new_c01, "c03-new": live_new_c03})

        rec.action("A5-remove-old-trust", "客户端侧先收缩：全部活动节点 trust 改为 new-only")
        for n in ALL_NODES:
            env.push_material(n, env.node_dir(n), cert_gen="new", trust_set="new")
        env.push_material("c07", c07_rec, trust_set="new")
        env.push_material("c08", c08_rec, trust_set="new")

        m_a5a = rec.matrix("A5-client-shrink", "客户端信任收缩为 new-only 后（服务器仍 dual）", [
            {"node_id": n, "material_dir": env.node_dir(n), "url": url} for n in ALL_NODES] + [
            {"node_id": "c07", "actor": "late-c07", "material_dir": c07_rec, "url": url},
            {"node_id": "c08", "actor": "late-c08", "material_dir": c08_rec, "url": url}])
        assert all(r["ok"] for r in m_a5a)

        rec.action("A5-remove-old-trust", "门禁通过后，服务器 client-trust 收缩为 new-only（正式删除旧 CA 信任）")
        code, resp = server.admin_reload({
            "cert": env.server_cert("new"), "key": env.server_key("new"),
            "trust": env.trust_bundle("server-client", "new"),
            "app_config": {"service": "mtls-lab-target", "phase": "A5-final-new-only",
                           "config_generation": 6, "build": "26.11.1529-v2"}})
        assert code == 200
        m_a5 = rec.matrix("A5-final", "旧信任删除后的最终全量验证：8 身份 v2/new-only 全部成功", [
            {"node_id": n, "material_dir": env.node_dir(n), "url": url} for n in ALL_NODES] + [
            {"node_id": "c07", "actor": "late-c07-final", "material_dir": c07_rec, "url": url},
            {"node_id": "c08", "actor": "late-c08-final", "material_dir": c08_rec, "url": url}])
        assert all(r["ok"] for r in m_a5)

        # Negative assertions: archived v1 material must now be rejected.
        legacy_dir = env.run_dir / "fault" / "legacy-c01-v1"
        legacy_dir.mkdir(exist_ok=True)
        shutil.copy(env.client_cert("c01", "old"), legacy_dir / "cert.pem")
        shutil.copy(env.client_key("c01", "old"), legacy_dir / "key.pem")
        shutil.copy(env.trust_bundle("client-server", "dual"), legacy_dir / "trust.pem")
        f_legacy_srv = rec.probe(phase="A5-remove-old-trust", actor="legacy-c01-oldcert-dualtrust",
                                  material_dir=legacy_dir, url=url, record_gate=False)
        legacy_oldtrust = env.run_dir / "fault" / "legacy-c01-v1-oldtrust"
        legacy_oldtrust.mkdir(exist_ok=True)
        shutil.copy(env.client_cert("c01", "old"), legacy_oldtrust / "cert.pem")
        shutil.copy(env.client_key("c01", "old"), legacy_oldtrust / "key.pem")
        shutil.copy(env.trust_bundle("client-server", "old"), legacy_oldtrust / "trust.pem")
        f_legacy_cli = rec.probe(phase="A5-remove-old-trust", actor="legacy-c01-oldcert-oldtrust",
                                 material_dir=legacy_oldtrust, url=url, record_gate=False)
        legacy_matrix = [f_legacy_srv.to_dict(), f_legacy_cli.to_dict()]
        assert not f_legacy_srv.ok and f_legacy_srv.stage == "server_verify_client_cert"
        assert not f_legacy_cli.ok and f_legacy_cli.stage == "client_verify_server_cert"
        rec.incident(phase="A5-remove-old-trust",
                     title="收缩生效的负向断言：归档 v1 证书在 new-only 服务器上分别在步骤7/步骤4 失败",
                     failure=f_legacy_srv, matrix_rows=legacy_matrix, port=server.port,
                     evidence_cert=legacy_dir / "cert.pem", evidence_key=legacy_dir / "key.pem",
                     evidence_trust=legacy_dir / "trust.pem",
                     remediation="这正是门禁要防止的情形：若在晚到节点恢复前删除旧信任，受影响范围就是所有仍持 v1 物料的节点。")

        # Drain the new sessions too, then final gate.
        rec.stop_session(s_c01n)
        rec.stop_session(s_c03n)
        g3 = rec.gate("A5-final", identities(), legacy_sessions_open=[])
        assert g3["decision"] == "REMOVE_OLD_TRUST", g3

        conclusion = (
            "策略 A（先扩大信任集合）在本演练中完整走通：dual-trust 窗口内，证书与信任的到达顺序"
            "任意组合都能完成握手（A1 中 c01 证书先换曾在步骤7 失败，信任扩大后恢复）；两次重载故障"
            "（坏应用配置、证书/私钥不匹配）均在验证阶段被拒，运行上下文与 A0 建立的旧长连接"
            "（conn_id 不变、持续 ping 成功）不受影响。负面对照证明：在 c07/c08 晚到节点未追上时"
            "过早删除服务器旧 CA，c08（old cert+dual trust）在步骤7 被 unknown_ca 拒绝、"
            "c07（old cert+old trust）在步骤4 校验新服务器证书时失败，而 c01–c06 的 v2 新连接"
            "与既有旧长连接仍可服务。待 8 个身份全部有近期 v2/v2 真实连接证据且旧长连接退流后，"
            "门禁裁决 REMOVE_OLD_TRUST，收缩后归档 v1 物料如预期被拒。"
        )
        jp, mp = rec.finalize(conclusion)
        dump_server_events(server, env.evidence_dir / "server-A-events.json")
        return {"report_json": str(jp), "report_md": str(mp), "recorder": rec, "env": env}
    finally:
        rec.stop_all_sessions()
        server.stop()
        dump_server_events(server, env.evidence_dir / "server-A-events.json")


# ===========================================================================
# DRILL B — grouped drain-and-switch with parallel old/new targets
# ===========================================================================
def run_drill_b(state_root: str | Path | None = None) -> dict[str, Any]:
    env = LabEnv(state_root=state_root, drill_name="drill-b")
    rec = DrillRecorder("drill-b",
                        "策略 B：分组退流切换（G1 金丝雀→G2 核心→G3 晚到），old/new 双目标并行，组内 drain 后原子换物料",
                        env)
    reset_recovery_snapshots(env)
    reset_node_dirs(env)
    fault_dir = env.run_dir / "fault"
    fault_dir.mkdir(exist_ok=True)

    old_target = TargetServer(
        name="target-B-old", cert=env.server_cert("old"), key=env.server_key("old"),
        trust=env.trust_bundle("server-client", "old"),
        app_config={"service": "mtls-lab-target", "phase": "B-old-generation",
                    "config_generation": 1, "build": "26.11.1529-v1"},
        manifest=env.manifest).start()
    new_target = TargetServer(
        name="target-B-new", cert=env.server_cert("new"), key=env.server_key("new"),
        trust=env.trust_bundle("server-client", "new"),
        app_config={"service": "mtls-lab-target", "phase": "B-new-generation",
                    "config_generation": 1, "build": "26.11.1529-v2"},
        manifest=env.manifest).start()
    url_old, url_new = old_target.url, new_target.url
    rec.report["targets"] = {"old": {"url": url_old, "cert": "server-old(v1)",
                                     "client_trust": "server-client-old"},
                             "new": {"url": url_new, "cert": "server-new(v2)",
                                     "client_trust": "server-client-new"}}
    current_url = {n: url_old for n in ALL_NODES}
    print(f"\n=== DRILL B start; old={url_old} new={url_new} ===")

    try:
        # ---- B0 baseline ---------------------------------------------------
        rec.action("B0-baseline", "old/new 双目标就绪；8 节点全部 v1/old 并指向 old 目标")
        m0 = rec.matrix("B0-baseline", "全部客户端在 old 目标上基线成功",
                        [{"node_id": n, "material_dir": env.node_dir(n), "url": url_old}
                         for n in ALL_NODES])
        assert all(r["ok"] for r in m0)

        s_c01 = rec.start_session(node="c01", label="B-sess-G1-c01",
                                  material_dir=env.node_dir("c01"), url=url_old)
        s_c04 = rec.start_session(node="c04", label="B-sess-G2-c04",
                                  material_dir=env.node_dir("c04"), url=url_old)
        s_c07 = rec.start_session(node="c07", label="B-sess-G3-c07",
                                  material_dir=env.node_dir("c07"), url=url_old)

        def group_matrix_actors(nodes: list[str], fault_actor: dict | None = None) -> list[dict]:
            actors = [{"node_id": n, "material_dir": env.node_dir(n), "url": current_url[n],
                      "group": GROUP_OF[n]} for n in ALL_NODES]
            if fault_actor:
                actors.append(fault_actor)
            return actors

        # ---- B1 G1 canary --------------------------------------------------
        rec.action("B1-G1", "G1(g-canary: c01,c02) 退流：优雅停止 c01 在 old 目标上的持久会话")
        sum_g1 = rec.stop_session(s_c01)

        # Ordering fault: c02 gets new cert before new trust, pointed at new target.
        f_c02_dir = fault_dir / "c02-cert-first"
        f_c02_dir.mkdir(exist_ok=True)
        shutil.copy(env.client_cert("c02", "new"), f_c02_dir / "cert.pem")
        shutil.copy(env.client_key("c02", "new"), f_c02_dir / "key.pem")
        shutil.copy(env.trust_bundle("client-server", "old"), f_c02_dir / "trust.pem")
        f_c02 = rec.probe(phase="B1-G1", node_id="c02", actor="c02-G1-cert-first",
                          material_dir=f_c02_dir, url=url_new)
        # Full range matrix at the G1 window (intended states + fault actor).
        m_b1 = rec.matrix("B1-G1", "G1 切换窗口矩阵（含 c02 证书先到故障态）",
                          group_matrix_actors(["c01", "c02"], fault_actor={
                              "node_id": "c02", "actor": "c02-G1-cert-first-fault",
                              "material_dir": f_c02_dir, "url": url_new, "group": "g-canary",
                              "material_label": "c02 故障态: cert=NEW trust=old @new"}))
        # Note: the matrix's c02 row uses the NODE dir (still old at this point);
        # the fault row is the extra actor. Build incident with explicit failure.
        rec.incident(phase="B1-G1",
                      title="G1 切换中 c02 证书先于信任到达并直连 new 目标：步骤4 客户端校验新服务器证书失败",
                      failure=f_c02, matrix_rows=m_b1, port=new_target.port,
                      evidence_cert=f_c02_dir / "cert.pem", evidence_key=f_c02_dir / "key.pem",
                      evidence_trust=f_c02_dir / "trust.pem",
                      remediation="组内切换必须先/同时下发该组的 new trust；或沿用 dual 信任窗口。失败仅影响该切换节点的新握手，未切换组仍在 old 目标服务。")

        # New-target reload-failure injection (app reload fails; new target keeps serving).
        bad_app = fault_dir / "app-bad-b.json"
        bad_app.write_text('{ broken json ,,')
        code, resp = new_target.admin_reload({
            "cert": env.server_cert("new"), "key": env.server_key("new"),
            "trust": env.trust_bundle("server-client", "new"),
            "app_config_path": str(bad_app)})
        rec.ops_fault("B1-G1", "new 目标应用重载失败（坏配置），new 目标现有 v2 上下文继续服务",
                      (code, resp), None)
        assert code == 400 and resp["stage"] == "app_config_parse"

        # Coordinated group swap: drain already done -> atomically write new material + repoint.
        rec.action("B1-G1", "G1 组内原子切换：c01,c02 写入 new 证书+new 信任，目标改指 new")
        for n in ["c01", "c02"]:
            env.push_material(n, env.node_dir(n), cert_gen="new", trust_set="new")
            current_url[n] = url_new
        g1_rows = []
        for n in ["c01", "c02"]:
            r = rec.probe(phase="B1-G1", node_id=n, material_dir=env.node_dir(n), url=url_new)
            g1_rows.append(r.to_dict())
        assert all(r["ok"] and r["server_report"]["server_presented"]["generation"] == "v2"
                   and r["server_report"]["peer"]["generation"] == "v2" for r in g1_rows)
        # Confirm untouched groups still served by old target right now.
        still_old = rec.matrix("B1-G1-after", "G1 已切 new；G2/G3 仍在 old 目标",
                               [{"node_id": n, "material_dir": env.node_dir(n), "url": url_old}
                                for n in ["c03", "c04", "c05", "c06", "c07", "c08"]])
        assert all(r["ok"] for r in still_old)

        # ---- B2 G2 core ----------------------------------------------------
        rec.action("B2-G2", "G2(g-core: c03..c06) 退流：停止 c04 旧会话")
        rec.stop_session(s_c04)

        # Ordering fault: c05 trust switched to new but cert still old -> new target rejects.
        f_c05_dir = fault_dir / "c05-trust-first"
        f_c05_dir.mkdir(exist_ok=True)
        shutil.copy(env.client_cert("c05", "old"), f_c05_dir / "cert.pem")
        shutil.copy(env.client_key("c05", "old"), f_c05_dir / "key.pem")
        shutil.copy(env.trust_bundle("client-server", "new"), f_c05_dir / "trust.pem")
        f_c05 = rec.probe(phase="B2-G2", node_id="c05", actor="c05-G2-trust-first",
                          material_dir=f_c05_dir, url=url_new)
        m_b2 = rec.matrix("B2-G2", "G2 切换窗口矩阵（c05 信任先到故障态；其余 G2 仍在 old）",
                          group_matrix_actors([], fault_actor={
                              "node_id": "c05", "actor": "c05-G2-trust-first-fault",
                              "material_dir": f_c05_dir, "url": url_new, "group": "g-core",
                              "material_label": "c05 故障态: cert=old trust=NEW @new"}))
        rec.incident(phase="B2-G2",
                     title="G2 切换中 c05 信任已换、证书未换即连 new 目标：步骤7 服务器校验客户端证书返回 unknown_ca",
                     failure=f_c05, matrix_rows=m_b2, port=new_target.port,
                     evidence_cert=f_c05_dir / "cert.pem", evidence_key=f_c05_dir / "key.pem",
                     evidence_trust=f_c05_dir / "trust.pem",
                     remediation=("组内切流应保证该组 cert+trust 同批生效或先经 dual；故障范围限于 c05 的新握手，"
                                   "G1 在 new、G3 与 G2 其余节点在 old 均不受影响。"))

        rec.action("B2-G2", "G2 组内原子切换：c03..c06 换 new 物料并改指 new")
        for n in ["c03", "c04", "c05", "c06"]:
            env.push_material(n, env.node_dir(n), cert_gen="new", trust_set="new")
            current_url[n] = url_new
        g2_rows = []
        for n in ["c03", "c04", "c05", "c06"]:
            r = rec.probe(phase="B2-G2", node_id=n, material_dir=env.node_dir(n), url=url_new)
            g2_rows.append(r.to_dict())
        assert all(r["ok"] for r in g2_rows)
        still_old_g3 = rec.matrix("B2-G2-after", "G1/G2 在 new；G3(c07,c08) 仍在 old",
                                  [{"node_id": "c07", "material_dir": env.node_dir("c07"), "url": url_old},
                                   {"node_id": "c08", "material_dir": env.node_dir("c08"), "url": url_old}])
        assert all(r["ok"] for r in still_old_g3)

        # ---- B3 G3 late group + straggler protection ------------------------
        rec.action("B3-G3", "G3(g-late: c07,c08) 退流：停止 c07 旧会话；切换前先确认组在 old 目标健康")
        rec.stop_session(s_c07)
        pre_g3 = rec.matrix("B3-G3-pre", "G3 切换前在 old 目标的健康检查",
                            [{"node_id": "c07", "material_dir": env.node_dir("c07"), "url": url_old},
                             {"node_id": "c08", "material_dir": env.node_dir("c08"), "url": url_old}])
        assert all(r["ok"] for r in pre_g3)

        rec.action("B3-G3", "G3 组内原子切换：c07,c08 换 new 物料并改指 new")
        for n in ["c07", "c08"]:
            env.push_material(n, env.node_dir(n), cert_gen="new", trust_set="new")
            current_url[n] = url_new
        g3_rows = []
        for n in ["c07", "c08"]:
            r = rec.probe(phase="B3-G3", node_id=n, material_dir=env.node_dir(n), url=url_new)
            g3_rows.append(r.to_dict())
        assert all(r["ok"] and r["server_report"]["peer"]["generation"] == "v2" for r in g3_rows)

        # A frozen straggler that missed the whole rollout recovers now.
        straggler = env.state_root / "recovery/c07-full-stale"
        rec.action("B3-straggler", "整个窗口离线的晚到节点以冻结态(c07 old cert+old trust)恢复：old 目标仍在并行服务")
        f_str_old = rec.probe(phase="B3-straggler", node_id="c07", actor="straggler-c07-frozen",
                              material_dir=straggler, url=url_old)
        assert f_str_old.ok and f_str_old.server_report["server_presented"]["generation"] == "v1", \
            "parallel old target must keep serving frozen late nodes"
        rec.report["actions"][-1]["detail"] = {
            "servable": "straggler c07 frozen v1/v1 against old target: OK",
            "why": "grouped cutover keeps old generation endpoint alive until the gate"}

        # Migrate the straggler to new material + new target.
        rec.action("B3-straggler", "对晚到节点执行补发迁移：new 证书+new 信任，改指 new 目标")
        env.push_material("c07", straggler, cert_gen="new", trust_set="new")
        f_str_new = rec.probe(phase="B3-straggler", node_id="c07", actor="straggler-c07-migrated",
                              material_dir=straggler, url=url_new)
        assert f_str_new.ok and f_str_new.server_report["peer"]["generation"] == "v2"

        g_b = rec.gate("B3-cutover-complete", identities(), legacy_sessions_open=[])
        assert g_b["decision"] == "REMOVE_OLD_TRUST", g_b

        # ---- Retire old target (= remove old trust path) --------------------
        rec.action("B4-retire-old", "门禁通过（8 身份 v2/v2 + 晚到节点已迁移）：退役 old 目标、撤销旧信任路径")
        dump_server_events(old_target, env.evidence_dir / "target-B-old-events.json")
        old_target.stop()
        time.sleep(0.5)

        final_new = rec.matrix("B4-final-new", "old 退役后全部 8 节点在 new 目标验证",
                               [{"node_id": n, "material_dir": env.node_dir(n), "url": url_new}
                                for n in ALL_NODES])
        assert all(r["ok"] for r in final_new)

        # Post-retirement negative checks with archived old material.
        # (a) old cert + old trust against the RETIRED old port -> step 1 TCP.
        dead_old_dir = fault_dir / "legacy-c08-oldtrust"
        dead_old_dir.mkdir(exist_ok=True)
        shutil.copy(env.client_cert("c08", "old"), dead_old_dir / "cert.pem")
        shutil.copy(env.client_key("c08", "old"), dead_old_dir / "key.pem")
        shutil.copy(env.trust_bundle("client-server", "old"), dead_old_dir / "trust.pem")
        f_dead_tcp = rec.probe(phase="B4-retire-old", actor="legacy-c08-against-retired-old",
                               material_dir=dead_old_dir, url=url_old, record_gate=False)
        # (b) same fully-stale material against the NEW target -> step 4 client
        #     cannot verify the new server chain with old-only trust.
        f_old_vs_new_step4 = rec.probe(phase="B4-retire-old", actor="legacy-c08-oldtrust-vs-new",
                                       material_dir=dead_old_dir, url=url_new, record_gate=False)
        # (c) old cert + DUAL trust against the NEW target -> reaches the server
        #     certificate check and is rejected at step 7 (unknown_ca).
        oldcert_dual_dir = fault_dir / "legacy-c08-oldcert-dualtrust"
        oldcert_dual_dir.mkdir(exist_ok=True)
        shutil.copy(env.client_cert("c08", "old"), oldcert_dual_dir / "cert.pem")
        shutil.copy(env.client_key("c08", "old"), oldcert_dual_dir / "key.pem")
        shutil.copy(env.trust_bundle("client-server", "dual"), oldcert_dual_dir / "trust.pem")
        f_oldcert_dual_vs_new = rec.probe(phase="B4-retire-old",
                                          actor="legacy-c08-oldcert-dualtrust-vs-new",
                                          material_dir=oldcert_dual_dir, url=url_new,
                                          record_gate=False)
        assert not f_dead_tcp.ok and f_dead_tcp.stage == "tcp_connect"
        assert not f_old_vs_new_step4.ok and f_old_vs_new_step4.stage == "client_verify_server_cert"
        assert not f_oldcert_dual_vs_new.ok and \
            f_oldcert_dual_vs_new.stage == "server_verify_client_cert"
        legacy_rows = [f_dead_tcp.to_dict(), f_old_vs_new_step4.to_dict(),
                       f_oldcert_dual_vs_new.to_dict()]
        rec.incident(phase="B4-retire-old",
                     title="旧目标退役后三类遗留物料的失败步骤：TCP 步骤1、客户端校验步骤4、服务器校验步骤7",
                     failure=f_dead_tcp, matrix_rows=legacy_rows, port=old_target.port,
                     evidence_cert=dead_old_dir / "cert.pem", evidence_key=dead_old_dir / "key.pem",
                     evidence_trust=dead_old_dir / "trust.pem",
                     remediation=("分组切换+并行旧端点把晚到节点的恢复窗口与主轮换解耦；但旧端点/旧信任只能在门禁"
                                  "确认所有身份（含晚到者）迁移后退役，否则恢复节点会分别在 TCP(步骤1)、"
                                  "客户端证书校验(步骤4) 或服务器客户端证书校验(步骤7) 重新中断。"))

        conclusion = (
            "策略 B（分组退流切换）在双目标并行拓扑中走通：G1/G2/G3 依次 drain 旧会话、组内原子更换"
            "new 证书+new 信任并改指 new 目标，每组切换的故障爆炸半径仅限该组的个别排序错误探针"
            "（B-1 c02 证书先到在步骤4 失败；B-2 c05 信任先到/证书未换在步骤7 失败），其余组始终在"
            "old 目标或已切的 new 目标上成功。new 目标的应用重载失败注入不影响在服连接与新握手。"
            "关键差异证据：整个轮换期间保持运行的 old 目标使一个冻结的晚到节点（c07 全旧态）恢复后"
            "仍能在 old 目标完成 v1/v1 握手（不被重新中断），迁移并通过门禁后才退役 old；退役后旧物料"
            "按其陈旧程度分别在步骤1（连已关闭的 old 端口，TCP 拒绝）、步骤4（old-only 信任校验新服务器"
            "证书失败）、步骤7（dual 信任+旧客户端证书被 new 目标 unknown_ca 拒绝）失败。与策略 A 相比，B 不需要全局"
            "dual-trust 窗口，但要求并行目标/路由与逐组 drain 编排；A 的信任扩大则让单目标下任意到达"
            "顺序都安全、回滚更快。两者删除旧信任/旧端点的门禁条件相同：全部身份近期 v2/v2 真实连接"
            "证据 + 长连接退流清点 + 晚到节点对账完成。"
        )
        jp, mp = rec.finalize(conclusion)
        dump_server_events(new_target, env.evidence_dir / "target-B-new-events.json")
        return {"report_json": str(jp), "report_md": str(mp), "recorder": rec, "env": env}
    finally:
        rec.stop_all_sessions()
        old_target.stop()
        new_target.stop()
        dump_server_events(old_target, env.evidence_dir / "target-B-old-events.json")
        dump_server_events(new_target, env.evidence_dir / "target-B-new-events.json")
