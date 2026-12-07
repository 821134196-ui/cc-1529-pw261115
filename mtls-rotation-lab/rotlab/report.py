"""Render drill reports (JSON + Markdown) from the orchestrator's record."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def write_reports(run_dir: Path, report: dict[str, Any]) -> tuple[Path, Path]:
    run_dir = Path(run_dir)
    json_path = run_dir / "report.json"
    md_path = run_dir / "report.md"
    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False, default=str))
    md_path.write_text(render_markdown(report))
    return json_path, md_path


def _matrix_table(matrix: list[dict[str, Any]]) -> str:
    lines = ["| actor/node | group | material | target | result | step | stage | alert/code | server_gen | peer_gen |",
             "|---|---|---|---|---|---|---|---|---|---|"]
    for r in matrix:
        if r.get("ok"):
            sr = (r.get("server_report") or {}).get("server_presented") or {}
            pr = (r.get("server_report") or {}).get("peer") or {}
            result = "✅ OK"
            step = "—"
            stage = "ok"
            ac = "—"
            sg = sr.get("generation", "?")
            pg = pr.get("generation", "?")
        else:
            result = "❌ FAIL"
            step = str(r.get("stage_step", "?"))
            stage = r.get("stage", "?")
            bits = []
            if r.get("tls_alert"):
                bits.append(f"alert={r['tls_alert']}")
            if r.get("verify_code") is not None:
                bits.append(f"verify_code={r['verify_code']}")
            ac = "<br>".join(bits) or "—"
            sg = "—"
            pg = "—"
        mat = r.get("material_label") or (Path(r["material_dir"]).name if r.get("material_dir") else "?")
        url = (r.get("url") or "").replace("https://", "")
        lines.append("| {node} | {grp} | {mat} | {url} | {res} | {step} | {stage} | {ac} | {sg} | {pg} |".format(
            node=r.get("node_id") or r.get("actor") or "?",
            grp=r.get("group") or "—", mat=mat, url=url, res=result,
            step=step, stage=stage, ac=ac, sg=sg, pg=pg))
    return "\n".join(lines)


def render_markdown(report: dict[str, Any]) -> str:
    L: list[str] = []
    L.append(f"# Drill report — {report['drill']}")
    L.append("")
    L.append(f"- Run ID: `{report['run_id']}`")
    L.append(f"- Started: {report.get('started_at_human')}")
    L.append(f"- Strategy: {report.get('strategy_title','')}")
    L.append(f"- Targets: {json.dumps(report.get('targets', {}), ensure_ascii=False)}")
    L.append("")
    L.append("## 1. Conclusion")
    L.append("")
    L.append(report.get("conclusion", ""))
    L.append("")
    L.append("## 2. Timeline / actions")
    L.append("")
    L.append("| # | phase | action | detail |")
    L.append("|---|---|---|---|")
    for i, a in enumerate(report.get("actions", []), 1):
        detail = a.get("detail") or ""
        if isinstance(detail, (dict, list)):
            detail = json.dumps(detail, ensure_ascii=False)
        detail = str(detail).replace("|", "\\|").replace("\n", " ")
        L.append(f"| {i} | {a.get('phase','')} | {a.get('action','')} | {detail[:240]} |")
    L.append("")
    L.append("## 3. Incidents — failed handshake step & servable range")
    L.append("")
    for inc in report.get("incidents", []):
        L.append(f"### Incident {inc['id']}: {inc['title']}")
        L.append("")
        L.append(f"- **Failed handshake step**: step {inc['failure'].get('stage_step')} — "
                 f"`{inc['failure'].get('stage')}` — {inc['failure'].get('stage_label')}")
        L.append(f"- **Detected by**: {inc['failure'].get('direction')}")
        if inc["failure"].get("tls_alert"):
            L.append(f"- **TLS alert**: `{inc['failure']['tls_alert']}`")
        if inc["failure"].get("verify_code") is not None:
            L.append(f"- **X509 verify code**: {inc['failure']['verify_code']} "
                     f"({inc['failure'].get('verify_message')})")
        L.append(f"- **Raw error**: `{inc['failure'].get('error')}`")
        if inc.get("openssl_evidence"):
            ev = inc["openssl_evidence"]
            v = ev.get("verdict") or {}
            ev_bits = [f"s_client returncode={ev.get('returncode')}"]
            if v.get("client_verify_code") is not None:
                ev_bits.append(
                    f"client verify error num={v['client_verify_code']} "
                    f"({v.get('client_verify_message', '')})")
            if v.get("alert_number") is not None:
                ev_bits.append(f"TLS alert number {v['alert_number']}"
                              + (f" ({v['alert_name']})" if v.get("alert_name") else ""))
            if v.get("connect_refused"):
                ev_bits.append("TCP connect refused (errno=111)")
            L.append(f"- **Independent `openssl s_client` (TLS 1.2) evidence**: `{ev['path']}` — "
                     + "; ".join(ev_bits))
            highlights = ev.get("highlights", [])
            strong_keys = ("verify error:num=", "Verification error:", "Alert number",
                           "tlsv1 alert", "certificate verify failed", "Connection refused",
                           "BIO_connect", "handshake failure")
            suppress_verify_ok = v.get("client_verify_code") is not None

            def _visible(h: str) -> bool:
                # With -verify_return_error a failed client verification can
                # still print a session-block "Verify return code: 0 (ok)";
                # the verify-error callback line + nonzero rc are authoritative.
                return not (suppress_verify_ok
                            and h.startswith("Verify return code: 0"))

            strong = [h for h in highlights
                      if any(k in h for k in strong_keys) and _visible(h)]
            rest = [h for h in highlights if h not in strong and _visible(h)]
            ordered: list[str] = []
            for h in strong + rest:
                if h not in ordered:
                    ordered.append(h)
            for hl in ordered[:12]:
                L.append(f"    - `{hl}`")
        L.append(f"- **Servable range at this moment**: {inc.get('servable_summary','')}")
        L.append("")
        L.append("Full fleet matrix at incident time:")
        L.append("")
        L.append(_matrix_table(inc.get("matrix", [])))
        L.append("")
        L.append(f"**Remediation**: {inc.get('remediation','')}")
        L.append("")
    L.append("## 4. Phase probe matrices")
    L.append("")
    for phase in report.get("phase_matrices", []):
        L.append(f"### Phase {phase['phase']} — {phase.get('title','')}")
        L.append("")
        L.append(_matrix_table(phase.get("matrix", [])))
        L.append("")
    if report.get("sessions"):
        L.append("## 5. Long-lived session evidence (old connections across reloads)")
        L.append("")
        L.append("| session | node | material | pings ok/fail | distinct conn_ids | generation trace (cfg,srv,peer,conn) |")
        L.append("|---|---|---|---|---|---|")
        for s in report["sessions"]:
            trace = "; ".join(
                f"cfg={t[0]}/srv={t[1]}/peer={t[2]}" for t in s.get("generation_trace", [])[:6])
            L.append(f"| {s['label']} | {s['node']} | {Path(s['material_dir']).name} | "
                     f"{s['ok_count']}/{s['fail_count']} | {', '.join(s['distinct_conn_ids'])} | {trace} |")
        L.append("")
        L.append("Per-session full event logs: see `sessions/*.jsonl` and the paths in `report.json`.")
        L.append("")
    if report.get("gate_decisions"):
        L.append("## 6. Old-trust removal gate decisions")
        L.append("")
        for g in report["gate_decisions"]:
            L.append(f"### Gate at {g.get('phase','?')} — verdict: `{g['decision']}` (green={g['green']})")
            L.append("")
            L.append(f"- covered: {', '.join(g['covered']) or '—'}")
            L.append(f"- missing: {', '.join(g['missing']) or '—'}")
            L.append(f"- wrong generation: {', '.join(g['wrong_generation']) or '—'}")
            if g.get("blockers"):
                L.append("- blockers:")
                for b in g["blockers"]:
                    L.append(f"    - {b}")
            L.append("")
    L.append("## 7. Metrics")
    L.append("")
    L.append("```json")
    L.append(json.dumps(report.get("metrics", {}), indent=2, ensure_ascii=False, default=str))
    L.append("```")
    L.append("")
    return "\n".join(L)
