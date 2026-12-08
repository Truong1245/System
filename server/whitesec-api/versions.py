"""v2.7 - Du an + version (Status & Results API, chi DOC).

  GET /api/source-projects                 du an de chon khi gui ma nguon (ten, so version, lan gui cuoi)
  GET /api/versions?project_id=&limit=     cac version (v1, v2...) + Gate + so canh bao + model + DO CHINH XAC model
  GET /api/versions/{id}                   chi tiet 1 version: canh bao (Semgrep + CodeBERT) + version lien truoc de so sanh

"Do chinh xac" = do chinh xac cua MODEL CodeBERT da dung cho lan quet do, do tren TAP VALIDATION khi nap model
(bang model_checks, worker ghi). Khong phai do chinh xac cua tung lan quet (ma nguoi dung khong co dap an).
Version do database cap khi gui (scan_requests.py) - API nay khong tao, khong sua.
"""
import sys
from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, HTTPException, Query

sys.path.insert(0, str(Path(__file__).resolve().parent))
import orchestration as orch  # noqa: E402

router = APIRouter()
GROUPS = ["SQL_INJECTION", "XSS", "OS_COMMAND_INJECTION", "PATH_TRAVERSAL", "AUTHENTICATION_WEAKNESS",
          "HARDCODED_CREDENTIALS"]
ALIAS = {"INSECURE_AUTHENTICATION": "AUTHENTICATION_WEAKNESS"}


def iso(v):
    return v.isoformat() if isinstance(v, datetime) else v


def clean(row: dict) -> dict:
    return {k: iso(v) for k, v in row.items()}


VERSION_SQL = """
SELECT pv.id, pv.project_id, p.name AS project_name, p.repository_url, pv.version, pv.created_at,
       pv.source_sha256, pv.root_folder, pv.file_count, pv.backfilled,
       (SELECT min(o.version) FROM public.project_versions o
         WHERE o.project_id = pv.project_id AND o.version < pv.version
           AND o.source_sha256 IS NOT NULL AND o.source_sha256 = pv.source_sha256) AS same_as_version,
       j.id AS job_id, j.status AS job_status, j.progress, j.error_message, j.source_type, j.branch,
       j.requested_commit, j.started_at, j.finished_at, j.config->>'requested_ip' AS requested_ip,
       u.username AS requested_by, su.filename AS upload_filename, su.size_bytes AS upload_size,
       r.id AS run_id, r.status AS run_status,
       r.report->>'security_gate' AS gate, r.report->'summary' AS summary,
       r.report->'gate'->>'mode' AS gate_mode, r.report->'gate'->>'reason' AS gate_reason,
       r.report->'gate'->'states' AS gate_states, r.report->'gate'->'decisions' AS gate_decisions,
       r.report->'gate'->>'units_evaluated' AS gate_units_evaluated, r.report->'gate'->>'policy_version' AS gate_policy,
       r.report->'model' AS model, r.report->'ruleset' AS ruleset,
       r.report->>'analysis_status' AS analysis_status, r.report->>'codebert_status' AS codebert_status,
       r.report->'started_at' AS run_started_at, r.report->'finished_at' AS run_finished_at,
       (SELECT jsonb_object_agg(t.tool_name, jsonb_build_object('status', t.status, 'version', t.tool_version,
               'started_at', t.started_at, 'finished_at', t.finished_at, 'error', t.error_message))
          FROM public.tool_runs t WHERE t.pipeline_run_id = r.id) AS tools
FROM public.project_versions pv
JOIN public.projects p ON p.id = pv.project_id
JOIN public.worker_jobs j ON j.id = pv.job_id
LEFT JOIN public.dashboard_users u ON u.id = j.requested_by
LEFT JOIN public.source_uploads su ON su.id = j.upload_id
LEFT JOIN public.pipeline_runs r ON r.id = j.pipeline_run_id
"""

MODEL_CHECK_SQL = """
SELECT DISTINCT ON (checkpoint_sha256) checkpoint_sha256, model_name, dataset_version, status, report, finished_at
FROM public.model_checks WHERE checkpoint_sha256 = ANY(%s) AND status = 'passed'
ORDER BY checkpoint_sha256, id DESC
"""


def accuracy_from_check(chk: dict | None) -> dict | None:
    """Rut do chinh xac tu ket qua kiem tra model (tap validation). Ho tro model nhieu nhan va model cu (C03)."""
    if not chk:
        return None
    rep = chk.get("report") if isinstance(chk.get("report"), dict) else {}
    ev = rep.get("evaluation") if isinstance(rep.get("evaluation"), dict) else {}
    m = ev.get("metrics") if isinstance(ev.get("metrics"), dict) else {}     # model cu: metrics la list
    out = {"model_name": chk["model_name"], "dataset_version": chk["dataset_version"],
           "split": ev.get("split", "validation"), "samples": ev.get("samples"), "checked_at": iso(chk["finished_at"]),
           "macro_f1": None, "precision": None, "recall": None, "false_alarm": None, "per_group": {}}
    per = m.get("per_group") if isinstance(m.get("per_group"), dict) else {}
    if per:                                   # model nhieu nhan (v22_sel_e8 ...)
        groups = {ALIAS.get(k, k): v for k, v in per.items() if isinstance(v, dict)}
        out["per_group"] = {g: {k: groups[g].get(k) for k in ("precision", "recall", "f1", "support")}
                            for g in GROUPS if g in groups}
        vals = list(out["per_group"].values())
        out["macro_f1"] = m.get("macro_f1")
        out["precision"] = round(sum(v["precision"] or 0 for v in vals) / len(vals), 4) if vals else None
        out["recall"] = round(sum(v["recall"] or 0 for v in vals) / len(vals), 4) if vals else None
        out["false_alarm"] = m.get("false_alarm_on_negatives")
    else:                                     # model cu: bang macro
        macro = ev.get("macro") if isinstance(ev.get("macro"), dict) else {}
        allv = {}
        for table in macro.values():
            if isinstance(table, dict):
                cand = table.get("ALL") or table.get("MACRO_OVER_LANGUAGES")
                if isinstance(cand, dict):
                    allv = cand
                    break
        out.update(macro_f1=allv.get("f1"), precision=allv.get("precision"), recall=allv.get("recall"))
    return out


def _with_accuracy(conn, rows):
    asdict = lambda v: v if isinstance(v, dict) else {}
    shas = sorted({asdict(r["model"]).get("checkpoint_sha256") for r in rows} - {None})
    checks = {c["checkpoint_sha256"]: c for c in conn.execute(MODEL_CHECK_SQL, (shas,)).fetchall()} if shas else {}
    out = []
    for r in rows:
        d = clean(r)
        model = asdict(r["model"])
        d["model"] = {k: model.get(k) for k in ("name", "checkpoint_sha256", "dataset_version", "format", "error")
                      if model.get(k) is not None} or None
        try:
            d["accuracy"] = accuracy_from_check(checks.get(model.get("checkpoint_sha256")))
        except Exception:  # noqa: BLE001 - bao cao kiem tra model dang la -> khong lam hong ca danh sach
            d["accuracy"] = None
        d["ruleset"] = {k: asdict(r["ruleset"]).get(k) for k in ("ruleset_version", "semgrep_version_pinned")} \
            if asdict(r["ruleset"]) else None
        d["label"] = f"v{r['version']}"
        out.append(d)
    return out


@router.get("/api/source-projects")
def source_projects():
    with orch.db() as conn:
        rows = conn.execute(
            "SELECT p.id, p.name, p.repository_url, count(pv.id) AS versions, max(pv.created_at) AS last_version_at, "
            "(p.repository_url LIKE 'project://%%') AS named "
            "FROM public.projects p LEFT JOIN public.project_versions pv ON pv.project_id = p.id "
            "GROUP BY p.id ORDER BY max(pv.created_at) DESC NULLS LAST, p.id DESC").fetchall()
    return {"projects": [clean(r) for r in rows]}


@router.get("/api/versions")
def list_versions(project_id: int | None = Query(default=None, gt=0), limit: int = Query(default=200, ge=1, le=500)):
    sql, args = VERSION_SQL, []
    if project_id:
        sql += " WHERE pv.project_id = %s"
        args.append(project_id)
    sql += " ORDER BY pv.created_at DESC, pv.id DESC LIMIT %s"
    args.append(limit)
    with orch.db() as conn:
        rows = conn.execute(sql, args).fetchall()
        return {"versions": _with_accuracy(conn, rows)}


FINDINGS_SQL = """
SELECT f.id, t.tool_name AS tool, f.rule_id, f.vuln_class, f.cwes, f.confidence, f.severity,
       f.file_path, f.line_start, f.line_end, f.message
FROM public.findings f JOIN public.tool_runs t ON t.id = f.tool_run_id
WHERE t.pipeline_run_id = %s ORDER BY t.tool_name, f.file_path, f.line_start, f.id LIMIT 50000
"""


@router.get("/api/versions/{version_id}")
def version_detail(version_id: int):
    with orch.db() as conn:
        row = conn.execute(VERSION_SQL + " WHERE pv.id = %s", (version_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Version not found")
        prev = conn.execute(VERSION_SQL + " WHERE pv.project_id = %s AND pv.version < %s "
                            "ORDER BY pv.version DESC LIMIT 1", (row["project_id"], row["version"])).fetchone()
        cur, *rest = _with_accuracy(conn, [row] + ([prev] if prev else []))
        cur["findings"] = [clean(f) for f in conn.execute(FINDINGS_SQL, (row["run_id"],)).fetchall()] \
            if row["run_id"] else []
        cur["gate_units"] = _gate_units(conn, row["run_id"])
        previous = None
        if rest:
            previous = rest[0]
            previous["findings"] = [clean(f) for f in conn.execute(FINDINGS_SQL, (prev["run_id"],)).fetchall()] \
                if prev["run_id"] else []
    try:                                           # 27/11: Gate sau duyet (chi doc, loi -> None)
        import gate_review
        cur["gate_after_review"] = gate_review.compute(row["run_id"]) if row["run_id"] else None
    except Exception as e:  # noqa: BLE001
        cur["gate_after_review"] = {"error": f"{type(e).__name__}: {str(e)[:200]}"}
    return {"version": cur, "previous": previous}


# v2.8.3: ket qua Normalize & Merge THEO HAM (report.gate.units, worker ghi; chi cac ham khong PASS, toi da 2000/luot)
UNIT_KEYS = ("id", "file", "function", "unit", "start", "end", "state", "decision", "vuln_class",
             "sast_classes", "codebert_classes", "sast_rules", "codebert", "suspect_lines", "decision_before_verify", "cells")


VERIFY_CLASS_KEYS = ("case", "n_signals", "signals", "seed42_p", "seed42_threshold", "knn_share",
                     "label", "clean_share", "goi_y_nhom")   # 27/11: luot 2 ban 2 (chi dataset)


def _compact_verify(v):
    """26/11o: luot 2 ban gon cho danh sach (neighbors/knn_votes tai rieng qua /api/runs/{id}/units/verify)."""
    if not isinstance(v, dict):
        return None
    pc = v.get("per_class") if isinstance(v.get("per_class"), dict) else {}
    return {"case": v.get("case"), "label": v.get("label"), "version": v.get("version"),
            "per_class": {k: {kk: c.get(kk) for kk in VERIFY_CLASS_KEYS} for k, c in pc.items() if isinstance(c, dict)}}


# 27/11n: chi giu cac khoa dashboard can (bo p, model_base, tool_rule) de payload nho
CELL_KEYS = ("class", "decision", "semgrep", "codebert", "tool", "model", "model_confidence")


def _compact_unit(u):
    out = {k: u.get(k) for k in UNIT_KEYS if k in u}
    if isinstance(out.get("cells"), list):   # 27/11n: o (ham, lop) ban gon
        out["cells"] = [{kk: c.get(kk) for kk in CELL_KEYS if kk in c} for c in out["cells"] if isinstance(c, dict)]
    if "verify" in u:
        out["verify"] = _compact_verify(u.get("verify"))
    return out


def _compact_units(units):
    return [_compact_unit(u) for u in (units or []) if isinstance(u, dict)]


def _gate_units(conn, run_id):
    if not run_id:
        return []
    r = conn.execute("SELECT report->'gate'->'units' AS units FROM public.pipeline_runs WHERE id = %s", (run_id,)).fetchone()
    return _compact_units(r["units"] if r else [])


@router.get("/api/version-gate-units")
def version_gate_units(limit_versions: int = Query(default=60, ge=1, le=200)):
    """Ket qua Normalize & Merge theo ham cua cac version gan nhat (cung pham vi voi /api/version-findings)."""
    with orch.db() as conn:
        rows = conn.execute(
            "SELECT pv.id AS version_id, r.id AS run_id, r.report->'gate'->'units' AS units, r.report->'gate'->'verify' AS gate_verify "
            "FROM (SELECT id, job_id FROM public.project_versions ORDER BY created_at DESC, id DESC LIMIT %s) pv "
            "JOIN public.worker_jobs j ON j.id = pv.job_id "
            "JOIN public.pipeline_runs r ON r.id = j.pipeline_run_id", (limit_versions,)).fetchall()
    return {"versions": [{"version_id": r["version_id"], "run_id": r["run_id"], "units": _compact_units(r["units"]),
                          "gate_verify": r["gate_verify"]}
                         for r in rows]}


@router.get("/api/runs/{run_id}/units/verify")
def run_unit_verify(run_id: int, unit_id: str = Query(..., min_length=1, max_length=2000)):
    """26/11o: chi tiet luot 2 cua 1 don vi: 5 ham tuong tu (chi id/sim/labels, khong co ma) + phieu knn."""
    with orch.db() as conn:
        r = conn.execute(
            "SELECT u->'verify' AS v FROM public.pipeline_runs r "
            "CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(r.report->'gate'->'units') = 'array' "
            "THEN r.report->'gate'->'units' ELSE '[]'::jsonb END) u "
            "WHERE r.id = %s AND u->>'id' = %s LIMIT 1", (run_id, unit_id)).fetchone()
    v = r["v"] if r else None
    if not isinstance(v, dict):
        raise HTTPException(status_code=404, detail="Don vi nay khong co ket qua luot 2")
    nb = [{"id": n.get("id"), "sim": n.get("sim"), "labels": n.get("labels")}
          for n in (v.get("neighbors") or [])[:5] if isinstance(n, dict)]
    return {"case": v.get("case"), "version": v.get("version"), "knn_votes": v.get("knn_votes"), "neighbors": nb}


@router.get("/api/version-findings")
def version_findings(limit_versions: int = Query(default=50, ge=1, le=200),
                     max_rows: int = Query(default=50000, ge=1, le=200000)):
    """Canh bao cua cac version gan nhat (cho man Tong quan / Canh bao cua dashboard moi).
    v2.8.5: tran 5000 -> mac dinh 50000 dong (du an lon nhu Langchain ~23k ham)."""
    with orch.db() as conn:
        rows = conn.execute(
            "SELECT pv.id AS version_id, pv.project_id, f.id, t.tool_name AS tool, f.rule_id, f.vuln_class, f.cwes, "
            "f.confidence, f.severity, f.file_path, f.line_start, f.line_end, f.message "
            "FROM (SELECT id, project_id, job_id FROM public.project_versions ORDER BY created_at DESC, id DESC LIMIT %s) pv "
            "JOIN public.worker_jobs j ON j.id = pv.job_id "
            "JOIN public.tool_runs t ON t.pipeline_run_id = j.pipeline_run_id "
            "JOIN public.findings f ON f.tool_run_id = t.id "
            "ORDER BY pv.id DESC, t.tool_name, f.file_path, f.line_start LIMIT %s", (limit_versions, max_rows)).fetchall()
    return {"findings": [clean(r) for r in rows]}
