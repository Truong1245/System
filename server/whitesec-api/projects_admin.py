"""Xoa du an tu dashboard (v2.19).

  GET    /api/projects/{id}/delete-preview            -> so luong se xoa (khong sua gi)
  DELETE /api/projects/{id}   {confirm_name}           -> xoa vinh vien      (header X-WhiteSec-Request: 1)
  DELETE /api/projects/{id}?dry_run=1 {confirm_name}   -> chay that moi lenh xoa roi ROLLBACK (de kiem tra)

- confirm_name phai trung DUNG ten du an (phan biet hoa thuong) -> chong bam nham.
- Tu choi (409) khi du an con job queued/running.
- Viec xoa do ham CSDL public.whitesec_delete_project() lam (SECURITY DEFINER, db/whitesec_delete_project.sql):
  tai khoan API giu quyen han che, khong can quyen DELETE tren tung bang - chi duoc goi ham nay.
- Moi lenh xoa nam trong MOT transaction: loi bat ky (vd. khoa ngoai chua biet) -> rollback, khong mat gi.
- Thu tu: findings -> tool_runs -> scan_reviews -> (bo lien ket job->run) -> pipeline_runs -> project_versions
  -> worker_jobs -> source_uploads (chi goi khong du an nao khac dung) -> projects.
- Ghi audit vao whitesec_logs.events (category=audit).
- Tat chuc nang: dat WHITESEC_PROJECT_DELETE=0 trong /etc/whitesec/api.env roi restart whitesec-api.
"""
import os
import sys
from pathlib import Path

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Path as PathParam, Query
from pydantic import BaseModel, Field

sys.path.insert(0, str(Path(__file__).resolve().parent))
import orchestration as orch  # noqa: E402
from scan_requests import requester, same_origin  # noqa: E402

router = APIRouter()
ACTIVE = ["queued", "running"]


class DeleteIn(BaseModel):
    confirm_name: str = Field(min_length=1, max_length=200)


class _DryRun(Exception):
    def __init__(self, result):
        self.result = result


def _enabled():
    if os.environ.get("WHITESEC_PROJECT_DELETE", "1").strip() == "0":
        raise HTTPException(status_code=403, detail="Chuc nang xoa du an dang tat (WHITESEC_PROJECT_DELETE=0)")


def _table(conn, name):
    return conn.execute("SELECT to_regclass(%s) AS t", (f"public.{name}",)).fetchone()["t"] is not None


def _column(conn, table, col):
    return conn.execute("SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name=%s "
                        "AND column_name=%s", (table, col)).fetchone() is not None


def _ids(conn, sql, args):
    return [r["id"] for r in conn.execute(sql, args).fetchall()]


def _scope(conn, pid, lock=False):
    p = conn.execute("SELECT id, name, repository_url FROM public.projects WHERE id=%s" + (" FOR UPDATE" if lock else ""),
                     (pid,)).fetchone()
    if p is None:
        raise HTTPException(status_code=404, detail="Khong tim thay du an")
    jobs = conn.execute("SELECT id, status, pipeline_run_id, upload_id FROM public.worker_jobs WHERE project_id=%s",
                        (pid,)).fetchall()
    job_ids = [j["id"] for j in jobs]
    runs = {j["pipeline_run_id"] for j in jobs if j["pipeline_run_id"]}
    if _column(conn, "pipeline_runs", "project_id"):   # luot GitLab CI ghi thang project_id, khong qua worker_jobs
        runs |= set(_ids(conn, "SELECT id FROM public.pipeline_runs WHERE project_id=%s", (pid,)))
    runs = sorted(runs)
    versions = _ids(conn, "SELECT id FROM public.project_versions WHERE project_id=%s", (pid,))
    tools = _ids(conn, "SELECT id FROM public.tool_runs WHERE pipeline_run_id = ANY(%s)", (runs,)) if runs else []
    findings = conn.execute("SELECT count(*) AS n FROM public.findings WHERE tool_run_id = ANY(%s)",
                            (tools,)).fetchone()["n"] if tools else 0
    uploads = sorted({j["upload_id"] for j in jobs if j["upload_id"]})
    if uploads:   # goi ma nguon trung SHA-256 co the duoc du an khac dung chung -> giu lai
        shared = {r["upload_id"] for r in conn.execute(
            "SELECT DISTINCT upload_id FROM public.worker_jobs WHERE upload_id = ANY(%s) AND project_id <> %s",
            (uploads, pid)).fetchall()}
        uploads = [u for u in uploads if u not in shared]
    reviews = 0
    if _table(conn, "scan_reviews"):
        reviews = conn.execute("SELECT count(*) AS n FROM public.scan_reviews WHERE (target_type='version' AND target_id = ANY(%s)) "
                               "OR (target_type='pipeline_run' AND target_id = ANY(%s))", (versions, runs)).fetchone()["n"]
    return {"project": p, "job_ids": job_ids, "runs": runs, "versions": versions, "tools": tools, "uploads": uploads,
            "counts": {"versions": len(versions), "jobs": len(job_ids), "pipeline_runs": len(runs), "tool_runs": len(tools),
                       "findings": findings, "reviews": reviews, "uploads": len(uploads),
                       "active_jobs": sum(1 for j in jobs if j["status"] in ACTIVE)}}


@router.get("/api/projects/{project_id}/delete-preview")
def delete_preview(project_id: int = PathParam(gt=0)):
    _enabled()
    with orch.db() as conn:
        sc = _scope(conn, project_id)
    return {"project": {"id": sc["project"]["id"], "name": sc["project"]["name"],
                        "repository_url": sc["project"]["repository_url"]}, "counts": sc["counts"]}


@router.delete("/api/projects/{project_id}", dependencies=[Depends(same_origin)])
def delete_project(body: DeleteIn, project_id: int = PathParam(gt=0), dry_run: bool = Query(default=False),
                   user=Depends(requester)):
    _enabled()
    try:
        with orch.db() as conn:
            sc = _scope(conn, project_id)          # dem truoc + kiem tra nhanh (chi doc)
            name = sc["project"]["name"]
            if body.confirm_name.strip() != name:
                raise HTTPException(status_code=400, detail="Ten xac nhan khong trung ten du an")
            if sc["counts"]["active_jobs"]:
                raise HTTPException(status_code=409, detail=f"Du an con {sc['counts']['active_jobs']} job dang chay hoac dang cho. "
                                                            "Doi job xong roi xoa.")
            db_user = conn.execute("SELECT current_user AS u").fetchone()["u"]
            try:   # ham CSDL tu khoa dong du an, kiem tra lai va xoa trong cung transaction nay
                counts = conn.execute("SELECT public.whitesec_delete_project(%s, %s) AS r", (project_id, name)).fetchone()["r"]
            except (psycopg.errors.UndefinedFunction, psycopg.errors.InsufficientPrivilege) as e:
                msg = (getattr(getattr(e, "diag", None), "message_primary", None) or str(e))[:200]
                raise HTTPException(status_code=503, detail=f"CSDL chua cai ham xoa du an hoac tai khoan '{db_user}' chua duoc quyen goi ham "
                                                            f"({msg}). Tren may Dataset: GRANT EXECUTE ON FUNCTION "
                                                            f"public.whitesec_delete_project(bigint, text) TO {db_user};")
            except psycopg.errors.IntegrityError as e:
                d = getattr(e, "diag", None)
                raise HTTPException(status_code=409, detail=f"Khong xoa duoc: bang {getattr(d, 'table_name', None) or '?'} con tham chieu "
                                                            f"({getattr(d, 'constraint_name', None) or str(e)[:120]}). Khong co gi bi xoa.")
            except psycopg.Error as e:
                code = getattr(e, "sqlstate", None)
                msg = (getattr(getattr(e, "diag", None), "message_primary", None) or str(e))[:300]
                status = {"P0002": 404, "22023": 400, "55006": 409}.get(code, 500)
                raise HTTPException(status_code=status, detail=msg if status != 500 else f"Loi CSDL khi xoa ({code}): {msg}. Khong co gi bi xoa.")
            result = {"project": {"id": project_id, "name": name}, "deleted": counts, "dry_run": dry_run}
            if dry_run:
                raise _DryRun(result)   # thoat khoi 'with' bang loi -> psycopg ROLLBACK toan bo
    except _DryRun as d:
        return d.result
    who = user.get("username") or f"ip:{user.get('ip')}"
    try:
        orch.log_event("warning", f"Xoa du an #{project_id} '{name}'", category="audit",
                       context={"project_id": project_id, "name": name, "by": who, "deleted": counts})
    except Exception:  # ghi log loi khong lam hong thao tac da xong
        pass
    return result
