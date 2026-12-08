"""WhiteSec API v2 - Server (Dashboard & Orchestrator, 192.168.12.200).

Hai nhom endpoint trong cung mot dich vu:
  Backend API (ghi, can admin token)  : POST /api/projects, /api/jobs, /api/scans  -> Scan Job Orchestrator
  Backend API (dashboard, dang nhap)  : /api/auth/*, /api/scan-requests (link repo / ZIP) - scan_requests.py
  Status & Results API (doc, LAN)     : GET  /api/health, projects, jobs, pipeline-runs,
                                              evaluations (= kiem tra model), model-checks, infrastructure
Status & Results API CHI doc ket qua tu PostgreSQL. Log chi duoc GHI vao Centralized Log Storage
(xem log tren may Dataset bang tai khoan quan tri - RUNBOOK muc 7).
Ket qua do Security Worker (Pipeline) ghi thang vao PostgreSQL (Dataset); API chi doc lai.
"""
import json
import os
import sys
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

import psycopg
from fastapi import Depends, FastAPI, Header, HTTPException, Query
from pydantic import BaseModel, Field
import hmac

sys.path.insert(0, str(Path(__file__).resolve().parent))
import orchestration as orch  # noqa: E402
import scan_requests  # noqa: E402
import auth_gate  # noqa: E402  (v2.26 dang nhap moi duoc xem)
import ci  # noqa: E402
import versions  # noqa: E402
import projects_admin  # noqa: E402  (v2.19 xoa du an)
import reviews  # noqa: E402
import verifications  # noqa: E402
import source_view  # noqa: E402
import suppressions  # noqa: E402  27/11: ke thua xac minh
import ke_thua_3  # noqa: E402  28/11a: ke thua da trang thai + Gate sau duyet ban 2
import promote  # noqa: E402  28/11c: GitLab retry / play job deploy-* tu Dashboard
import onboard  # noqa: E402  28/11f: tao repo + day ma + gan CI tu Dashboard
import gate_review  # noqa: E402  27/11: Gate sau duyet
import spool  # noqa: E402  v2.14: ghi qua Scan Job Orchestrator

ADMIN_TOKEN = os.environ["WHITESEC_ADMIN_TOKEN"]
STATUS_FILE = Path(os.environ.get("WHITESEC_ORCHESTRATOR_STATUS",
                                  str(Path.home() / "whitesec-orchestrator" / "status.json")))
SHA40 = r"^[0-9a-f]{40}$"
JobType = Literal["infrastructure_readiness", "security_scan"]

app = FastAPI(title="WhiteSec API", version="3.1.0", docs_url=None, redoc_url=None)
app.include_router(ke_thua_3.router)   # 28/11a: dat TRUOC router cu -> ghi de matches + gate-after-review
app.include_router(promote.router)   # 28/11c: nut Duyet len Staging / Production (Co che A)
app.include_router(onboard.router)   # 28/11f: Dua du an len GitLab CI
app.include_router(auth_gate.router)   # v2.26: /api/auth/check (nginx) + /api/auth/session
app.include_router(scan_requests.router)   # dang nhap + gui yeu cau quet tu dashboard (link / ZIP)
app.include_router(ci.router)              # v2.4: GitLab Runner (che do gitlab)
app.include_router(versions.router)        # v2.7: du an + version + do chinh xac model
app.include_router(projects_admin.router)   # v2.19: xoa du an tu dashboard
app.include_router(reviews.router)        # v2.9: buoc duyet ket qua quet (scan_reviews)
app.include_router(verifications.router)  # xac minh tung canh bao (finding_verifications)
app.include_router(suppressions.router)   # 27/11: ke thua xac minh giua cac version
app.include_router(gate_review.router)    # 27/11: Gate sau duyet (chi doc)
app.include_router(source_view.router)    # v2.10: xem ma nguon version tai len (ZIP trong DB)


def iso(value):
    return value.isoformat() if isinstance(value, datetime) else value


def clean(row: dict) -> dict:
    out = {k: iso(v) for k, v in row.items()}
    out.pop("lease_token", None)
    return out


def require_admin(authorization: str = Header(default="")) -> str:
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() == "bearer" and token and hmac.compare_digest(token.encode(), ADMIN_TOKEN.encode()):
        return "admin"
    raise HTTPException(status_code=401, detail="Invalid API token")


# ------------------------------------------------------------------ models
class ProjectIn(BaseModel):
    name: str = Field(min_length=1, max_length=200, pattern=r"^[A-Za-z0-9._-]+$")
    repository_url: str = Field(min_length=8, max_length=500, pattern=r"^https://")


class JobIn(BaseModel):
    request_key: uuid.UUID
    project_id: int = Field(gt=0)
    job_type: JobType
    branch: str = Field(min_length=1, max_length=200, pattern=r"^[A-Za-z0-9._/-]+$")
    requested_commit: str = Field(pattern=SHA40)
    config: dict[str, Any] = Field(default_factory=dict)


class ScanIn(ProjectIn):
    """Submit scan request: dang ky project (neu chua co) + tao job quet o dung commit."""
    request_key: uuid.UUID
    branch: str = Field(min_length=1, max_length=200, pattern=r"^[A-Za-z0-9._/-]+$")
    requested_commit: str = Field(pattern=SHA40)
    job_type: JobType = "security_scan"


# ---------------------------------------------------- Status & Results API
@app.get("/api/health")
def health():
    try:
        with orch.db() as conn:
            conn.execute("SELECT 1")
        return {"status": "ok", "database": "connected"}
    except psycopg.Error:
        raise HTTPException(status_code=503, detail="database unavailable")


@app.get("/api/projects")
def list_projects():
    with orch.db() as conn:
        rows = conn.execute("SELECT id, name, repository_url, created_at FROM public.projects ORDER BY id").fetchall()
    return {"projects": [clean(r) for r in rows]}


RUN_SQL = """
SELECT r.id, r.project_id, p.name AS project_name, p.repository_url, r.run_type, r.executor,
       r.worker_id, NULL::integer AS jenkins_build_number, NULL::text AS jenkins_build_url,
       r.branch, r.commit_sha, r.status, r.report, r.started_at, r.finished_at, r.created_at,
       j.id AS job_id
FROM public.pipeline_runs r
JOIN public.projects p ON p.id = r.project_id
LEFT JOIN public.worker_jobs j ON j.pipeline_run_id = r.id
"""


@app.get("/api/pipeline-runs")
def list_runs(limit: int = Query(default=100, ge=1, le=500)):
    with orch.db() as conn:
        rows = conn.execute(RUN_SQL + " ORDER BY r.created_at DESC, r.id DESC LIMIT %s", (limit,)).fetchall()
    return {"runs": [clean(r) for r in rows]}


@app.get("/api/jobs")
def list_jobs(limit: int = Query(default=50, ge=1, le=500), status: str | None = None):
    sql = ("SELECT id, project_id, job_type, branch, requested_commit, status, worker_id, attempt, "
           "pipeline_run_id, error_message, created_at, started_at, finished_at, heartbeat_at, dispatched_at, source_type, progress "
           "FROM public.worker_jobs")
    args: list[Any] = []
    if status:
        sql += " WHERE status = %s"
        args.append(status)
    sql += " ORDER BY id DESC LIMIT %s"
    args.append(limit)
    with orch.db() as conn:
        rows = conn.execute(sql, args).fetchall()
    return {"jobs": [clean(r) for r in rows]}


MODEL_CHECK_SQL = ("SELECT id, check_key, job_id, model_name, checkpoint_sha256, dataset_version, status, activated, "
                   "report, started_at, finished_at, created_at FROM public.model_checks")


@app.get("/api/model-checks")
def list_model_checks(limit: int = Query(default=20, ge=1, le=100)):
    with orch.db() as conn:
        rows = conn.execute(MODEL_CHECK_SQL + " ORDER BY id DESC LIMIT %s", (limit,)).fetchall()
    return {"model_checks": [clean(r) for r in rows]}


@app.get("/api/evaluations")
def list_evaluations(limit: int = Query(default=20, ge=1, le=100)):
    """Man hinh Model Evaluation cua dashboard: ket qua kiem tra model khi nap (tap validation)."""
    with orch.db() as conn:
        rows = conn.execute(MODEL_CHECK_SQL + " ORDER BY id DESC LIMIT %s", (limit,)).fetchall()
    out = []
    for r in rows:
        ev = dict((r["report"] or {}).get("evaluation") or {})
        ev.pop("per_sample", None)
        out.append({"id": r["id"], "status": "completed" if r["status"] == "passed" else "failed",
                    "commit_sha": None, "created_at": iso(r["created_at"]), "finished_at": iso(r["finished_at"]),
                    "job_id": r["job_id"], "model_name": r["model_name"], "activated": r["activated"],
                    "evaluation": ev or None})
    return {"evaluations": out}


@app.get("/api/infrastructure")
def infrastructure():
    """Trang thai do Orchestrator ghi lai: hang doi, lan dispatch cuoi, suc khoe Dataset va Pipeline."""
    try:
        return json.loads(STATUS_FILE.read_text())
    except (OSError, ValueError):
        raise HTTPException(status_code=503, detail="orchestrator status not available")


# ------------------------------------------------------------- Backend API
# v2.14 (dung so do): Backend API KHONG ghi database - phieu yeu cau -> Scan Job Orchestrator ghi (ghi_du_lieu.py)
def _audit_project(p, created):
    if created:
        orch.log_event("INFO", f"Project {p['name']} registered", "audit", context={"repository_url": p["repository_url"]})


def _audit_job(j, created):
    if created:
        orch.log_event("INFO", f"Job {j['id']} {j['job_type']} queued", "audit", j["id"],
                       {"project_id": j["project_id"], "commit": j["requested_commit"], "branch": j["branch"]})


@app.post("/api/projects", dependencies=[Depends(require_admin)])
def create_project(body: ProjectIn):
    d = spool.call("project", body.model_dump(mode="json"))
    _audit_project(d["project"], d["created"])
    return d


@app.post("/api/jobs", dependencies=[Depends(require_admin)])
def create_job(body: JobIn):
    d = spool.call("job", body.model_dump(mode="json"))
    _audit_job(d["job"], d["created"])
    return d


@app.post("/api/scans", dependencies=[Depends(require_admin)])
def submit_scan(body: ScanIn):
    d = spool.call("scan", body.model_dump(mode="json"))
    _audit_project(d["project"], d["project_created"])
    _audit_job(d["job"], d["created"])
    return {"project": d["project"], "job": d["job"], "created": d["created"]}

# 28/11a: route cua ke_thua_3 dung TRUOC moi route cung duong dan (ke ca @app.get khai bao som hon)
_k3_ep = {r.endpoint for r in ke_thua_3.router.routes}
app.router.routes.sort(key=lambda r: 0 if getattr(r, 'endpoint', None) in _k3_ep else 1)
