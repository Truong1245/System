"""v2.4 - API cho GitLab Runner (Server 192.168.12.200, chi dung khi WHITESEC_SOURCE_MODE=gitlab).

  POST /api/ci/jobs/{id}/start   runner bao: GitLab CI da chay cho nhanh scan|zip/<id> -> cho phep giao job cho Pipeline
  GET  /api/ci/jobs/{id}         runner hoi trang thai: status, %, quyet dinh Gate (PASS / REVIEW / BLOCK)

Xac thuc: "Authorization: Bearer <WHITESEC_CI_TOKEN>" (token rieng cho runner, KHONG phai admin token).
Token nam o /etc/whitesec/api.env (API) va /etc/whitesec/ci-token (root:gitlab-runner 640) - khong in ra man hinh.
"""
import hmac
import os
import re
import sys
from pathlib import Path

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field

sys.path.insert(0, str(Path(__file__).resolve().parent))
import orchestration as orch  # noqa: E402

router = APIRouter()
BRANCH_RE = re.compile(r"^(scan|zip)/(\d{1,12})$")
SHA40 = r"^[0-9a-f]{40}$"
INTAKE_REPO = os.environ.get("WHITESEC_INTAKE_REPO", "git@gitlab.com:truong-group2/whitesec-intake.git")
INTAKE_PATH = re.sub(r"^git@gitlab\.com:|\.git$", "", INTAKE_REPO)          # truong-group2/whitesec-intake


def require_ci(authorization: str = Header(default="")) -> str:
    token = os.environ.get("WHITESEC_CI_TOKEN", "")
    if len(token) < 32:
        raise HTTPException(status_code=503, detail="CI chua duoc cau hinh (WHITESEC_CI_TOKEN)")
    scheme, _, given = authorization.partition(" ")
    if scheme.lower() == "bearer" and given and hmac.compare_digest(given.encode(), token.encode()):
        return "ci"
    raise HTTPException(status_code=401, detail="Invalid CI token")


class CiStartIn(BaseModel):
    branch: str = Field(max_length=40)
    commit: str = Field(pattern=SHA40)
    project_path: str = Field(max_length=200)
    pipeline_id: int = Field(gt=0)
    pipeline_url: str = Field(max_length=300, pattern=r"^https://gitlab\.com/[A-Za-z0-9._/-]+/-/pipelines/\d+$")
    ci_job_id: int | None = Field(default=None, gt=0)
    ci_job_url: str | None = Field(default=None, max_length=300, pattern=r"^https://gitlab\.com/[A-Za-z0-9._/-]+/-/jobs/\d+$")


@router.post("/api/ci/jobs/{job_id}/start", dependencies=[Depends(require_ci)])
def ci_start(job_id: int, body: CiStartIn):
    m = BRANCH_RE.fullmatch(body.branch)
    if not m or int(m.group(2)) != job_id:
        raise HTTPException(status_code=422, detail="Nhanh phai la scan/<job> hoac zip/<job> dung voi job")
    if body.project_path != INTAKE_PATH or not body.pipeline_url.startswith(f"https://gitlab.com/{INTAKE_PATH}/-/"):
        raise HTTPException(status_code=403, detail="Pipeline khong thuoc project whitesec-intake")
    ci = {"pipeline_id": body.pipeline_id, "pipeline_url": body.pipeline_url,
          "ci_job_id": body.ci_job_id, "ci_job_url": body.ci_job_url}
    try:
        with orch.db("whitesec-ci") as conn:
            result = orch.ci_start(conn, job_id, body.branch, body.commit, ci)
    except orch.NotFound:
        raise HTTPException(status_code=404, detail="Job not found")
    except orch.Conflict as e:
        raise HTTPException(status_code=409, detail=str(e))
    if result == "started":
        orch.log_event("INFO", f"Job {job_id}: GitLab CI pipeline #{body.pipeline_id} da chay -> cho giao Pipeline",
                       "audit", job_id, ci)
    return {"job_id": job_id, "result": result}


@router.get("/api/ci/jobs/{job_id}", dependencies=[Depends(require_ci)])
def ci_status(job_id: int):
    with orch.db("whitesec-ci") as conn:
        row = orch.ci_job_status(conn, job_id)
    if row is None or not row["intake"]:
        raise HTTPException(status_code=404, detail="Job not found")
    progress = row["progress"] or {}
    return {"job_id": row["id"], "status": row["status"], "pct": progress.get("pct"), "step": progress.get("step"),
            "error": row["error_message"], "run_id": row["run_id"], "gate": row["gate"],
            "summary": row["summary"], "intake_state": row["intake"].get("state")}
