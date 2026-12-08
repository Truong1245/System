"""28/11c: Co che A - nut "Duyet len Staging / Duyet len Production" tren Dashboard.

  GET  /api/promote/{run_id}                         trang thai: Gate sau duyet (lay lai luc goi) + job deploy-* tren GitLab
  POST /api/promote/{run_id}  {target, note?}        target = staging | production -> GitLab retry / play job tuong ung

Chi chay o whitesec-api (:8000): token GitLab nam trong /etc/whitesec/api.env (GITLAB_API_TOKEN, GITLAB_URL).
nginx chuyen /api/promote/ ve :8000 (goi cap_nhat_promote_2811c/va_nginx.py). Moi tai khoan da dang nhap Dashboard
deu bam duoc (nhom chot 28/11). Server LUON tinh lai Gate sau duyet truoc khi bam (Double-Check), khong tin trinh duyet.
GitLab ghi job do token chay; nguoi duyet that: bien AIWS_APPROVED_BY cua job (production) + 1 dong scan_reviews."""
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

sys.path.insert(0, str(Path(__file__).resolve().parent))
import orchestration as orch  # noqa: E402
import ke_thua_3  # noqa: E402

router = APIRouter()
VERSION = "promote-1"
JOB = {"staging": "deploy-staging", "production": "deploy-production"}
RUNNING = ("running", "pending", "preparing", "waiting_for_resource", "scheduled")


class GitlabError(Exception):
    def __init__(self, status, msg):
        super().__init__(msg)
        self.status = status


def _cfg():
    return os.environ.get("GITLAB_URL", "").rstrip("/"), os.environ.get("GITLAB_API_TOKEN", "")


def gl(method, path, body=None):
    url, token = _cfg()
    if not url or not token:
        raise GitlabError(0, "may chu chua cau hinh GITLAB_URL / GITLAB_API_TOKEN")
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"{url}/api/v4{path}", data=data, method=method,
                                 headers={"PRIVATE-TOKEN": token, "Content-Type": "application/json", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            raw = r.read()
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        try:
            msg = json.loads(e.read() or b"{}").get("message") or e.reason
        except Exception:  # noqa: BLE001
            msg = e.reason
        raise GitlabError(e.code, f"GitLab {e.code}: {msg}") from None
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise GitlabError(0, f"khong goi duoc GitLab ({e})") from None


def q(p):
    return urllib.parse.quote(str(p), safe="")


# ---------------------------------------------------------------- doc luot + GitLab
def load_report(run_id):
    with orch.db() as conn:
        row = conn.execute("SELECT report FROM public.pipeline_runs WHERE id = %s", (run_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="khong co luot quet nay")
    rep = row["report"]
    return json.loads(rep) if isinstance(rep, (str, bytes)) else (rep or {})


def ci_ref(rep):
    ci = rep.get("ci") if isinstance(rep.get("ci"), dict) else None
    if not ci or not ci.get("project_path"):
        return None
    pid = ci.get("parent_pipeline_id") or ci.get("pipeline_id")
    if not str(pid or "").isdigit():
        return None
    return {"project_path": ci["project_path"], "pipeline_id": int(pid), "pipeline_iid": ci.get("parent_pipeline_iid") or ci.get("pipeline_iid"),
            "ref": ci.get("ref"), "pipeline_url": ci.get("parent_pipeline_url") or ci.get("pipeline_url")}


def project_of(path):
    """Tim project theo duong dan; du an da chuyen nhom (duong dan cu trong report) -> tim theo ten."""
    try:
        return gl("GET", f"/projects/{q(path)}")
    except GitlabError as e:
        if e.status != 404:
            raise
    name = str(path).rsplit("/", 1)[-1]
    for p in gl("GET", f"/projects?search={q(name)}&membership=true&simple=true&per_page=50") or []:
        if str(p.get("path", "")).lower() == name.lower():
            return p
    raise GitlabError(404, f"token khong thay du an {path} (du an phai nam trong nhom co token)")


def jobs_of(project_id, pipeline_id):
    out = {}
    for j in gl("GET", f"/projects/{project_id}/pipelines/{pipeline_id}/jobs?per_page=100") or []:
        n = j.get("name")
        if n and (n not in out or (j.get("id") or 0) > out[n]["id"]):        # lan chay moi nhat cua moi job
            out[n] = {"id": j.get("id"), "status": j.get("status"), "web_url": j.get("web_url")}
    return out


def gate_now(run_id, rep):
    """Gate sau duyet TAI THOI DIEM BAM (giong p5-report 28/11b): goc FAIL giu FAIL; thieu cong cu toi thieu REVIEW."""
    g = ke_thua_3.gate_after_review(run_id)
    eff, raw = g.get("decision") or "UNKNOWN", str(rep.get("security_gate") or "UNKNOWN").upper()
    if raw in ("FAIL", "UNKNOWN"):
        eff = raw
    elif rep.get("analysis_status") not in (None, "sast_and_codebert") and eff == "PASS":
        eff = "REVIEW"
    return eff, g


# ---------------------------------------------------------------- quyet dinh (ham thuan, de kiem thu)
def plan(target, gate, jobs):
    """-> {ok, action: retry|play|None, job, job_id, state, reason}. state: ready|done|running|blocked"""
    name = JOB[target]
    j, st, p5 = jobs.get(name), jobs.get("deploy-staging"), jobs.get("p5-report")
    res = {"ok": False, "action": None, "job": name, "job_id": None, "state": "blocked", "reason": ""}
    if gate != "PASS":
        res["reason"] = (f"Gate sau duyệt hiện là {gate}" + (" (Double-Check trước production)" if target == "production" else "")
                         + ": chưa đủ điều kiện. " + ("Duyệt các cảnh báo còn lại trên Dashboard." if gate in ("REVIEW", "BLOCK") else
                                                      "Lượt quét lỗi công cụ: chạy lại pipeline."))
        return res
    if not j:
        res["reason"] = ("Pipeline không có job deploy-staging (dự án chưa khai báo, hoặc nhánh không phải develop/main)." if target == "staging"
                         else "Pipeline không có job deploy-production (chỉ có trên nhánh main).")
        return res
    s = j.get("status")
    if s == "success":
        return {**res, "state": "done", "job_id": j["id"], "reason": f"Đã lên {target}."}
    if s in RUNNING:
        return {**res, "state": "running", "job_id": j["id"], "reason": f"Job {name} đang chạy."}
    if target == "production" and (not st or st.get("status") != "success"):
        res["reason"] = "Chưa lên staging thành công: duyệt lên staging trước."
        return res
    if target == "staging" and p5 and p5.get("status") in ("failed", "canceled"):
        # 28/11c (b+): p5-report do (Gate goc BLOCK) -> chay lai p5-report, pipeline tu di tiep toi staging
        return {**res, "ok": True, "state": "ready", "action": "retry", "job": "p5-report", "job_id": p5["id"],
                "reason": "Chạy lại p5-report (Gate sau duyệt đã PASS); staging tự chạy tiếp."}
    if s == "manual":
        return {**res, "ok": True, "state": "ready", "action": "play", "job_id": j["id"], "reason": f"Bấm để chạy {name}."}
    if s in ("failed", "canceled"):
        return {**res, "ok": True, "state": "ready", "action": "retry", "job_id": j["id"], "reason": f"Chạy lại {name}."}
    if s == "skipped":
        res["reason"] = "Pipeline đã dừng trước bước này (job trước bị lỗi). Xem pipeline trên GitLab hoặc push commit mới."
        return res
    res.update(state="running", job_id=j["id"], reason=f"Job {name} đang chờ các job trước ({s}).")
    return res


def status(run_id):
    rep = load_report(run_id)
    ref = ci_ref(rep)
    base = {"version": VERSION, "run_id": run_id, "available": False}
    if not ref:
        return {**base, "reason": "Lượt quét này không chạy qua GitLab CI nên không có job deploy."}
    base.update(ref)
    eff, g = gate_now(run_id, rep)
    base.update(gate=eff, gate_detail={k: g.get(k) for k in ("decision", "decision_raw", "pending_review", "info_count", "version")})
    try:
        proj = project_of(ref["project_path"])
        jobs = jobs_of(proj["id"], ref["pipeline_id"])
    except GitlabError as e:
        return {**base, "reason": str(e)}
    base.update(available=True, project_id=proj["id"], project_path_now=proj.get("path_with_namespace"),
                jobs={t: jobs.get(n) for t, n in JOB.items()},
                staging=plan("staging", eff, jobs), production=plan("production", eff, jobs))
    return base, proj, jobs


# ---------------------------------------------------------------- API
def _deps():
    from scan_requests import requester, same_origin   # noqa: PLC0415  (giong reviews.py)
    return requester, same_origin


_requester, _same_origin = _deps()


class PromoteIn(BaseModel):
    target: Literal["staging", "production"]
    note: str | None = Field(default=None, max_length=500)


@router.get("/api/promote/{run_id}")
def promote_status(run_id: int):
    r = status(run_id)
    return r[0] if isinstance(r, tuple) else r


@router.post("/api/promote/{run_id}", dependencies=[Depends(_same_origin)])
def promote(run_id: int, body: PromoteIn, user=Depends(_requester)):
    login_on = os.environ.get("WHITESEC_DASHBOARD_LOGIN", "").lower() in ("1", "on", "true", "yes")
    who = (user or {}).get("username")
    if login_on and not who:
        raise HTTPException(status_code=403, detail="Cần đăng nhập Dashboard để duyệt triển khai")
    who = who or f"ip:{(user or {}).get('ip')}"
    r = status(run_id)
    if not isinstance(r, tuple):
        raise HTTPException(status_code=409, detail=r.get("reason") or "không duyệt được")
    st, proj, jobs = r
    p = st[body.target]
    if not p["ok"]:
        raise HTTPException(status_code=409, detail=p["reason"])
    path = f"/projects/{proj['id']}/jobs/{p['job_id']}/{p['action']}"
    try:
        if p["action"] == "play":
            j = gl("POST", path, {"job_variables_attributes": [{"key": "AIWS_APPROVED_BY", "value": who[:120]}]})
        else:
            j = gl("POST", path)
    except GitlabError as e:
        raise HTTPException(status_code=502, detail=str(e)) from None
    note = f"Dashboard: duyet len {body.target} ({p['action']} job {p['job']} #{p['job_id']})" + (f" - {body.note.strip()}" if body.note else "")
    try:   # ghi vet duyet (scan_reviews) - loi o day khong lam hong viec deploy
        import spool  # noqa: PLC0415
        spool.submit("review", {"target_type": "pipeline_run", "target_id": run_id, "compare_to_id": None, "decision": "approved",
                                "note": note[:1000], "reviewer": who[:120], "reviewer_ip": (user or {}).get("ip")})
    except Exception:  # noqa: BLE001
        pass
    return {"ok": True, "version": VERSION, "target": body.target, "action": p["action"], "by": who,
            "job": {"name": p["job"], "id": j.get("id") or p["job_id"], "status": j.get("status"), "web_url": j.get("web_url")},
            "message": f"Đã gửi lệnh {('chạy' if p['action'] == 'play' else 'chạy lại')} {p['job']} trên GitLab."}
