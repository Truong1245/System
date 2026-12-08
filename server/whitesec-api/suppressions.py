"""Ke thua ket qua xac minh giua cac version (27/11/2026) - bang public.finding_suppressions (016).

  GET  /api/suppressions/matches?run_ids=12,13      canh bao cua cac luot nay khop voi ket qua xac minh o luot TRUOC
       -> {"matches": {"F123": {kind: strict|loose, decision, note, verifier, created_at, source_run_id,
                                source_version, fp_strict, project_id, suppression_id}}}
          strict = cung dau van tay (code khong doi) -> ke thua.  loose = cung cho nhung code da doi -> can xac minh lai.
  POST /api/suppressions/revoke {project_id, fp_strict}   "Bo ke thua" (danh dau revoked_at, KHONG xoa).
Khong doi Security Gate. Ghi qua Scan Job Orchestrator (spool) nhu verifications."""
import sys
from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

sys.path.insert(0, str(Path(__file__).resolve().parent))
import orchestration as orch  # noqa: E402
import fingerprint as fpr  # noqa: E402
from scan_requests import requester, same_origin  # noqa: E402
import spool  # noqa: E402

router = APIRouter()


def _iso(v):
    return v.isoformat() if isinstance(v, datetime) else v


@router.get("/api/suppressions/matches")
def suppression_matches(run_ids: str = Query(..., pattern=r"^\d{1,12}(,\d{1,12}){0,39}$")):
    ids = sorted({int(x) for x in run_ids.split(",")})
    out = {}
    with orch.db() as conn:
        finds = conn.execute(fpr.FIND_SQL + "WHERE r.id = ANY(%s)", (ids,)).fetchall()
        if not finds:
            return {"matches": out}
        projects = sorted({f["project_id"] for f in finds})
        sups = conn.execute(
            "SELECT s.id, s.project_id, s.fp_strict, s.fp_loose, s.decision, s.note, s.verifier, s.created_at, "
            "s.source_run_id, pv.version AS source_version FROM public.finding_suppressions s "
            "LEFT JOIN public.worker_jobs j ON j.pipeline_run_id = s.source_run_id "
            "LEFT JOIN public.project_versions pv ON pv.job_id = j.id "
            "WHERE s.revoked_at IS NULL AND s.project_id = ANY(%s) ORDER BY s.id DESC", (projects,)).fetchall()
        if not sups:
            return {"matches": out}
        idx = fpr.index_snippets(conn.execute(fpr.SNIP_SQL, (ids,)).fetchall())
    # 28/11: chi ke thua ve SAU - nhan danh dau o luot X chi ap cho luot co run_id > X.
    # Luot cu hon (vd. V1, V2 khi danh dau o V3) giu nguyen "Chua xac minh".
    strict, loose = {}, {}
    for s in sups:   # moi nhat truoc
        strict.setdefault((s["project_id"], s["fp_strict"].strip()), []).append(s)
        loose.setdefault((s["project_id"], s["fp_loose"].strip()), []).append(s)

    def _pick(lst, run_id):
        for s in lst or []:
            src = s["source_run_id"]
            if src == run_id:
                return "same", None      # cung luot = xac minh truc tiep, khong goi la ke thua
            if src is not None and src < run_id:
                return "hit", s          # nhan tu luot truoc -> ke thua
        return "none", None              # chi co nhan tu luot sau -> khong ap nguoc

    for f in finds:
        fs, fl, _ = fpr.compute(f, idx)
        st, s = _pick(strict.get((f["project_id"], fs)), f["run_id"])
        kind = "strict"
        if st == "none":
            st, s = _pick(loose.get((f["project_id"], fl)), f["run_id"])
            kind = "loose"
        if s is None:
            continue
        out[f"F{f['id']}"] = {"kind": kind, "decision": s["decision"], "note": s["note"], "verifier": s["verifier"],
                              "created_at": _iso(s["created_at"]), "source_run_id": s["source_run_id"],
                              "source_version": s["source_version"], "fp_strict": s["fp_strict"].strip(),
                              "project_id": s["project_id"], "suppression_id": s["id"]}
    return {"matches": out}


class RevokeIn(BaseModel):
    project_id: int = Field(ge=1)
    fp_strict: str = Field(pattern=r"^[0-9a-f]{64}$")


@router.post("/api/suppressions/revoke", dependencies=[Depends(same_origin)])
def suppression_revoke(body: RevokeIn, user=Depends(requester)):
    who = user.get("username") or f"ip:{user.get('ip')}"
    return spool.call("suppression_revoke", {"project_id": body.project_id, "fp_strict": body.fp_strict, "by": who[:120]})
