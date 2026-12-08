"""v2.9 - Buoc DUYET ket qua quet (Backend API, ghi vao bang public.scan_reviews - tao bang scan_reviews.sql).

  GET  /api/reviews?target_type=version&target_id=12      lich su duyet cua 1 version / 1 luot CI (moi nhat truoc)
  GET  /api/reviews?latest=1                              trang thai duyet MOI NHAT cua moi doi tuong (cho danh sach)
  POST /api/reviews  {target_type, target_id, compare_to_id?, decision, note?}
       decision: approved | changes_requested | rejected. Chong CSRF giong scan-requests (header X-WhiteSec-Request).
Nguoi duyet = tai khoan dashboard (neu bat dang nhap) hoac IP trong LAN. Chi ghi them, khong sua / xoa.
"""
import sys
from datetime import datetime
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

sys.path.insert(0, str(Path(__file__).resolve().parent))
import orchestration as orch  # noqa: E402
from scan_requests import requester, same_origin  # noqa: E402
import spool  # noqa: E402  v2.14: ghi qua Scan Job Orchestrator

router = APIRouter()
TargetType = Literal["version", "pipeline_run"]
COLS = "id, target_type, target_id, compare_to_id, decision, gate, note, reviewer, created_at"


def clean(row: dict) -> dict:
    return {k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in row.items()}


class ReviewIn(BaseModel):
    target_type: TargetType
    target_id: int = Field(gt=0)
    compare_to_id: int | None = Field(default=None, gt=0)
    decision: Literal["approved", "changes_requested", "rejected"]
    note: str | None = Field(default=None, max_length=1000)


@router.get("/api/reviews")
def list_reviews(target_type: TargetType | None = None, target_id: int | None = Query(default=None, gt=0),
                 latest: bool = False, limit: int = Query(default=50, ge=1, le=500)):
    with orch.db() as conn:
        if latest:
            rows = conn.execute(f"SELECT DISTINCT ON (target_type, target_id) {COLS} FROM public.scan_reviews "
                                "ORDER BY target_type, target_id, id DESC LIMIT %s", (limit,)).fetchall()
        elif target_type and target_id:
            rows = conn.execute(f"SELECT {COLS} FROM public.scan_reviews WHERE target_type=%s AND target_id=%s "
                                "ORDER BY id DESC LIMIT %s", (target_type, target_id, limit)).fetchall()
        else:
            raise HTTPException(status_code=422, detail="can target_type + target_id, hoac latest=1")
    return {"reviews": [clean(r) for r in rows]}


@router.post("/api/reviews", dependencies=[Depends(same_origin)], status_code=201)
def create_review(body: ReviewIn, user=Depends(requester)):
    note = (body.note or "").strip() or None
    if body.decision != "approved" and not note:
        raise HTTPException(status_code=422, detail="Can sua / Tu choi phai ghi ly do")
    reviewer = user.get("username") or f"ip:{user.get('ip')}"
    # v2.14: Backend KHONG ghi database - Scan Job Orchestrator ghi scan_reviews (ghi_du_lieu.review)
    return spool.call("review", {"target_type": body.target_type, "target_id": body.target_id,
                                 "compare_to_id": body.compare_to_id, "decision": body.decision, "note": note,
                                 "reviewer": reviewer[:120], "reviewer_ip": user.get("ip")})
