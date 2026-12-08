"""Xac minh tung canh bao (Backend API, bang public.finding_verifications - tao bang finding_verifications.sql).

  GET  /api/verifications?finding_key=F123        lich su xac minh cua 1 canh bao (moi nhat truoc)
  GET  /api/verifications?latest=1                trang thai MOI NHAT cua moi canh bao (cho danh sach)
  POST /api/verifications  {finding_key, decision, note?, run_ref?, tool?, file_path?, line?, vuln_class?, rule_id?}
       decision: confirmed | false_positive | needs_info. False Positive / Can them thong tin bat buoc ghi ly do.
Chong CSRF giong scan-requests (header X-WhiteSec-Request). Nguoi xac minh = tai khoan dashboard hoac IP.
Chi ghi them, khong sua / xoa. Khong doi Security Gate.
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
COLS = "id, finding_key, run_ref, tool, file_path, line, vuln_class, rule_id, decision, note, verifier, created_at"
KEY = r"^[^\x00-\x1f\x7f]{1,200}$"   # 28/11d: ma CodeBERT CI co "/", "@", "(" ... (<= 200 = cot finding_key)


def clean(row: dict) -> dict:
    return {k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in row.items()}


class VerificationIn(BaseModel):
    finding_key: str = Field(pattern=KEY)
    decision: Literal["confirmed", "false_positive", "needs_info"]
    note: str | None = Field(default=None, max_length=1000)
    run_ref: str | None = Field(default=None, max_length=60)
    tool: str | None = Field(default=None, max_length=20)
    file_path: str | None = Field(default=None, max_length=500)
    line: int | None = None
    vuln_class: str | None = Field(default=None, max_length=60)
    rule_id: str | None = Field(default=None, max_length=200)


@router.get("/api/verifications")
def list_verifications(finding_key: str | None = Query(default=None, pattern=KEY), latest: bool = False,
                       limit: int = Query(default=50, ge=1, le=20000)):
    with orch.db() as conn:
        if latest:
            rows = conn.execute(f"SELECT DISTINCT ON (finding_key) {COLS} FROM public.finding_verifications "
                                "ORDER BY finding_key, id DESC LIMIT %s", (limit,)).fetchall()
        elif finding_key:
            rows = conn.execute(f"SELECT {COLS} FROM public.finding_verifications WHERE finding_key=%s "
                                "ORDER BY id DESC LIMIT %s", (finding_key, limit)).fetchall()
        else:
            raise HTTPException(status_code=422, detail="can finding_key, hoac latest=1")
    return {"verifications": [clean(r) for r in rows]}


@router.post("/api/verifications", dependencies=[Depends(same_origin)], status_code=201)
def create_verification(body: VerificationIn, user=Depends(requester)):
    note = (body.note or "").strip() or None
    if body.decision != "confirmed" and not note:
        raise HTTPException(status_code=422, detail="False Positive / Can them thong tin phai ghi ly do")
    verifier = user.get("username") or f"ip:{user.get('ip')}"
    # v2.14: Backend KHONG ghi database - Scan Job Orchestrator ghi finding_verifications (ghi_du_lieu.verification)
    return spool.call("verification", {"finding_key": body.finding_key, "run_ref": body.run_ref, "tool": body.tool,
                                       "file_path": body.file_path, "line": body.line, "vuln_class": body.vuln_class,
                                       "rule_id": body.rule_id, "decision": body.decision, "note": note,
                                       "verifier": verifier[:120], "verifier_ip": user.get("ip")})
