"""GATE SAU DUYỆT – Backend API (27/11/2026). Chỉ ĐỌC DB, không ghi, không sửa report của worker.

  GET /api/runs/{run_id}/gate-after-review    -> kết quả gate_sau_duyet.gate_after_review cho 1 lượt quét
Nguồn quyết định: finding_verifications (mới nhất mỗi cảnh báo "F{id}"); cảnh báo chưa xác minh mà khớp
kế thừa STRICT (cùng dấu vân tay, code không đổi) ở lượt trước -> dùng quyết định kế thừa (source=inherit).
Kế thừa LOOSE (code đã đổi) KHÔNG được tính."""
import sys
from pathlib import Path

from fastapi import APIRouter, HTTPException

sys.path.insert(0, str(Path(__file__).resolve().parent))
import orchestration as orch  # noqa: E402
import gate_sau_duyet as GSD  # noqa: E402

router = APIRouter()
GATE_SQL = "SELECT r.report->'gate' AS gate, r.report->>'security_gate' AS sg FROM public.pipeline_runs r WHERE r.id = %s"
FIND_SQL = ("SELECT f.id, t.tool_name AS tool, f.file_path, f.line_start, f.vuln_class FROM public.findings f "
            "JOIN public.tool_runs t ON t.id = f.tool_run_id WHERE t.pipeline_run_id = %s")
VER_SQL = ("SELECT DISTINCT ON (finding_key) finding_key, decision, verifier, created_at FROM public.finding_verifications "
           "WHERE finding_key = ANY(%s) ORDER BY finding_key, id DESC")


def compute(run_id: int, inherit: bool = True):
    """-> dict kết quả, hoặc None nếu lượt không có Gate theo hàm.
    29/11b: dùng chung ke_thua_3.gate_after_review (Gate sau duyệt bản 2 + kế thừa CI + file bị lọc + chấp nhận rủi ro)."""
    try:
        import ke_thua_3
        r = ke_thua_3.gate_after_review(run_id)
        return r if (r.get("units") or r.get("loc_file")) else None
    except Exception:  # noqa: BLE001 - loi -> tinh theo cach cu ben duoi
        pass
    with orch.db() as conn:
        row = conn.execute(GATE_SQL, (run_id,)).fetchone()
        gate = row["gate"] if row else None
        if not isinstance(gate, dict):
            return None
        gate = {**gate, "decision": gate.get("decision") or row["sg"]}
        fs = conn.execute(FIND_SQL, (run_id,)).fetchall()
        keys = [f"F{f['id']}" for f in fs]
        dec = {r["finding_key"]: {"decision": r["decision"], "source": "verify", "verifier": r["verifier"]}
               for r in (conn.execute(VER_SQL, (keys,)).fetchall() if keys else [])}
    if inherit and fs:
        try:
            import suppressions                       # 27/11 kế thừa xác minh giữa các version
            for k, m in (suppressions.suppression_matches(str(run_id)).get("matches") or {}).items():
                if k not in dec and m.get("kind") == "strict" and m.get("decision"):
                    dec[k] = {"decision": m["decision"], "source": "inherit", "verifier": m.get("verifier")}
        except Exception:  # noqa: BLE001 - kế thừa lỗi không làm hỏng Gate sau duyệt
            pass
    findings = [{"key": f"F{f['id']}", "tool": f["tool"], "file_path": f["file_path"], "line_start": f["line_start"],
                 "vuln_class": f["vuln_class"]} for f in fs]
    return GSD.gate_after_review(gate, findings, dec)


@router.get("/api/runs/{run_id}/gate-after-review")
def run_gate_after_review(run_id: int):
    r = compute(run_id)
    if r is None:
        raise HTTPException(status_code=404, detail="Luot nay khong co Gate theo ham")
    return r
