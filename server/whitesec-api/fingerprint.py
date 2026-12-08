"""Dau van tay cua canh bao (27/11/2026) - dung chung cho ghi (ghi_du_lieu) va doc (suppressions.py).
fp_strict: cong cu + nhom + file + (rule + ham | ham) + MA da chuan hoa (bo comment, khoang trang)
           -> giu nguyen khi code chi doi dong / chen dong o cho khac; doi khi chinh doan ma loi bi sua.
           Semgrep: chi cac dong rule khop. CodeBERT: ca ham (CodeBERT cham ca ham).
fp_loose : cong cu + nhom + file + (rule + ham | ham), KHONG tinh ma -> nhan ra "cung cho nhung code da doi".
Ma lay tu public.finding_snippets (worker da ghi san) - khong can sua worker."""
import hashlib
import re

_COMMENT = re.compile(r"/\*.*?\*/|//[^\n]*|^\s*#[^\n]*", re.S | re.M)
FIND_SQL = ("SELECT f.id, f.rule_id, f.vuln_class, f.file_path, f.line_start, f.line_end, t.tool_name AS tool, "
            "r.id AS run_id, r.project_id, pv.root_folder FROM public.findings f "
            "JOIN public.tool_runs t ON t.id = f.tool_run_id JOIN public.pipeline_runs r ON r.id = t.pipeline_run_id "
            "LEFT JOIN public.worker_jobs j ON j.pipeline_run_id = r.id LEFT JOIN public.project_versions pv ON pv.job_id = j.id ")
SNIP_SQL = ("SELECT run_id, file_path, line_start, line_end, unit_name, code FROM public.finding_snippets "
            "WHERE run_id = ANY(%s)")


def canon(c):
    return "AUTHENTICATION_WEAKNESS" if c == "INSECURE_AUTHENTICATION" else (c or "")


def rel_path(path, root):
    """27/11 v2: bo thu muc goc luc tai len (vd. 'v1/', 'v2/') - moi version co the dat ten khac."""
    path = (path or "").replace("\\", "/")
    root = (root or "").strip("/").replace("\\", "/")
    return path[len(root) + 1:] if root and path.startswith(root + "/") else path


def norm(code):
    return re.sub(r"\s+", "", _COMMENT.sub("", code or ""))


def _h(*parts):
    return hashlib.sha256("\x1f".join("" if p is None else str(p) for p in parts).encode("utf-8")).hexdigest()


def index_snippets(rows):
    """{(run_id, file_path): [snippet...]}"""
    idx = {}
    for s in rows:
        idx.setdefault((s["run_id"], s["file_path"]), []).append(s)
    return idx


def compute(f, idx):
    """-> (fp_strict, fp_loose, unit_name) cho 1 dong findings (FIND_SQL)."""
    line = f.get("line_start")
    cands = [s for s in idx.get((f["run_id"], f["file_path"]), []) if line is not None and s["line_start"] <= line <= s["line_end"]]
    s = min(cands, key=lambda x: x["line_end"] - x["line_start"]) if cands else None
    unit = (s or {}).get("unit_name") or ""
    tool, cls = f["tool"], canon(f.get("vuln_class"))
    anchor = f"{f.get('rule_id') or ''}|{unit}" if tool == "semgrep" else unit
    path = rel_path(f["file_path"], f.get("root_folder"))
    loose = _h(tool, cls, path, anchor)
    code = ""
    if s:
        lines = s["code"].split("\n")
        if tool == "semgrep":
            a = max(0, line - s["line_start"])
            b = max(a, (f.get("line_end") or line) - s["line_start"])
            code = "\n".join(lines[a:b + 1])
        else:
            code = s["code"]
    n = norm(code)
    strict = _h(tool, cls, path, anchor, n) if n else _h(tool, cls, path, anchor, "L", line)
    return strict, loose, unit or None
