"""v2.10 - Xem MA NGUON cua 1 version tai len.
v2.13: uu tien DOAN CODE worker da cat luc quet (public.finding_snippets, theo pipeline_run cua version) - khong
can giu ZIP. Lan quet cu chua co doan code -> doc ZIP trong public.source_uploads.content nhu truoc (neu con).

  GET /api/versions/{id}/source?path=<duong dan trong bao cao>&start=10&end=40
  GET /api/runs/{run_id}/explanations   (v2.11) giai thich CodeBERT chay bu cho luot tai len
      -> {path, start, end, total_lines, lines: [...]}   (toi da 400 dong, 240 ky tu / dong)
Dung cho dashboard: luot quet tai len (worker) khong luu doan ma trong bao cao -> lay dung ma da quet de hien CA HAM
va to dam dong loi. Chi DOC; chi tra file co trong ZIP cua chinh version do (khong giai nen ra dia).
"""
import io
import sys
import zipfile
from collections import OrderedDict
from pathlib import Path

from fastapi import APIRouter, HTTPException, Query

sys.path.insert(0, str(Path(__file__).resolve().parent))
import orchestration as orch  # noqa: E402

router = APIRouter()
MAX_LINES, MAX_CHARS, MAX_FILE = 400, 240, 5 * 1024 * 1024
_cache: "OrderedDict[str, bytes]" = OrderedDict()          # sha256 -> ZIP (giu 3 file gan nhat trong RAM)


def _zip_for(version_id: int) -> zipfile.ZipFile:
    with orch.db() as conn:
        row = conn.execute("SELECT su.sha256 FROM public.project_versions pv JOIN public.worker_jobs j ON j.id = pv.job_id "
                           "JOIN public.source_uploads su ON su.id = j.upload_id WHERE pv.id = %s", (version_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Version khong co ma nguon tai len")
        sha = row["sha256"]
        if sha not in _cache:
            data = conn.execute("SELECT content FROM public.source_uploads WHERE sha256 = %s", (sha,)).fetchone()["content"]
            if data is None:                    # v2.13: khong luu ma nguon / da xoa sau khi quet
                data = _tu_kho(version_id)      # 29/11q: so sanh da sua: ban goc trong kho ma (29/11d)
            if data is None:
                raise HTTPException(status_code=404, detail="Ma nguon khong duoc luu sau khi quet")
            _cache[sha] = bytes(data)
            while len(_cache) > 3:
                _cache.popitem(last=False)
        _cache.move_to_end(sha)
    return zipfile.ZipFile(io.BytesIO(_cache[sha]))


def _find(z: zipfile.ZipFile, path: str) -> zipfile.ZipInfo:
    want = path.replace("\\", "/").lstrip("./")
    names = {i.filename.replace("\\", "/"): i for i in z.infolist() if not i.is_dir()}
    if want in names:
        return names[want]
    tail = [n for n in names if n.endswith("/" + want)]                       # ZIP co them thu muc goc
    if len(tail) == 1:
        return names[tail[0]]
    short = want.split("/", 1)[1] if "/" in want else None                   # bao cao co them thu muc goc
    if short and short in names:
        return names[short]
    raise HTTPException(status_code=404, detail="Khong co file nay trong ma nguon cua version")


def _from_snippets(version_id: int, path: str, start: int, end: int | None):
    """v2.13: ghep cac doan code (finding_snippets) phu khoang [start, end] cua file. Khong co dong nao -> None."""
    want = path.replace("\\", "/").lstrip("./")
    with orch.db() as conn:
        row = conn.execute("SELECT j.pipeline_run_id FROM public.project_versions pv "
                           "JOIN public.worker_jobs j ON j.id = pv.job_id WHERE pv.id = %s", (version_id,)).fetchone()
        if row is None or row["pipeline_run_id"] is None:
            return None
        try:
            snips = conn.execute("SELECT line_start, line_end, code FROM public.finding_snippets "
                                 "WHERE run_id = %s AND file_path = %s ORDER BY line_start",
                                 (row["pipeline_run_id"], want)).fetchall()
        except Exception:  # noqa: BLE001 - chua co migration 010
            return None
    if not snips:
        return None
    stop = min(end or start + 60, start + MAX_LINES - 1)
    have = {}
    for sn in snips:
        for i, ln in enumerate(sn["code"].split("\n")):
            have.setdefault(sn["line_start"] + i, ln)
    rng = range(start, stop + 1)
    if not any(i in have for i in rng):
        return None
    while stop >= start and stop not in have:          # het file (cua so +-12 dong vuot cuoi file)
        stop -= 1
    out = [have.get(i, "⋯") for i in range(start, stop + 1)]
    out = [ln if len(ln) <= MAX_CHARS else ln[:MAX_CHARS] + " …" for ln in out]
    gaps = sum(1 for i in range(start, stop + 1) if i not in have)
    return {"path": path, "start": start, "end": stop, "total_lines": None, "lines": out,
            "source": "finding_snippets", "gap_lines": gaps}


@router.get("/api/versions/{version_id}/source")
def version_source(version_id: int, path: str = Query(min_length=1, max_length=500),
                   start: int = Query(default=1, ge=1), end: int | None = Query(default=None, ge=1)):
    snip = _from_snippets(version_id, path, start, end)
    if snip is not None:
        return snip
    z = _zip_for(version_id)
    info = _find(z, path)
    if info.file_size > MAX_FILE:
        raise HTTPException(status_code=413, detail="File qua lon de hien thi")
    lines = z.read(info).decode("utf-8", errors="replace").splitlines()
    end = min(len(lines), end or start + 60, start + MAX_LINES - 1)
    if start > len(lines):
        raise HTTPException(status_code=416, detail=f"File chi co {len(lines)} dong")
    out = [ln if len(ln) <= MAX_CHARS else ln[:MAX_CHARS] + " …" for ln in lines[start - 1:end]]
    return {"path": path, "start": start, "end": end, "total_lines": len(lines), "lines": out}


@router.get("/api/runs/{run_id}/explanations")
def run_explanations(run_id: int):
    """v2.11: giai thich CodeBERT (occlusion) chay bu cho luot tai len (bang codebert_explanations, Server 3 ghi)."""
    try:
        with orch.db() as conn:
            rows = conn.execute("SELECT unit_id, file_path, line_start, line_end, model_name, explain, created_at "
                                "FROM public.codebert_explanations WHERE pipeline_run_id = %s", (run_id,)).fetchall()
    except Exception:  # noqa: BLE001 - bang chua tao -> coi nhu chua co giai thich
        return {"explanations": []}
    return {"explanations": [{**r, "created_at": r["created_at"].isoformat()} for r in rows]}


# 29/11q: so sanh da sua ---------------------------------------------------------------------------------------------
MAX_FILE_LINES = 6000


def _tu_kho(version_id: int):
    """Ban goc cua version trong kho ma 29/11d (None neu chua cai kho / da don)."""
    try:
        import kho_ma  # noqa: PLC0415
        return kho_ma.ma_cua_version(version_id)
    except Exception:  # noqa: BLE001 - chua co kho_ma.py / loi doc kho -> coi nhu khong co
        return None


@router.get("/api/versions/{version_id}/source-file")
def version_source_file(version_id: int, path: str = Query(min_length=1, max_length=500)):
    """CA FILE cua 1 version (de Dashboard tim lai ham o v2 theo ten / noi dung, khong theo so dong)."""
    try:
        z = _zip_for(version_id)
    except HTTPException as e:
        return {"available": False, "reason": "no_source", "detail": str(e.detail), "path": path}
    try:
        info = _find(z, path)
    except HTTPException:
        return {"available": False, "reason": "no_file", "path": path}
    if info.file_size > MAX_FILE:
        return {"available": False, "reason": "too_big", "path": path}
    lines = z.read(info).decode("utf-8", errors="replace").splitlines()
    out = [ln if len(ln) <= MAX_CHARS else ln[:MAX_CHARS] + " …" for ln in lines[:MAX_FILE_LINES]]
    return {"available": True, "path": path, "zip_path": info.filename, "total_lines": len(lines), "lines": out,
            "truncated": len(lines) > MAX_FILE_LINES}
