"""29/11d: KHO MA NGUON DA QUET - "ma dua len GitLab = dung ma da quet" (phuong an C).

Gui quet (POST /api/scan-requests/zip, ban_day_du=1): trinh duyet gui ZIP DAY DU (chi bo .git / node_modules / venv / .env* /
theo .gitignore). May chu:
  1. chuan_hoa: bo lai cac thu muc luon bo, file bi mat .env*, theo .gitignore o thu muc goc (khong tin trinh duyet)
     -> BAN GOC (de build / deploy: con anh, font, public/...).
  2. tach_quet: ap DUNG bo loc cua folderzip.js (SKIP_DIRS, SKIP_EXT, file khong phai ma > 2 MB) len ban goc -> ZIP QUET.
     ZIP quet di tiep luong cu (stash_zip + cac hook 28/11o/p, job, worker) -> KET QUA QUET KHONG DOI.
     Kiem: moi file trong ZIP quet co trong ban goc, giong tung byte (tap con).
  3. luu: <STORE>/<sha256 ban goc>.zip (quyen 600) + <STORE>/idx/<sha256 ZIP quet>.json (version -> source_uploads.sha256 = sha ZIP quet).
Dua len / Cap nhat GitLab: ma_cua_version(version_id) -> ban goc. Khong chon thu muc, khong doi chieu.
Don (Orchestrator, moi gio): giu version MOI NHAT moi du an, version Gate PASS/INFO hoac duyet moi nhat 'approved',
version da dua len GitLab; con lai qua KEEP_DAYS (7) ngay -> xoa. Tran tong (MAX_GB, mac dinh 20) -> xoa ban cu nhat khong duoc giu.
"""
import hashlib
import io
import json
import os
import re
import sys
import time
import zipfile
from pathlib import Path, PurePosixPath

VERSION = "kho-ma-2"   # 29/11i: + env_lo
STORE = Path(os.environ.get("WHITESEC_SOURCE_STORE", "/var/lib/whitesec-sources"))
KEEP_DAYS = float(os.environ.get("WHITESEC_SOURCE_KEEP_DAYS", "7"))
MAX_GB = float(os.environ.get("WHITESEC_SOURCE_MAX_GB", "20"))

# --- bo loc QUET: chep NGUYEN tu site/folderzip.js (filterItems) - phai giu dong bo ---
SOURCE_EXT = {"py", "java", "js", "jsx", "mjs", "cjs", "ts", "tsx", "php"}
SKIP_EXT = {"png", "jpg", "jpeg", "gif", "bmp", "ico", "webp", "tif", "tiff", "psd", "ai", "heic", "avif", "mp4", "mov", "avi", "mkv", "webm",
            "flv", "wmv", "mp3", "wav", "ogg", "flac", "m4a", "aac", "woff", "woff2", "ttf", "otf", "eot", "zip", "rar", "7z", "tar", "gz", "tgz",
            "bz2", "xz", "zst", "jar", "war", "ear", "apk", "aar", "exe", "dll", "so", "dylib", "bin", "o", "a", "lib", "class", "pyc", "pyo",
            "whl", "egg", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "sqlite", "sqlite3", "db", "mdb", "pt", "pth", "onnx",
            "h5", "safetensors", "ckpt", "npy", "npz", "pkl", "iso", "dmg", "img"}
SCAN_SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "venv", ".venv", "env", "__pycache__", ".mypy_cache", ".pytest_cache", ".tox",
                  ".idea", ".vscode", "dist", "build", ".next", ".nuxt", ".gradle", "coverage", "bower_components"}
MAX_SCAN_FILE_BYTES = 2000000
# --- ban goc: luon bo (giong onboard ALWAYS_SKIP + .env*) ---
ALWAYS_SKIP = {".git", ".hg", ".svn", "node_modules", "bower_components", "venv", ".venv", "__pycache__", ".mypy_cache", ".pytest_cache",
               ".tox", ".idea", ".vscode", ".pnpm-store", "__MACOSX"}
SKIP_FILES = {".DS_Store", "Thumbs.db"}
SECRET_RE = re.compile(r"^\.env(\..+)?$")
SECRET_OK = re.compile(r"\.(example|sample|template|dist)$")
ZDATE = (1980, 1, 1, 0, 0, 0)


ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*=\s*(.*)$")   # 29/11i
ENV_MAU = re.compile(r"^(changeme|change_me|change-me|x{3,}|todo|placeholder|example|none|null|undefined|\*+|\.{3,}|<[^>]*>|\$\{[^}]*\}|\$[A-Za-z_]\w*|your[_-].*|.*_here)$", re.I)
ENV_MAX = 256 * 1024


def dem_env(b):
    """29/11i: so bien co GIA TRI THAT trong noi dung .env (bytes). Khong tra gia tri."""
    if not b or len(b) > ENV_MAX:
        return 0
    n = 0
    for line in b.decode("utf-8", "replace").splitlines():
        m = ENV_LINE.match(line)
        if not m:
            continue
        v = m.group(2).strip()
        if v[:1] in ("'", '"'):
            e = v.find(v[0], 1)
            v = v[1:e] if e > 0 else v[1:]
        else:
            v = re.split(r"\s+#", v, maxsplit=1)[0]
        v = v.strip()
        if v and not ENV_MAU.match(v):
            n += 1
    return n


def env_hop_le(ds, toi_da=50):
    """29/11i: lam sach danh sach [{file, so_bien}] (tu trinh duyet / may chu)."""
    out = {}
    for d in (ds or [])[:200]:
        if not isinstance(d, dict):
            continue
        f, k = str(d.get("file") or "")[:300], d.get("so_bien")
        if f and isinstance(k, int) and 0 < k <= 100000 and SECRET_RE.match(f.rsplit("/", 1)[-1]):
            out.setdefault(f, k)
    return [{"file": f, "so_bien": k} for f, k in list(out.items())[:toi_da]]


def _sha(b):
    return hashlib.sha256(b).hexdigest()


def _gitignore():
    """gitignore_rules / gitignored cua onboard.py (cung thuat toan voi trinh duyet)."""
    import onboard  # noqa: PLC0415
    return onboard.gitignore_rules, onboard.gitignored


def _ext(name):
    m = re.search(r"\.([A-Za-z0-9]+)$", name)
    return m.group(1).lower() if m else ""


def scan_keep(path, size):
    """True neu file VAO ZIP QUET (dung filterItems cua folderzip.js)."""
    parts = [p for p in path.split("/") if p]
    if any(p in SCAN_SKIP_DIRS for p in parts[:-1]):
        return False
    ext = _ext(parts[-1])
    return not (ext in SKIP_EXT or (ext not in SOURCE_EXT and size > MAX_SCAN_FILE_BYTES))


def chuan_hoa(data):
    """ZIP tai len -> [(duong dan goc trong ZIP, bytes)] cua BAN GOC + thong ke bo qua. (check_zip da kiem an toan truoc.)"""
    z = zipfile.ZipFile(io.BytesIO(data))
    ents = []
    for i in z.infolist():
        if i.is_dir():
            continue
        p = PurePosixPath(i.filename.replace("\\", "/"))
        if p.is_absolute() or ".." in p.parts or not p.parts:
            raise ValueError(f"duong dan khong an toan: {i.filename[:120]}")
        ents.append((str(p), i))
    tops = {e[0].split("/", 1)[0] for e in ents}
    root = tops.pop() if len(tops) == 1 and all("/" in e[0] for e in ents) else None
    rel = (lambda s: s.split("/", 1)[1]) if root else (lambda s: s)   # noqa: E731
    gi = next((i for s, i in ents if rel(s) == ".gitignore"), None)
    rules, ign = (None, None)
    if gi is not None:
        gr, ign = _gitignore()
        rules = gr(z.read(gi).decode("utf-8", "replace"))
    out, bo, env_lo = [], {"luon_bo": 0, "bi_mat": 0, "gitignore": 0}, []   # 29/11i: + env_lo
    for s, i in ents:
        r = rel(s); parts = r.split("/")
        if any(x in ALWAYS_SKIP for x in parts[:-1]) or parts[-1] in SKIP_FILES:
            bo["luon_bo"] += 1; continue
        if SECRET_RE.match(parts[-1]) and not SECRET_OK.search(parts[-1]):
            bo["bi_mat"] += 1
            k = dem_env(z.read(i)) if i.file_size <= ENV_MAX else 0   # 29/11i: chi DEM, khong giu noi dung
            if k:
                env_lo.append({"file": r, "so_bien": k})
            continue
        if rules is not None and ign(r, rules)[0]:
            bo["gitignore"] += 1; continue
        out.append((s, z.read(i)))
    return out, {"thu_muc_goc": root, "bo_qua": bo, "co_gitignore": rules is not None, "env_lo": env_lo}


def dong_goi(entries):
    """ZIP xac dinh (sap xep, ngay co dinh) -> cung noi dung = cung sha256."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        for path, b in sorted(entries):
            zi = zipfile.ZipInfo(path, ZDATE); zi.compress_type = zipfile.ZIP_DEFLATED; zi.external_attr = 0o644 << 16
            z.writestr(zi, b)
    return buf.getvalue()


def chuan_bi(data):
    """-> {goc, goc_sha, quet, quet_sha, so_file_goc, so_file_quet, byte_goc, byte_quet, thu_muc_goc, bo_qua}. Loi -> ValueError."""
    ents, info = chuan_hoa(data)
    if not ents:
        raise ValueError("ZIP không còn file nào sau khi bỏ .git / node_modules / .env / theo .gitignore")
    quet = [(p, b) for p, b in ents if scan_keep(p, len(b))]
    if not quet:
        raise ValueError("Không có file mã nguồn nào để quét (đã bỏ ảnh, file nhị phân, file dữ liệu > 2 MB)")
    goc_map = dict(ents)
    assert all(goc_map.get(p) == b for p, b in quet), "ZIP quet phai la tap con cua ban goc"
    g, q = dong_goi(ents), dong_goi(quet)
    return {"goc": g, "goc_sha": _sha(g), "quet": q, "quet_sha": _sha(q), "so_file_goc": len(ents), "so_file_quet": len(quet),
            "byte_goc": sum(len(b) for _, b in ents), "byte_quet": sum(len(b) for _, b in quet), **info}


def _w(path, data):
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def luu(p):
    """Ghi ban goc + chi muc theo sha ZIP quet. Goi SAU khi ZIP quet da duoc nhan (stash_zip ok)."""
    (STORE / "idx").mkdir(mode=0o700, parents=True, exist_ok=True)
    import shutil  # noqa: PLC0415
    if shutil.disk_usage(STORE).free < len(p["goc"]) + 2 * 1024 ** 3:
        raise OSError("không đủ chỗ trống để lưu bản gốc")
    dst = STORE / f"{p['goc_sha']}.zip"
    if not dst.exists():
        _w(dst, p["goc"])
    idx = STORE / "idx" / f"{p['quet_sha']}.json"
    old = json.loads(idx.read_text()) if idx.exists() else {}
    _w(idx, json.dumps({**old, "goc_sha": p["goc_sha"], "so_file_goc": p["so_file_goc"], "byte_goc": p["byte_goc"],
                        "so_file_quet": p["so_file_quet"], "thu_muc_goc": p["thu_muc_goc"], "bo_qua": p["bo_qua"],
                        "env_lo": env_hop_le(p.get("env_lo")),   # 29/11i
                        "luu_luc": old.get("luu_luc") or time.time(), "gui_lai_luc": time.time(), "version": VERSION}).encode())
    return {"goc_sha": p["goc_sha"], "so_file_goc": p["so_file_goc"], "so_file_quet": p["so_file_quet"], "byte_goc": p["byte_goc"],
            "env_lo": env_hop_le(p.get("env_lo"))}   # 29/11i


def _scan_sha_of_version(version_id):
    import orchestration as orch  # noqa: PLC0415
    with orch.db() as conn:
        r = conn.execute("SELECT su.sha256, pv.project_id, pv.version FROM public.project_versions pv JOIN public.worker_jobs j ON j.id = pv.job_id "
                         "JOIN public.source_uploads su ON su.id = j.upload_id WHERE pv.id = %s", (version_id,)).fetchone()
    return r


def thong_tin_version(version_id):
    """-> {co: bool, ly_do?, so_file, byte, luu_luc, het_han_luc?|giu: ly do}  (chi doc)."""
    r = _scan_sha_of_version(version_id)
    if not r or not r["sha256"]:
        return {"co": False, "ly_do": "Version này không phải lượt tải ZIP / thư mục (hoặc chưa có bản ghi tải lên)."}
    idx = STORE / "idx" / f"{r['sha256']}.json"
    if not idx.exists():
        return {"co": False, "ly_do": "Version này quét trước khi có kho mã nguồn (29/11) hoặc bản gốc đã được dọn - quét lại bản này trên Dashboard."}
    m = json.loads(idx.read_text())
    if not (STORE / f"{m['goc_sha']}.zip").exists():
        return {"co": False, "ly_do": "Bản gốc đã được dọn (quá 7 ngày, không thuộc diện giữ) - quét lại bản này trên Dashboard."}
    return {"co": True, "so_file": m.get("so_file_goc"), "byte": m.get("byte_goc"), "so_file_quet": m.get("so_file_quet"),
            "luu_luc": m.get("luu_luc"), "da_dua_len": bool(m.get("da_dua_len")), "goc_sha": m["goc_sha"],
            "env_lo": m.get("env_lo") or []}   # 29/11i


def ma_cua_version(version_id):
    """-> bytes ban goc, hoac None."""
    t = thong_tin_version(version_id)
    if not t["co"]:
        return None
    return (STORE / f"{t['goc_sha']}.zip").read_bytes()


def danh_dau_da_dua_len(version_id):
    r = _scan_sha_of_version(version_id)
    idx = STORE / "idx" / f"{(r or {}).get('sha256')}.json"
    if r and idx.exists():
        m = json.loads(idx.read_text()); m["da_dua_len"] = True; m["dua_len_luc"] = time.time()
        _w(idx, json.dumps(m).encode())


def don(now=None, db=None):
    """Chinh sach giu (Orchestrator goi moi gio). -> {giu, xoa_idx, xoa_goc, byte_con}."""
    now = now or time.time()
    if not (STORE / "idx").is_dir():
        return {"giu": 0, "xoa_idx": 0, "xoa_goc": 0}
    import orchestration as orch  # noqa: PLC0415
    db = db or orch.db
    with db() as conn:
        rows = conn.execute(
            "SELECT su.sha256, pv.id AS version_id, pv.project_id, pv.version, "
            "       (pv.version = max(pv.version) OVER (PARTITION BY pv.project_id)) AS moi_nhat, "
            "       upper(coalesce(r.report->>'security_gate', '')) AS gate, "
            "       (SELECT sr.decision FROM public.scan_reviews sr WHERE (sr.target_type = 'version' AND sr.target_id = pv.id) "
            "          OR (sr.target_type = 'pipeline_run' AND sr.target_id = j.pipeline_run_id) ORDER BY sr.id DESC LIMIT 1) AS duyet "
            "FROM public.project_versions pv JOIN public.worker_jobs j ON j.id = pv.job_id "
            "JOIN public.source_uploads su ON su.id = j.upload_id "
            "LEFT JOIN public.pipeline_runs r ON r.id = j.pipeline_run_id WHERE su.sha256 IS NOT NULL").fetchall()
    giu_sha = set()
    for r in rows:
        if r["moi_nhat"] or r["gate"] in ("PASS", "INFO") or r["duyet"] == "approved":
            giu_sha.add(r["sha256"])
    idxs = []
    for f in (STORE / "idx").glob("*.json"):
        try:
            m = json.loads(f.read_text())
        except ValueError:
            continue
        keep = f.stem in giu_sha or m.get("da_dua_len") or now - float(m.get("gui_lai_luc") or m.get("luu_luc") or 0) < KEEP_DAYS * 86400
        idxs.append((f, m, bool(keep)))
    xoa_idx = 0
    for f, m, keep in idxs:
        if not keep:
            f.unlink(missing_ok=True); xoa_idx += 1
    con = [(f, m) for f, m, keep in idxs if keep]
    # tran tong: vuot MAX_GB -> bo dan ban CHI giu vi con trong 7 ngay (khong dong vao ban moi nhat / PASS / da dua len), cu nhat truoc
    def tong():
        return sum(p.stat().st_size for p in STORE.glob("*.zip"))
    if tong() > MAX_GB * 1024 ** 3:
        mem = sorted([(f, m) for f, m in con if not (f.stem in giu_sha or m.get("da_dua_len"))], key=lambda x: float(x[1].get("gui_lai_luc") or 0))
        for f, m in mem:
            if tong() <= MAX_GB * 1024 ** 3:
                break
            f.unlink(missing_ok=True); xoa_idx += 1; con.remove((f, m))
            if not any(mm.get("goc_sha") == m.get("goc_sha") for _, mm in con):
                (STORE / f"{m['goc_sha']}.zip").unlink(missing_ok=True)
    can = {m.get("goc_sha") for _, m in con}
    xoa_goc = 0
    for z in STORE.glob("*.zip"):
        if z.stem not in can and now - z.stat().st_mtime > 600:       # ban goc khong con chi muc nao (de 10 phut cho ban vua ghi)
            z.unlink(missing_ok=True); xoa_goc += 1
    for t in STORE.glob(".*.tmp"):
        if now - t.stat().st_mtime > 3600:
            t.unlink(missing_ok=True)
    return {"giu": len(con), "xoa_idx": xoa_idx, "xoa_goc": xoa_goc, "byte_con": tong()}
