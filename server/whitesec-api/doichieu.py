"""28/11o: doi chieu ma nguon dua len GitLab CI voi BAN DA QUET tren Dashboard (A + B) - chan ngay o buoc Kiem tra.

Van de: quet v1 tren Dashboard xong, luc "Dua len / Cap nhat ma" dev chon thu muc khac (v1.1 chua quet, hoac ma nguon
la) ma buoc Kiem tra khong bao (truoc day chi so SHA-256 ca file ZIP - gan nhu khong bao gio trung, khong chan).

Cach lam (khong luu ma nguon - chi luu BANG BAM tung file, dung chinh sach "khong giu ma nguon" cua Dashboard):
  1. Luc gui quet ZIP (scan_requests.stash_zip): luu bang bam {duong dan: [sha256 (CRLF->LF), byte]} + .gitignore
     vao <WHITESEC_ONBOARD_DIR>/doichieu/<sha256 ZIP>.json. Luot quet cu: lay tu source_uploads.content / ZIP tam neu con.
  2. Luc Kiem tra / Tao repo / Cap nhat ma: so ma se day len voi bang bam cua version da quet, CHI trong pham vi quet
     (cung bo loc voi luc quet: bo anh / nhi phan / thu muc build / file khong phai ma > 2 MB):
        khop          giong het                                     -> cho day
        chi_tai_lieu  chi khac .md / .txt / LICENSE ...            -> cho day, liet ke
        chua_quet     them / sua / xoa file ma hoac cau hinh       -> CHAN, goi y "Quet ban nay truoc"
        nguon_la      ty le file trung < 30 % (hoac khac ten du an va < 60 %)  -> CHAN
        chua_co_bang_bam / chua_co_luot_quet                         -> CHAN, goi y quet
     va Gate SAU DUYET cua luot quet do phai la PASS / INFO (REVIEW / BLOCK / FAIL / UNKNOWN -> CHAN, do ton pipeline).
"""
import hashlib
import io
import json
import os
import sys
import time
import zipfile
from pathlib import Path, PurePosixPath

VERSION = "doichieu-1"
OB = None                                   # module onboard (init)
# Bo loc LUC QUET cua Dashboard (frontend folderzip.js filterItems) - pham vi so sanh
SCAN_SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "venv", ".venv", "env", "__pycache__", ".mypy_cache", ".pytest_cache",
                  ".tox", ".idea", ".vscode", "dist", "build", ".next", ".nuxt", ".gradle", "coverage", "bower_components"}
SOURCE_EXT = {"py", "java", "js", "jsx", "mjs", "cjs", "ts", "tsx", "php"}
SCAN_SKIP_EXT = set("png jpg jpeg gif bmp ico webp tif tiff psd ai heic avif mp4 mov avi mkv webm flv wmv mp3 wav ogg flac m4a "
                    "aac woff woff2 ttf otf eot zip rar 7z tar gz tgz bz2 xz zst jar war ear apk aar exe dll so dylib bin o a lib "
                    "class pyc pyo whl egg pdf doc docx xls xlsx ppt pptx odt sqlite sqlite3 db mdb pt pth onnx h5 safetensors "
                    "ckpt npy npz pkl iso dmg img".split())
MAX_SCAN_FILE = 2_000_000
DOC_EXT = {"md", "markdown", "txt", "rst", "adoc"}
DOC_NAMES = {"LICENSE", "LICENCE", "NOTICE", "AUTHORS", "CHANGELOG", "CONTRIBUTORS"}
GENERATED = {".gitlab-ci.yml", "deploy.sh", "AIWS_ONBOARD.md"}       # Dashboard sinh / thay khi day len
NGUONG_LA, NGUONG_LA_KHAC_TEN = 0.30, 0.60
GATE_OK = ("PASS", "INFO")


def init(onboard_module):
    global OB
    OB = onboard_module


def _store():
    d = Path(OB.STATE_DIR) / "doichieu"
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    return d


def _h(b):
    return hashlib.sha256(b.replace(b"\r\n", b"\n")).hexdigest()


def _ext(path):
    n = path.rsplit("/", 1)[-1]
    return n.rsplit(".", 1)[-1].lower() if "." in n.lstrip(".") else ""


def trong_pham_vi(path, size):
    """File co nam trong pham vi QUET cua Dashboard (cung bo loc luc gui quet)."""
    parts = path.split("/")
    if any(p in SCAN_SKIP_DIRS or p in OB.ALWAYS_SKIP for p in parts[:-1]):
        return False
    name = parts[-1]
    if name in OB.SKIP_FILES or OB.is_secret(name) or path in GENERATED:
        return False
    e = _ext(path)
    if e in SCAN_SKIP_EXT:
        return False
    return e in SOURCE_EXT or size <= MAX_SCAN_FILE


def la_tai_lieu(path):
    n = path.rsplit("/", 1)[-1]
    return _ext(path) in DOC_EXT or n.split(".")[0].upper() in DOC_NAMES


# ------------------------------------------------------------------ bang bam ban quet
def bang_bam_tu_zip(data):
    """ZIP luc quet -> {files: {duong dan: [sha256, byte]}, gitignore}. Bo 1 thu muc goc chung (giong onboard.read_zip)."""
    z = zipfile.ZipFile(io.BytesIO(data))
    ents = []
    for i in z.infolist():
        if i.is_dir():
            continue
        p = PurePosixPath(i.filename.replace("\\", "/"))
        if p.is_absolute() or ".." in p.parts or not p.parts:
            continue
        ents.append((p, i))
    tops = {p.parts[0] for p, _ in ents}
    root = tops.pop() if len(tops) == 1 and all(len(p.parts) > 1 for p, _ in ents) else None
    files, gi = {}, None
    for p, i in ents:
        r = "/".join(p.parts[1:] if root else p.parts)
        b = z.read(i)
        files[r] = [_h(b), len(b)]
        if r == ".gitignore":
            gi = b.decode("utf-8", "replace")
    return {"v": 1, "files": files, "gitignore": gi, "goc": root, "luc": int(time.time())}


def luu_bang_bam(sha, data):
    m = bang_bam_tu_zip(data)
    m["sha256"] = sha
    p = _store() / f"{sha}.json"
    tmp = p.with_suffix(f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(m, separators=(",", ":")))
    os.replace(tmp, p)
    return m


def doc_bang_bam(sha, content=None):
    """File da luu -> source_uploads.content -> ZIP tam cua luot quet (~/whitesec-uploads) -> None."""
    if not sha:
        return None
    p = _store() / f"{sha}.json"
    if p.exists():
        try:
            return json.loads(p.read_text())
        except Exception:  # noqa: BLE001
            pass
    if content:
        return luu_bang_bam(sha, bytes(content))
    try:
        up = Path(os.environ.get("WHITESEC_UPLOAD_DIR", str(Path.home() / "whitesec-uploads"))) / f"{sha}.zip"
        if up.exists():
            return luu_bang_bam(sha, up.read_bytes())
    except Exception as e:  # noqa: BLE001
        print(f"[doichieu] doc ZIP tam {sha[:12]} loi: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
    return None


def cai_hook():
    """Boc scan_requests.stash_zip: moi lan gui quet ZIP -> luu bang bam (loi KHONG lam hong viec gui quet)."""
    try:
        import scan_requests as sr  # noqa: PLC0415
    except Exception as e:  # noqa: BLE001
        print(f"[doichieu] khong gan duoc hook gui quet: {e}", file=sys.stderr, flush=True)
        return False
    orig = getattr(sr, "stash_zip", None)
    if orig is None or getattr(orig, "_doichieu", False):
        return bool(orig)

    def stash_zip(sha, data, *a, **k):
        out = orig(sha, data, *a, **k)
        try:
            luu_bang_bam(sha, data)
        except Exception as e:  # noqa: BLE001
            print(f"[doichieu] luu bang bam {sha[:12]} loi: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
        return out
    stash_zip._doichieu = True
    sr.stash_zip = stash_zip
    return True


# ------------------------------------------------------------------ CSDL (thay duoc khi kiem thu)
VER_SQL = ("SELECT pv.id, pv.version, p.name AS du_an, j.status AS job_status, j.pipeline_run_id AS run_id, su.sha256, "
           "su.content FROM public.project_versions pv JOIN public.projects p ON p.id = pv.project_id "
           "JOIN public.worker_jobs j ON j.id = pv.job_id LEFT JOIN public.source_uploads su ON su.id = j.upload_id ")


def _db():
    import orchestration as orch  # noqa: PLC0415
    return orch.db()


def tim_version(version_id, name, db=None):
    """version_id co -> dung no; khong -> version moi nhat (tai ZIP) cua du an Dashboard cung slug voi ten GitLab."""
    db = db or _db
    with db() as conn:
        if version_id:
            r = conn.execute(VER_SQL + "WHERE pv.id = %s", (int(version_id),)).fetchone()
            return dict(r) if r else None
        want = OB.slug(name)
        rows = conn.execute(VER_SQL + "WHERE j.upload_id IS NOT NULL ORDER BY pv.id DESC LIMIT 500").fetchall()
        for r in rows:
            if OB.slug(r["du_an"]) == want:
                return dict(r)
    return None


def gate_cua(run_id):
    """Gate SAU DUYET (giong CI deploy-staging / nut Duyet): promote.gate_now. Loi -> UNKNOWN."""
    try:
        import promote  # noqa: PLC0415
        eff, _ = promote.gate_now(run_id, promote.load_report(run_id))
        return str(eff or "UNKNOWN").upper(), None
    except Exception as e:  # noqa: BLE001
        return "UNKNOWN", f"{type(e).__name__}: {str(e)[:200]}"


# ------------------------------------------------------------------ so sanh
def so_sanh(files, man):
    """files: {duong dan: bytes} se day len (da loc). man: bang bam ban quet. -> dict ket qua (chua xet Gate)."""
    push = {p: (_h(b), len(b)) for p, b in files.items() if trong_pham_vi(p, len(b))}
    rules = OB.gitignore_rules(files[".gitignore"].decode("utf-8", "replace")) if ".gitignore" in files else None
    scan = {}
    for p, (h, n) in (man.get("files") or {}).items():
        if not trong_pham_vi(p, n):
            continue
        if p not in push and rules is not None and OB.gitignored(p, rules)[0]:
            continue                       # luc quet co, nhung du an .gitignore no (khong vao repo) -> khong tinh
        scan[p] = h
    them = sorted(p for p in push if p not in scan)
    xoa = sorted(p for p in scan if p not in push)
    sua = sorted(p for p in push if p in scan and push[p][0] != scan[p])
    hop = len(set(push) | set(scan)) or 1
    ty_le = round(len(set(push) & set(scan)) / hop, 3)
    lech = them + sua + xoa
    tai_lieu = [p for p in lech if la_tai_lieu(p)]
    ma = [p for p in lech if not la_tai_lieu(p)]
    return {"them": them, "sua": sua, "xoa": xoa, "tai_lieu": tai_lieu, "ma_lech": ma, "ty_le_trung": ty_le,
            "so_file_so_sanh": len(push), "so_file_ban_quet": len(scan),
            "so_ngoai_pham_vi": len(files) - len(push)}


def doi_chieu(files, name, version_id=None, db=None, gate_fn=None):
    """-> {muc, duoc_dua_len, ly_do_chan[], ...}. KHONG nem loi (loi -> chan kem ly do)."""
    gate_fn = gate_fn or gate_cua
    out = {"version": VERSION, "version_id": version_id, "duoc_dua_len": False, "ly_do_chan": []}
    try:
        v = tim_version(version_id, name, db)
    except Exception as e:  # noqa: BLE001
        out.update(muc="loi", ly_do_chan=[f"Không đọc được lượt quét trên Dashboard: {type(e).__name__}: {str(e)[:200]}"])
        return out
    if not v:
        out.update(muc="chua_co_luot_quet", ly_do_chan=[
            f"Chưa có lượt quét nào trên Dashboard cho dự án \"{name}\". Quét mã nguồn trên Dashboard trước (hoặc bấm \"Quét bản này\"), "
            "duyệt cảnh báo nếu cần, rồi mở lượt quét đó và bấm Đưa lên."])
        return out
    out.update(version_id=v["id"], ban=v["version"], du_an=v["du_an"], run_id=v.get("run_id"), ten_khac=OB.slug(v["du_an"]) != OB.slug(name))
    man = doc_bang_bam(v.get("sha256"), v.get("content"))
    if not man:
        out.update(muc="chua_co_bang_bam", ly_do_chan=[
            f"Lượt quét {v['du_an']} v{v['version']} được gửi trước khi Dashboard lưu bảng băm từng file (bản 28/11o) và ZIP lúc quét đã xóa, "
            "nên không đối chiếu được. Bấm \"Quét bản này\" để quét đúng mã sắp đưa lên."])
        return out
    s = so_sanh(files, man)
    out.update(s)
    if s["ty_le_trung"] < NGUONG_LA or (out["ten_khac"] and s["ty_le_trung"] < NGUONG_LA_KHAC_TEN):
        out["muc"] = "nguon_la"
        out["ly_do_chan"].append(f"Mã nguồn đã chọn KHÔNG giống bản đã quét {v['du_an']} v{v['version']}: chỉ {round(s['ty_le_trung'] * 100)}% "
                                 f"file trùng{' và khác tên dự án' if out['ten_khac'] else ''}. Kiểm tra lại thư mục, hoặc quét mã nguồn này như một dự án riêng.")
    elif s["ma_lech"]:
        out["muc"] = "chua_quet"
        out["ly_do_chan"].append(f"Có {len(s['ma_lech'])} file mã / cấu hình khác bản đã quét {v['du_an']} v{v['version']} "
                                 f"(+{len([p for p in s['them'] if p in s['ma_lech']])} thêm · ~{len([p for p in s['sua'] if p in s['ma_lech']])} sửa · "
                                 f"−{len([p for p in s['xoa'] if p in s['ma_lech']])} xóa) chưa được quét. Bấm \"Quét bản này\", chờ quét xong "
                                 "(duyệt cảnh báo nếu có) rồi mở lượt quét mới và bấm Đưa lên.")
    else:
        out["muc"] = "chi_tai_lieu" if s["tai_lieu"] else "khop"
    if not v.get("run_id"):
        g, err = "CHUA_XONG", None
    else:
        g, err = gate_fn(v["run_id"])
    out.update(gate=g, gate_ok=g in GATE_OK)
    if g == "CHUA_XONG":
        out["ly_do_chan"].append(f"Lượt quét {v['du_an']} v{v['version']} chưa xong (job {v.get('job_status') or '?'}) - chờ có kết quả Gate.")
    elif g not in GATE_OK:
        hint = {"REVIEW": "duyệt các cảnh báo còn lại trên Dashboard (báo nhầm / xác nhận) cho tới khi Gate sau duyệt là PASS",
                "BLOCK": "sửa lỗ hổng trong mã, quét lại, rồi đưa bản mới lên",
                "FAIL": "lượt quét lỗi - quét lại"}.get(g, f"không đọc được Gate sau duyệt{f' ({err})' if err else ''} - thử lại")
        out["ly_do_chan"].append(f"Gate sau duyệt của {v['du_an']} v{v['version']} là {g}: {hint}. Đưa lên lúc này pipeline sẽ chặn ở deploy-staging (tốn thời gian vô ích).")
    out["duoc_dua_len"] = out["muc"] in ("khop", "chi_tai_lieu") and out["gate_ok"]
    for k in ("them", "sua", "xoa", "tai_lieu", "ma_lech"):
        if k in out:
            out[f"so_{k}"] = len(out[k])
            out[k] = out[k][:300]
    return out
