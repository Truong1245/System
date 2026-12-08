"""28/11p: loc NGAY KHI GUI QUET ma nguon len Dashboard - may chu kiem lai (khong tin trinh duyet).

Cung bo luat + thuat toan voi worker (whitesec_worker.py triage_source / _triage_reason) va trinh duyet (lib/triage.js):
  - Bo luat: triage-policy.json (BAN SAO dung file tren may Pipeline: whitesec-infra/security-config/triage/triage-policy.json),
    dat o <whitesec-api>/triage-policy.json hoac WHITESEC_TRIAGE_POLICY. Phat cho trinh duyet: GET /api/onboard/triage-policy.
  - Ngon ngu duoc quet: EXT_LANG cua security-config/semgrep/tools/scan_repo.py (Python, Java, JavaScript, PHP).
Khi nhan ZIP (boc scan_requests.stash_zip, truoc khi ghi ZIP / tao job):
  - sau khi loc KHONG con file ma ngon ngu duoc quet -> 422, KHONG vao hang doi (khong chiem worker).
  - con lai: ghi tom tat phan loai <WHITESEC_ONBOARD_DIR>/triage/<sha256>.triage.json.
"""
import fnmatch
import hashlib
import io
import json
import os
import sys
import time
import zipfile
from pathlib import Path, PurePosixPath

VERSION = "triage-upload-2"   # 28/11q: hieu triage-2 (loai bo/nhe, khong_ap_trong_thu_muc)
OB = None
EXT_LANG = {".py": "Python", ".java": "Java", ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript", ".php": "PHP"}
UNSUPPORTED = {".ts": "TypeScript", ".tsx": "TypeScript", ".mts": "TypeScript", ".cts": "TypeScript", ".vue": "Vue", ".svelte": "Svelte",
               ".kt": "Kotlin", ".go": "Go", ".rb": "Ruby", ".cs": "C#", ".phtml": "PHP template", ".c": "C", ".cpp": "C++", ".rs": "Rust"}
MANIFESTS = {"package.json", "requirements.txt", "pyproject.toml", "setup.py", "pipfile", "pom.xml", "build.gradle", "build.gradle.kts",
             "composer.json", "go.mod", "cargo.toml", "gemfile", "manage.py"}
_cache = {"key": None, "val": (None, None)}


def init(onboard_module):
    global OB
    OB = onboard_module


def policy_path():
    return Path(os.environ.get("WHITESEC_TRIAGE_POLICY") or (Path(__file__).resolve().parent / "triage-policy.json"))


def load_policy():
    """-> (policy dict | None, sha256 | None). Doc lai khi file doi (mtime)."""
    p = policy_path()
    try:
        st = p.stat()
    except OSError:
        return None, None
    key = (str(p), st.st_mtime_ns, st.st_size)
    if _cache["key"] != key:
        raw = p.read_bytes()
        _cache.update(key=key, val=(json.loads(raw), hashlib.sha256(raw).hexdigest()))
    return _cache["val"]


def policy_out():
    pol, sha = load_policy()
    return {"version": (pol or {}).get("version"), "sha256": sha, "policy": pol, "nguon": str(policy_path()),
            "ngon_ngu_quet": sorted(set(EXT_LANG.values())), "module": VERSION}


def _reason(rel, size, read, rules, max_check):
    """= whitesec_worker._triage_reason, doc noi dung qua read() (ZIP trong bo nho thay vi file tren dia)."""
    parts = rel.split("/")
    dirs, name, low = parts[:-1], parts[-1], parts[-1].lower()
    for r in rules:
        k = r.get("kind")
        if k == "dir" and any(d in r["patterns"] for d in dirs):
            return r["id"], r["reason"]
        if k == "glob" and any(fnmatch.fnmatch(low, g.lower()) for g in r["patterns"]):
            return r["id"], r["reason"]
        if k == "test" and (any(d in r.get("dirs", []) for d in dirs) or any(fnmatch.fnmatch(name, g) for g in r.get("globs", []))):
            return r["id"], r["reason"]
    for r in rules:
        k = r.get("kind")
        if k in ("generated", "minified") and any(d in r.get("khong_ap_trong_thu_muc", ()) for d in dirs):
            continue                       # 28/11q: luat theo noi dung khong ap trong thu muc ma chinh
        if k == "generated" and size:
            head = read()[:1500].decode("utf-8", "replace").lower()
            head = "\n".join(head.splitlines()[:6])
            if any(m in head for m in r["patterns"]):
                return r["id"], r["reason"]
        if k == "minified" and PurePosixPath(name).suffix.lower() in r["extensions"] and r["min_bytes"] <= size <= max_check:
            data = read()
            lines = data.count(b"\n") + 1
            if len(data) / lines > r["max_avg_line"]:
                return r["id"], r["reason"]
    return None


def phan_loai_zip(data, pol=None):
    pol = pol if pol is not None else load_policy()[0]
    rules = [r for r in (pol or {}).get("rules", []) if r.get("enabled")]
    max_check = int((pol or {}).get("max_minified_check_bytes", 2_000_000))
    z = zipfile.ZipFile(io.BytesIO(data))
    loai = {r["id"]: r.get("loai", "bo") for r in rules}       # 28/11q: bo = bo han; nhe = Semgrep + do mau, khong CodeBERT
    out = {"giu": 0, "bo": 0, "nhe": 0, "theo_luat": {}, "bo_ds": [], "ngon_ngu": {}, "chua_ho_tro": {}, "ma_byte": 0, "ma_bo_byte": 0,
           "ma_ho_tro": 0, "co_khai_bao": False}
    for i in z.infolist():
        if i.is_dir():
            continue
        rel = i.filename.replace("\\", "/").strip("/")
        parts = rel.split("/")
        name = parts[-1]
        ext = PurePosixPath(name).suffix.lower()
        if name.lower() in MANIFESTS and len(parts) <= 3:
            out["co_khai_bao"] = True
        is_code = ext in EXT_LANG or ext in UNSUPPORTED
        if is_code:
            out["ma_byte"] += i.file_size
        memo = {}

        def read(i=i, memo=memo):
            if "b" not in memo:
                memo["b"] = z.read(i)
            return memo["b"]
        hit = _reason(rel, i.file_size, read, rules, max_check) if rules else None
        if hit:
            lo = loai.get(hit[0], "bo")
            out["nhe" if lo == "nhe" else "bo"] += 1
            out["theo_luat"][hit[0]] = out["theo_luat"].get(hit[0], 0) + 1
            if len(out["bo_ds"]) < 500:
                out["bo_ds"].append({"file": rel, "rule": hit[0], "reason": hit[1], "loai": lo})
            if is_code:
                out["ma_bo_byte"] += i.file_size
        else:
            out["giu"] += 1
            if ext in EXT_LANG:
                out["ma_ho_tro"] += 1
                out["ngon_ngu"][EXT_LANG[ext]] = out["ngon_ngu"].get(EXT_LANG[ext], 0) + 1
            elif ext in UNSUPPORTED:
                out["chua_ho_tro"][UNSUPPORTED[ext]] = out["chua_ho_tro"].get(UNSUPPORTED[ext], 0) + 1
    out["ty_le_bo"] = round(out["ma_bo_byte"] / out["ma_byte"], 4) if out["ma_byte"] else 0
    out["so_chua_ho_tro"] = sum(out["chua_ho_tro"].values())
    out.update(policy=(pol or {}).get("version"), luc=int(time.time()))
    return out


def _http(status, detail):
    from fastapi import HTTPException  # noqa: PLC0415
    return HTTPException(status_code=status, detail=detail)


def cai_hook():
    """Boc scan_requests.stash_zip (lop NGOAI CUNG): phan loai truoc khi ghi ZIP / tao job."""
    try:
        import scan_requests as sr  # noqa: PLC0415
    except Exception as e:  # noqa: BLE001
        print(f"[triage] khong gan duoc hook gui quet: {e}", file=sys.stderr, flush=True)
        return False
    orig = getattr(sr, "stash_zip", None)
    if orig is None or getattr(orig, "_triage", False):
        return bool(orig)

    def stash_zip(sha, data, *a, **k):
        try:
            t = phan_loai_zip(data)
        except zipfile.BadZipFile:
            t = None                                    # check_zip da bao loi truoc do; de luong cu xu ly
        except Exception as e:  # noqa: BLE001
            print(f"[triage] phan loai {sha[:12]} loi (bo qua, khong chan): {type(e).__name__}: {e}", file=sys.stderr, flush=True)
            t = None
        if t is not None and t["ma_ho_tro"] == 0:
            uns = ", ".join(f"{k2} {v}" for k2, v in t["chua_ho_tro"].items())
            raise _http(422, "Không có file mã nguồn nào thuộc ngôn ngữ được quét (Python, Java, JavaScript, PHP) sau khi lọc"
                             f"{(' theo ' + str(t.get('policy'))) if t.get('policy') else ''}"
                             f"{f' - chỉ có {uns} (chưa hỗ trợ)' if uns else ''}. Không đưa vào hàng đợi quét.")
        out = orig(sha, data, *a, **k)
        if t is not None and OB is not None:
            try:
                d = Path(OB.STATE_DIR) / "triage"
                d.mkdir(mode=0o700, parents=True, exist_ok=True)
                (d / f"{sha}.triage.json").write_text(json.dumps(t, ensure_ascii=False, separators=(",", ":")))
            except Exception as e:  # noqa: BLE001
                print(f"[triage] ghi tom tat {sha[:12]} loi: {e}", file=sys.stderr, flush=True)
        return out
    stash_zip._triage = True
    stash_zip._doichieu = getattr(orig, "_doichieu", False)     # giu dau hieu hook 28/11o cho /api/onboard/doichieu/check
    sr.stash_zip = stash_zip
    return True
