"""28/11q (buoc 4 + 5): "File bi loc can xac nhan" - mot loai canh bao di qua Gate sau duyet.

Worker 28/11q ghi report.triage.quet_nhe: cac file bi loc nhung van "quet nhe" (Semgrep + do mau nguy hiem, khong CodeBERT),
kem sha256 noi dung, kind cua luat, mau nguy hiem tim thay. Tu do, voi moi luot quet:
  - Can xac nhan (1 muc / file): file bi loc theo NOI DUNG (generated / minified - de gia dang nhat) HOAC co mau nguy hiem.
    File bi loc theo ten / thu muc (thu vien, *.min.js) ma khong co mau nguy hiem: chi dem, khong can xac nhan.
  - Ty le file quet nhe > 30 % so file duoc quet: 1 muc cho ca luot.
  - Ma muc = "LOC:" + sha256 noi dung (48 ky tu) -> ket luan duyet KE THUA sang moi luot / version sau khi noi dung KHONG doi
    (doi 1 byte -> ma moi -> phai xac nhan lai). Ket luan ghi bang API xac minh co san (POST /api/verifications):
        false_positive = "Hop le (thu vien / file sinh)"  -> muc xong
        confirmed      = "Dang ngo that"                  -> Gate sau duyet toi thieu BLOCK
        needs_info / chua co                              -> Gate sau duyet toi thieu REVIEW
Goi tu ke_thua_3.gate_after_review (va boi va_ke_thua_loc_file.py) -> Dashboard, CI (p5-report / deploy-staging /
Double-Check production) va nut Duyet deu thay cung mot Gate.
"""
import hashlib
import json
import sys

VERSION = "loc-file-1"
TY_LE_REVIEW = 0.30
CONTENT_KINDS = ("generated", "minified")


def _db():
    import orchestration as orch  # noqa: PLC0415
    return orch.db()


def key_of(sha):
    return "LOC:" + str(sha)[:48]


def muc_cua_luot(run_id, db=None):
    """-> {ap_dung, items[], tong_quet_nhe, ...} hoac None neu luot khong co du lieu quet nhe (luot cu / luot CI)."""
    db = db or _db
    with db() as conn:
        row = conn.execute("SELECT report FROM public.pipeline_runs WHERE id = %s", (run_id,)).fetchone()
        if not row:
            return None
        rep = row["report"]
        rep = json.loads(rep) if isinstance(rep, (str, bytes)) else (rep or {})
        tri = rep.get("triage") if isinstance(rep.get("triage"), dict) else {}
        nhe = tri.get("quet_nhe") if isinstance(tri.get("quet_nhe"), dict) else None
        if not nhe:
            return None
        items = []
        for f in nhe.get("files") or []:
            if not isinstance(f, dict) or not f.get("sha256"):
                continue
            mau = f.get("mau") or []
            if f.get("kind") in CONTENT_KINDS or mau:
                items.append({"key": key_of(f["sha256"]), "file": f.get("file"), "rule": f.get("rule"), "kind": f.get("kind"),
                              "mau": mau, "sha256": f["sha256"], "ly_do": "có mẫu nguy hiểm: " + ", ".join(mau) if mau
                              else "bị lọc theo nội dung (file sinh tự động / minified) - dễ giả dạng nhất"})
        kept, n_nhe = int(tri.get("files_kept") or 0), int(nhe.get("so_file") or 0)
        ty_le = round(n_nhe / (kept + n_nhe), 4) if kept + n_nhe else 0
        if ty_le > TY_LE_REVIEW:
            items.append({"key": f"LOCTL:{run_id}", "file": None, "rule": "ty-le-quet-nhe", "kind": "ty_le", "mau": [], "sha256": None,
                          "ly_do": f"{round(ty_le * 100)}% file được quét chỉ quét nhẹ (> {int(TY_LE_REVIEW * 100)}%) - xem lại bộ lọc có bỏ nhầm mã viết tay không"})
        keys = [it["key"] for it in items]
        dec = {}
        if keys:
            for v in conn.execute("SELECT DISTINCT ON (finding_key) finding_key, decision, verifier, created_at FROM public.finding_verifications "
                                  "WHERE finding_key = ANY(%s) ORDER BY finding_key, id DESC", (keys,)).fetchall():
                dec[v["finding_key"]] = v
    for it in items:
        v = dec.get(it["key"])
        it["ket_luan"] = v["decision"] if v else None
        it["nguoi_duyet"] = v["verifier"] if v else None
        it["trang_thai"] = {"false_positive": "hop_le", "accepted_risk": "hop_le", "confirmed": "dang_ngo_that"}.get(it["ket_luan"], "cho_xac_nhan")   # 29/11b
    c = {s: sum(1 for it in items if it["trang_thai"] == s) for s in ("cho_xac_nhan", "hop_le", "dang_ngo_that")}
    return {"version": VERSION, "policy": tri.get("policy"), "tong_quet_nhe": n_nhe, "files_kept": kept, "ty_le_quet_nhe": ty_le,
            "so_dang_ngo": int(nhe.get("so_dang_ngo") or 0), "so_vuot_gioi_han": int(nhe.get("so_vuot_gioi_han") or 0),
            "items": items, **c}


def ap_dung(res, run_id, gmax, show_run, db=None):
    """Gan res['loc_file'] va nang Gate sau duyet: co 'dang_ngo_that' -> >= BLOCK; con 'cho_xac_nhan' -> >= REVIEW."""
    try:
        lf = muc_cua_luot(run_id, db)
    except Exception as e:  # noqa: BLE001 - khong lam hong gate-after-review
        print(f"[loc_file] run {run_id}: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
        res["loc_file"] = {"version": VERSION, "loi": f"{type(e).__name__}: {str(e)[:200]}"}
        return res
    if lf is None:
        return res
    nang = "BLOCK" if lf["dang_ngo_that"] else "REVIEW" if lf["cho_xac_nhan"] else None
    lf["nang_gate"] = nang
    if nang:
        before = res.get("decision")
        res["decision_raw"] = gmax(res.get("decision_raw") or before, nang)
        res["decision"] = show_run(res["decision_raw"])
        lf["gate_truoc_loc_file"] = before
    res["loc_file"] = lf
    return res
