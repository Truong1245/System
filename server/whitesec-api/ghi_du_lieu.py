"""Cac thao tac GHI database - CHI Scan Job Orchestrator chay (tai khoan whitesec_app), nhan qua phieu yeu cau
cua Backend API (spool.py). Noi dung ghi GIONG HET truoc day Backend tu ghi (dung lai dung cac ham cu):
  upload        : source_uploads (chi SHA-256 + ten / kich thuoc / so file, KHONG ma nguon), projects, worker_jobs,
                  project_versions  - tra ve dong job nhu GET /api/scan-requests
  review        : scan_reviews          verification : finding_verifications
  project / job / scan : API admin (POST /api/projects, /api/jobs, /api/scans)
Backend da kiem tra dau vao (pydantic); o day kiem lai kieu / do dai vi phieu den tu tien trinh khac.
"""
import re
import sys
import uuid
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import orchestration as orch  # noqa: E402
import fingerprint as fpr  # noqa: E402  27/11: ke thua xac minh
import scan_requests as sr  # noqa: E402
from spool import UPLOAD_DIR, WriteError  # noqa: E402

SHA64, SHA40 = re.compile(r"^[0-9a-f]{64}$"), re.compile(r"^[0-9a-f]{40}$")
REVIEW_COLS = "id, target_type, target_id, compare_to_id, decision, gate, note, reviewer, created_at"
VERIF_COLS = "id, finding_key, run_ref, tool, file_path, line, vuln_class, rule_id, decision, note, verifier, created_at"


def clean(row: dict) -> dict:
    return {k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in (row or {}).items()}


def _s(p, k, n, req=True, pat=None):
    v = p.get(k)
    if v is None and not req:
        return None
    if not isinstance(v, str) or not (0 < len(v) <= n) or (pat and not re.fullmatch(pat, v)):
        raise WriteError(422, f"Truong {k} khong hop le")
    return v


def _i(p, k, req=True, lo=1):
    v = p.get(k)
    if v is None and not req:
        return None
    if not isinstance(v, int) or isinstance(v, bool) or v < lo:
        raise WriteError(422, f"Truong {k} khong hop le")
    return v


def _key(p):
    try:
        return uuid.UUID(_s(p, "request_key", 36))
    except ValueError:
        raise WriteError(422, "request_key khong hop le")


# ------------------------------------------------------------------ dashboard: gui ma nguon (ZIP)
def upload(p):
    sha = _s(p, "sha256", 64, pat=SHA64.pattern)
    fname, size, files = _s(p, "filename", 120), _i(p, "size_bytes"), _i(p, "file_count", lo=0)
    root, ip, user_id = _s(p, "root_folder", 120, req=False), _s(p, "requested_ip", 64), _i(p, "user_id", req=False)
    project_name, key = _s(p, "project_name", 200), _key(p)
    z = UPLOAD_DIR / f"{sha}.zip"
    if not z.is_file() or z.stat().st_size != size:      # Job Receiver kiem SHA-256 day du khi nhan job
        raise WriteError(409, "ZIP tam tren Server khong con / khong khop kich thuoc - gui lai")
    with orch.db("whitesec-orchestrator") as conn:
        row = conn.execute(
            "INSERT INTO public.source_uploads (sha256, filename, size_bytes, file_count, content, uploaded_by) "
            "VALUES (%s,%s,%s,%s,NULL,%s) ON CONFLICT (sha256) DO NOTHING RETURNING id",
            (sha, fname, size, files, user_id)).fetchone()
        upload_id = row["id"] if row else conn.execute("SELECT id FROM public.source_uploads WHERE sha256=%s",
                                                       (sha,)).fetchone()["id"]
        project, created = sr.named_project(conn, project_name)
        job, new = orch.create_job(conn, key, project["id"], "security_scan", "upload", None,
                                   sr._with_intake({"requested_via": "dashboard", "filename": fname,
                                                    "requested_ip": ip, "root_folder": root}),
                                   "upload", upload_id, user_id)
        if new:
            version = sr.add_version(conn, project["id"], job["id"], sha, root, files)
        else:                                            # phieu lap lai (cung request_key) -> khong cap version moi
            version = conn.execute("SELECT version FROM public.project_versions WHERE job_id=%s",
                                   (job["id"],)).fetchone()["version"]
        out = sr._job_out(conn, job["id"])
    return {"request": sr._clean(out), "version": version, "project_id": project["id"],
            "project_name": project["name"], "project_created": created, "job_id": job["id"]}


# ------------------------------------------------------------------ dashboard: duyet / xac minh
def review(p):
    tt = _s(p, "target_type", 20, pat=r"version|pipeline_run")
    tid, cmp_id = _i(p, "target_id"), _i(p, "compare_to_id", req=False)
    decision = _s(p, "decision", 20, pat=r"approved|changes_requested|rejected")
    note, reviewer, ip = _s(p, "note", 1000, req=False), _s(p, "reviewer", 120), _s(p, "reviewer_ip", 64, req=False)
    if decision != "approved" and not note:
        raise WriteError(422, "Can sua / Tu choi phai ghi ly do")
    with orch.db("whitesec-orchestrator") as conn:
        if tt == "version":
            row = conn.execute("SELECT r.report->>'security_gate' AS gate FROM public.project_versions pv "
                               "JOIN public.worker_jobs j ON j.id = pv.job_id "
                               "LEFT JOIN public.pipeline_runs r ON r.id = j.pipeline_run_id WHERE pv.id = %s",
                               (tid,)).fetchone()
        else:
            row = conn.execute("SELECT report->>'security_gate' AS gate FROM public.pipeline_runs WHERE id = %s",
                               (tid,)).fetchone()
        if row is None:
            raise WriteError(404, "Khong tim thay version / luot quet")
        out = conn.execute(f"INSERT INTO public.scan_reviews (target_type, target_id, compare_to_id, decision, gate, "
                           f"note, reviewer, reviewer_ip) VALUES (%s,%s,%s,%s,%s,%s,%s,%s) RETURNING {REVIEW_COLS}",
                           (tt, tid, cmp_id, decision, row["gate"], note, reviewer, ip)).fetchone()
    res = clean(out)
    try:                                       # 29/11b: duyet -> chap nhan rui ro theo tung canh bao (sau khi da ghi duyet)
        import chap_nhan_rui_ro as _cnr
        res.update(_cnr.sau_review(sys.modules[__name__], dict(out)))
    except Exception as e:  # noqa: BLE001
        res["chap_nhan_loi"] = f"{type(e).__name__}: {str(e)[:200]}"
    return res


def verification(p):
    key = _s(p, "finding_key", 200, pat=r"[^\x00-\x1f\x7f]{1,200}")   # 28/11d: ma CodeBERT CI co "/", "@", "(" ...
    decision = _s(p, "decision", 20, pat=r"confirmed|false_positive|needs_info")
    note = _s(p, "note", 1000, req=False)
    if decision != "confirmed" and not note:
        raise WriteError(422, "False Positive / Can them thong tin phai ghi ly do")
    line = p.get("line")
    if line is not None and (not isinstance(line, int) or isinstance(line, bool)):
        raise WriteError(422, "Truong line khong hop le")
    vals = (key, _s(p, "run_ref", 60, req=False), _s(p, "tool", 20, req=False), _s(p, "file_path", 500, req=False),
            line, _s(p, "vuln_class", 60, req=False), _s(p, "rule_id", 200, req=False), decision, note,
            _s(p, "verifier", 120), _s(p, "verifier_ip", 64, req=False))
    with orch.db("whitesec-orchestrator") as conn:
        out = conn.execute(f"INSERT INTO public.finding_verifications (finding_key, run_ref, tool, file_path, line, "
                           f"vuln_class, rule_id, decision, note, verifier, verifier_ip) "
                           f"VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING {VERIF_COLS}", vals).fetchone()
        sup = _suppress(conn, key, decision, note, vals[9], out["id"])   # 27/11: ghi nho theo dau van tay
    res = clean(out)
    res["suppression_id"] = sup
    return res


DEC_SUP = ("false_positive", "needs_info", "confirmed", "accepted_risk")   # 29/11b: + accepted_risk


def _suppress(conn, key, decision, note, verifier, vid, review_id=None):   # 28/11a: ghi ca needs_info  # 29/11b: + review_id
    """27/11: ghi them 1 dong finding_suppressions (dau van tay) - loi o day KHONG lam mat ban ghi xac minh."""
    m = re.fullmatch(r"F(\d+)", key or "")
    if decision in DEC_SUP and not m and str(key or "").startswith("CI"):
        return _suppress_ci(conn, key, decision, note, verifier, vid, review_id)   # 28/11d: luot CI
    if decision not in DEC_SUP or not m:
        return None
    try:
        with conn.transaction():   # savepoint
            f = conn.execute(fpr.FIND_SQL + "WHERE f.id = %s", (int(m.group(1)),)).fetchone()
            if not f:
                return None
            idx = fpr.index_snippets(conn.execute(fpr.SNIP_SQL, ([f["run_id"]],)).fetchall())
            strict, loose, unit = fpr.compute(f, idx)
            r = conn.execute(
                "INSERT INTO public.finding_suppressions (project_id, tool, vuln_class, file_path, unit_name, rule_id, "
                "fp_strict, fp_loose, decision, note, verifier, verification_id, source_finding_id, source_run_id, review_id) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
                (f["project_id"], f["tool"], fpr.canon(f["vuln_class"]) or None, f["file_path"], (unit or None) and unit[:500],
                 f["rule_id"] if f["tool"] == "semgrep" else None, strict, loose, decision, note, verifier, vid,
                 f["id"], f["run_id"], review_id)).fetchone()
            return r["id"]
    except Exception:  # noqa: BLE001
        return None


def _suppress_ci(conn, key, decision, note, verifier, vid, review_id=None):
    """28/11d: xac minh tren luot CI (ma CI<run>::...) -> 1 dong finding_suppressions; dau van tay tinh tu report (ke_thua_ci).
    Loi o day KHONG lam mat ban ghi xac minh (savepoint)."""
    try:
        import ke_thua_ci as kci
        with conn.transaction():
            row = kci.suppress_row(conn, key)
            if not row:
                return None
            r = conn.execute(
                "INSERT INTO public.finding_suppressions (project_id, tool, vuln_class, file_path, unit_name, rule_id, "
                "fp_strict, fp_loose, decision, note, verifier, verification_id, source_finding_id, source_run_id, review_id) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
                (row["project_id"], row["tool"], row["vuln_class"], row["file_path"], row["unit_name"], row["rule_id"],
                 row["fp_strict"], row["fp_loose"], decision, note, verifier, vid, None, row["run_id"], review_id)).fetchone()
            return r["id"]
    except Exception:  # noqa: BLE001
        return None

def suppression_revoke(p):
    pid = _i(p, "project_id")
    fp = _s(p, "fp_strict", 64, pat=r"[0-9a-f]{64}")
    by = _s(p, "by", 120)
    with orch.db("whitesec-orchestrator") as conn:
        n = conn.execute("UPDATE public.finding_suppressions SET revoked_at = now(), revoked_by = %s "
                         "WHERE project_id = %s AND fp_strict = %s AND revoked_at IS NULL", (by, pid, fp)).rowcount
    return {"revoked": n}


def suppression_backfill(p):
    """Nap dau van tay cho cac xac minh co tu truoc (moi canh bao: ket qua moi nhat). Chay lai duoc."""
    done = skipped = 0
    with orch.db("whitesec-orchestrator") as conn:
        rows = conn.execute("SELECT DISTINCT ON (finding_key) id, finding_key, decision, note, verifier "
                            "FROM public.finding_verifications ORDER BY finding_key, id DESC").fetchall()
        have = {r["verification_id"] for r in conn.execute(
            "SELECT verification_id FROM public.finding_suppressions WHERE verification_id IS NOT NULL").fetchall()}
        for v in rows:
            if v["id"] in have:
                skipped += 1
                continue
            if _suppress(conn, v["finding_key"], v["decision"], v["note"], v["verifier"], v["id"]):
                done += 1
            else:
                skipped += 1
    return {"backfilled": done, "skipped": skipped}


# ------------------------------------------------------------------ API admin (can admin token o Backend)
def _project(conn, p):
    name = _s(p, "name", 200, pat=r"[A-Za-z0-9._-]+")
    url = _s(p, "repository_url", 500, pat=r"https://.{4,}")
    try:
        return orch.create_project(conn, name, url)
    except orch.Conflict as e:
        raise WriteError(409, str(e))


def _job(conn, p, project_id):
    jt = _s(p, "job_type", 40, pat=r"infrastructure_readiness|security_scan")
    branch = _s(p, "branch", 200, pat=r"[A-Za-z0-9._/-]+")
    commit = _s(p, "requested_commit", 40, pat=SHA40.pattern)
    cfg = p.get("config") or {}
    if not isinstance(cfg, dict):
        raise WriteError(422, "Truong config khong hop le")
    try:
        return orch.create_job(conn, _key(p), project_id, jt, branch, commit, {k: v for k, v in cfg.items() if k != "intake"})
    except orch.NotFound as e:
        raise WriteError(404, str(e))
    except orch.Conflict as e:
        raise WriteError(409, str(e))


def project(p):
    with orch.db("whitesec-orchestrator") as conn:
        row, created = _project(conn, p)
    return {"project": clean(row), "created": created}


def job(p):
    with orch.db("whitesec-orchestrator") as conn:
        row, created = _job(conn, p, _i(p, "project_id"))
    return {"job": clean(row), "created": created}


def scan(p):
    with orch.db("whitesec-orchestrator") as conn:
        prj, pc = _project(conn, p)
        row, created = _job(conn, p, prj["id"])
    return {"project": clean(prj), "project_created": pc, "job": clean(row), "created": created}


def suppression_rebuild(p):
    """27/11 v2: tinh lai dau van tay (bo thu muc goc). Dong khac -> them dong moi + revoked dong cu (khong xoa)."""
    moved = same = missing = 0
    with orch.db("whitesec-orchestrator") as conn:
        rows = conn.execute("SELECT * FROM public.finding_suppressions WHERE revoked_at IS NULL AND source_finding_id IS NOT NULL").fetchall()
        for r in rows:
            f = conn.execute(fpr.FIND_SQL + "WHERE f.id = %s", (r["source_finding_id"],)).fetchone()
            if not f:
                missing += 1
                continue
            idx = fpr.index_snippets(conn.execute(fpr.SNIP_SQL, ([f["run_id"]],)).fetchall())
            strict, loose, _ = fpr.compute(f, idx)
            if strict == r["fp_strict"].strip() and loose == r["fp_loose"].strip():
                same += 1
                continue
            conn.execute(
                "INSERT INTO public.finding_suppressions (project_id, tool, vuln_class, file_path, unit_name, rule_id, fp_strict, "
                "fp_loose, decision, note, verifier, verification_id, source_finding_id, source_run_id, created_at) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                (r["project_id"], r["tool"], r["vuln_class"], r["file_path"], r["unit_name"], r["rule_id"], strict, loose,
                 r["decision"], r["note"], r["verifier"], r["verification_id"], r["source_finding_id"], r["source_run_id"], r["created_at"]))
            conn.execute("UPDATE public.finding_suppressions SET revoked_at = now(), revoked_by = 'rebuild-2711' WHERE id = %s", (r["id"],))
            moved += 1
    return {"rebuilt": moved, "unchanged": same, "missing_finding": missing}


def chap_nhan_backfill(p):   # 29/11b
    import chap_nhan_rui_ro as _cnr
    return _cnr.backfill(sys.modules[__name__], p)


HANDLERS = {"chap_nhan_backfill": chap_nhan_backfill, "upload": upload, "review": review, "verification": verification,   # 29/11b
            "suppression_revoke": suppression_revoke, "suppression_backfill": suppression_backfill,
            "suppression_rebuild": suppression_rebuild,
            "project": project, "job": job, "scan": scan}
