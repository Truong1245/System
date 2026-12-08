"""28/11a: ke thua DA TRANG THAI (false_positive | needs_info | confirmed) + Gate sau duyet ban 2 (INFO khong chan).
Dac ta: gate/BRIEF_CHUAN_HOA_KE_THUA_VA_INFO_2811.md

Router nay duoc gan TRUOC cac router cu trong main.py nen GHI DE 2 duong dan (chi doc, :8000 va :8001):
  GET /api/suppressions/matches?run_ids=..        nhu cu + decision_type, age_versions, current_version
  GET /api/runs/{run_id}/gate-after-review         version 'gate-sau-duyet-2'
Khong ghi gi vao DB. Gate goc 5x5 (report.gate) giu nguyen.
28/11c: luot CI (khong co dong public.findings) -> canh bao lay tu report, xac minh theo ma CI<run>::... cua dashboard."""
import json
import re
import sys
from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, HTTPException, Query

sys.path.insert(0, str(Path(__file__).resolve().parent))
import orchestration as orch  # noqa: E402
import fingerprint as fpr  # noqa: E402
import ke_thua_ci as kci  # noqa: E402  28/11d: ke thua giua cac luot CI

router = APIRouter()
VERSION = "gate-sau-duyet-2"
DECISIONS = ("false_positive", "needs_info", "confirmed", "accepted_risk")   # 29/11b: + accepted_risk (duyet -> PASS)
RANK = {"PASS": 0, "INFO": 1, "REVIEW": 2, "BLOCK": 3}
BLOCKING = ("REVIEW", "BLOCK")


def _iso(v):
    return v.isoformat() if isinstance(v, datetime) else v


def norm_gate(d):
    d = str(d or "PASS").upper()
    if d == "FAIL":
        return "BLOCK"
    return d if d in RANK else "PASS"


def gmax(*ds):
    ds = [norm_gate(d) for d in ds if d]
    return max(ds, key=RANK.get) if ds else "PASS"


def show_run(d):
    """Quyet dinh cap luot de HIEN THI: INFO khong chan -> PASS."""
    d = norm_gate(d)
    return "PASS" if d in ("PASS", "INFO") else d


# ---------------------------------------------------------------- ke thua (matches)
VER_SQL = ("SELECT r.id AS run_id, pv.version FROM public.pipeline_runs r "
           "LEFT JOIN public.worker_jobs j ON j.pipeline_run_id = r.id "
           "LEFT JOIN public.project_versions pv ON pv.job_id = j.id WHERE r.id = ANY(%s)")


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def match_runs(conn, ids):
    """{ 'F<id>': {kind, decision, decision_type, note, verifier, created_at, source_run_id, source_version,
                   current_version, age_versions, fp_strict, project_id, suppression_id} }  (strict = ke thua, loose = can xac minh lai)"""
    out = {}
    finds = conn.execute(fpr.FIND_SQL + "WHERE r.id = ANY(%s)", (ids,)).fetchall()
    have = {f["run_id"] for f in finds}
    for rid in ids:          # 28/11d: luot CI (khong co dong findings) -> ke thua theo dau van tay tinh tu report
        if rid not in have:
            out.update(kci.ci_matches(conn, rid))
    if not finds:
        return out
    projects = sorted({f["project_id"] for f in finds})
    sups = conn.execute(
        "SELECT s.id, s.project_id, s.fp_strict, s.fp_loose, s.decision, s.note, s.verifier, s.created_at, "
        "s.source_run_id, pv.version AS source_version, sr.created_at AS source_created FROM public.finding_suppressions s "   # 29/11p: ke thua mot chieu
        "LEFT JOIN public.pipeline_runs sr ON sr.id = s.source_run_id "
        "LEFT JOIN public.worker_jobs j ON j.pipeline_run_id = s.source_run_id "
        "LEFT JOIN public.project_versions pv ON pv.job_id = j.id "
        "WHERE s.revoked_at IS NULL AND s.project_id = ANY(%s) ORDER BY s.id DESC", (projects,)).fetchall()
    if not sups:
        return out
    cur_ver = {r["run_id"]: r["version"] for r in conn.execute(VER_SQL, (ids,)).fetchall()}
    idx = fpr.index_snippets(conn.execute(fpr.SNIP_SQL, (ids,)).fetchall())
    # 29/11p: ke thua mot chieu: moi dau van tay giu DANH SACH ket luan (moi nhat truoc); luot X chi nhan ket luan tu luot
    #   TRUOC hoac cung luc X (v2 -> v3, v4...; KHONG nguoc ve v1). Ket luan dat tren chinh luot X = xac minh truc tiep.
    run_created = {r["id"]: r["created_at"] for r in conn.execute(
        "SELECT id, created_at FROM public.pipeline_runs WHERE id = ANY(%s)", (ids,)).fetchall()}
    strict, loose = {}, {}
    for s in sups:   # moi nhat truoc
        if s["decision"] not in DECISIONS:
            continue
        strict.setdefault((s["project_id"], s["fp_strict"].strip()), []).append(s)
        loose.setdefault((s["project_id"], s["fp_loose"].strip()), []).append(s)

    def _hop_le_2911p(s, run_id):
        if s["source_run_id"] == run_id:
            return False
        rc, sc = run_created.get(run_id), s["source_created"]
        if rc is not None and sc is not None:
            return sc <= rc
        return s["source_run_id"] is None or run_id is None or s["source_run_id"] < run_id   # thieu gio -> so id (tang dan)

    def _chon_2911p(lst, run_id):
        return next((x for x in (lst or []) if _hop_le_2911p(x, run_id)), None)

    for f in finds:
        fs, fl, _ = fpr.compute(f, idx)
        s, kind = _chon_2911p(strict.get((f["project_id"], fs)), f["run_id"]), "strict"
        if s is None:
            s, kind = _chon_2911p(loose.get((f["project_id"], fl)), f["run_id"]), "loose"
        if s is None:
            continue
        cv, sv = _int(cur_ver.get(f["run_id"])), _int(s["source_version"])
        out[f"F{f['id']}"] = {
            "kind": kind, "decision": s["decision"], "decision_type": s["decision"], "note": s["note"],
            "verifier": s["verifier"], "created_at": _iso(s["created_at"]), "source_run_id": s["source_run_id"],
            "source_version": s["source_version"], "current_version": cur_ver.get(f["run_id"]),
            "age_versions": (cv - sv + 1) if cv is not None and sv is not None and cv >= sv else None,
            "fp_strict": s["fp_strict"].strip(), "project_id": s["project_id"], "suppression_id": s["id"]}
    return out


@router.get("/api/suppressions/matches")
def suppression_matches(run_ids: str = Query(..., pattern=r"^\d{1,12}(,\d{1,12}){0,39}$")):
    ids = sorted({int(x) for x in run_ids.split(",")})
    with orch.db() as conn:
        return {"matches": match_runs(conn, ids), "version": "ke-thua-3"}


# ---------------------------------------------------------------- Gate sau duyet ban 2
def cell_state(states, base):
    """states: list trang thai cua cac canh bao trong o (None = chua duyet). -> (state, effective)"""
    base = norm_gate(base)
    if "confirmed" in states:
        return "confirmed", "BLOCK"
    if "needs_info" in states:
        return "needs_info", gmax(base, "REVIEW")       # khong bao gio ha 1 o BLOCK
    if states and all(s == "false_positive" for s in states):
        return "false_positive", "PASS"
    if states and all(s in ("false_positive", "accepted_risk") for s in states):   # 29/11b: chap nhan rui ro
        return ("accepted_risk", "INFO") if base != "BLOCK" else ("partial", base)   # BLOCK khong bao gio duoc chap nhan
    if "false_positive" in states or "accepted_risk" in states:
        return "partial", base
    if base == "INFO":
        return "info", "INFO"                           # INFO: khong chan, tu dong cho qua
    return None, base


def evaluate(units, findings, state_of, inherited_ids=frozenset(), run_before=None):
    """units: report.gate.units ; findings: [{id, file_path, line_start, vuln_class}] ; state_of(fid) -> None|false_positive|needs_info|confirmed.
    -> payload gate-after-review (khong gom version/run_id)."""
    canon = fpr.canon
    by_file = {}
    for u in units or []:
        if isinstance(u, dict) and u.get("id") is not None:
            by_file.setdefault(u.get("file"), []).append(u)
    groups, unmatched = {}, 0      # (unit_id, cls) -> [state]
    counts = {"false_positive": 0, "confirmed": 0, "needs_info": 0, "accepted_risk": 0, "inherited": 0, "unmatched": 0,   # 29/11b
              "info": 0, "active": 0, "suppressed": 0}
    for f in findings:
        st = state_of(f["id"])
        if st in counts:
            counts[st] += 1
        if f["id"] in inherited_ids:
            counts["inherited"] += 1
        counts["suppressed" if st == "false_positive" else "active"] += 1
        line = f.get("line_start")
        cands = [u for u in by_file.get(f.get("file_path"), [])
                 if line is not None and (u.get("start") or 0) <= line <= (u.get("end") or 10 ** 9)]
        if not cands:
            unmatched += 1
            continue
        u = min(cands, key=lambda x: (x.get("end") or 0) - (x.get("start") or 0))
        groups.setdefault((u["id"], canon(f.get("vuln_class"))), []).append(st)
    counts["unmatched"] = unmatched
    out_units, pending, raw = {}, 0, "PASS"
    for flist in by_file.values():
        for u in flist:
            before = norm_gate(u.get("decision"))
            base_cells = {}
            if isinstance(u.get("cells"), list) and u["cells"]:
                for c in u["cells"]:
                    if isinstance(c, dict) and c.get("class"):
                        k = canon(c["class"])
                        base_cells[k] = gmax(base_cells.get(k), c.get("decision"))
            for (uid, cls) in groups:                 # lop co canh bao nhung khong co o (luot cu) -> lay muc ca ham
                if uid == u["id"] and cls not in base_cells:
                    base_cells[cls] = before
            if not base_cells:
                base_cells = {"": before}
            cells, effs, waiting = {}, [], False
            for cls, base in base_cells.items():
                st, eff = cell_state(groups.get((u["id"], cls), []), base)
                if cls:
                    cells[cls] = st
                if st == "info":
                    counts["info"] += 1
                effs.append(eff)
                if eff == "REVIEW" and st in (None, "needs_info", "partial"):
                    waiting = True
            after = gmax(*effs)
            if after == "REVIEW" and waiting:
                pending += 1
            raw = gmax(raw, after)
            out_units[str(u["id"])] = {"decision": after, "decision_before_review": before, "cells": cells}
    before_run = show_run(run_before if run_before else max((v["decision_before_review"] for v in out_units.values()),
                                                           key=RANK.get, default="PASS"))
    decision = show_run(raw)
    return {"decision": decision, "decision_raw": raw, "decision_before_review": before_run,
            "changed": decision != before_run or any(v["decision"] != v["decision_before_review"] for v in out_units.values()),
            "pending_review": pending, "info_count": counts["info"], "gate_pass": decision == "PASS",
            "staging_ready": decision == "PASS", "counts": counts, "units": out_units}


# 28/11c: LUOT CI (GitLab, P5 chi ghi pipeline_runs.report, KHONG co dong public.findings). Dashboard dat ma canh bao
#   theo report: Semgrep  "CI<run>::S<i>"  (i = vi tri trong tools[semgrep].normalized_findings)
#                CodeBERT "CI<run>::AI::<unit id>::<lop>"   (lop CodeBERT ma Semgrep khong bao trong ham do)
#   -> dung lai DUNG danh sach do (giong whitesec.js ciFindings) de Gate sau duyet tinh theo xac minh tren Dashboard.
def ci_findings(rep, run_id):
    rep = rep or {}
    units = [u for u in ((rep.get("gate") or {}).get("units") or []) if isinstance(u, dict)]
    canon = fpr.canon
    sem = next((t for t in (rep.get("tools") or []) if isinstance(t, dict) and t.get("tool_name") == "semgrep"), {}) or {}
    out, sem_cls = [], {id(u): {canon(c) for c in (u.get("sast_classes") or [])} for u in units}

    def unit_of(f):
        c = [u for u in units if u.get("file") == f.get("file") and (u.get("start") or 0) <= (f.get("line") or 0) <= (u.get("end") or 0)]
        return min(c, key=lambda u: (u.get("end") or 0) - (u.get("start") or 0)) if c else None
    for i, f in enumerate(sem.get("normalized_findings") or []):
        if not isinstance(f, dict):
            continue
        groups = [canon(c) for c in (f.get("classes") or []) if c]
        u = unit_of(f)
        if u is not None:
            sem_cls[id(u)].update(groups)
        out.append({"id": f"CI{run_id}::S{i}", "file_path": f.get("file"), "line_start": f.get("line"),
                    "vuln_class": groups[0] if groups else None})
    for u in units:
        have = sem_cls.get(id(u), set())
        cls = [c for c in dict.fromkeys(canon(x) for x in (u.get("codebert_classes") or []) if x) if c not in have]
        if not cls and u.get("vuln_class") and canon(u["vuln_class"]) not in have:
            cls = [canon(u["vuln_class"])]
        for c in cls:
            out.append({"id": f"CI{run_id}::AI::{u.get('id')}::{c}", "file_path": u.get("file"), "line_start": u.get("start"),
                        "vuln_class": c})
    return out


# ---- 28/11q: file bi loc can xac nhan (loc_file.py) ----
try:
    import loc_file as _lf  # noqa: E402
except Exception as _e:  # noqa: BLE001
    _lf = None
    print(f"[ke_thua_3] khong nap loc_file: {_e}", file=sys.stderr, flush=True)


def _loc_file_2811q(res, run_id):
    if _lf is None or not isinstance(res, dict):
        return res
    try:
        return _lf.ap_dung(res, run_id, gmax, show_run)
    except Exception as e:  # noqa: BLE001 - khong lam hong gate-after-review
        print(f"[ke_thua_3] loc_file run {run_id}: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
        return res


# ---- 29/11g: duyet ca luot (Duyet -> PASS la ket luan cuoi cua luot) ----
_RV_SQL = ("SELECT r.id, r.decision, r.gate, r.reviewer FROM public.scan_reviews r "
           "WHERE (r.target_type = 'pipeline_run' AND r.target_id = %s) OR (r.target_type <> 'pipeline_run' AND r.target_id IN "
           "(SELECT pv.id FROM public.project_versions pv JOIN public.worker_jobs j ON j.id = pv.job_id WHERE j.pipeline_run_id = %s)) "
           "ORDER BY r.id DESC LIMIT 1")


def _duyet_moi_nhat_2911g(run_id):
    with orch.db() as conn:
        return conn.execute(_RV_SQL, (run_id, run_id)).fetchone()


def _duyet_ca_luot_2911g(res, run_id, lay=None):
    if not isinstance(res, dict) or norm_gate(res.get("decision_raw") or res.get("decision")) != "REVIEW":
        return res
    try:
        rv = (lay or _duyet_moi_nhat_2911g)(run_id)
    except Exception as e:  # noqa: BLE001 - khong lam hong gate-after-review
        print(f"[ke_thua_3] duyet ca luot run {run_id}: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
        return res
    if not rv or rv["decision"] != "approved" or str(rv["gate"] or "").upper() != "REVIEW":
        return res
    units = res.get("units") or {}
    n = 0
    for u in units.values():
        if norm_gate(u.get("decision")) != "REVIEW":
            continue
        u["decision"] = "INFO"
        u["duyet_ca_luot"] = True
        cells = u.get("cells") or {}
        for k, v in list(cells.items()):
            if v in (None, "needs_info", "partial"):
                cells[k] = "accepted_risk"
        n += 1
    lf = res.get("loc_file") or {}
    raw = gmax("PASS", *[u.get("decision") for u in units.values()])
    if lf.get("nang_gate") == "BLOCK":
        raw = gmax(raw, "BLOCK")
    if norm_gate(raw) == "REVIEW":       # con REVIEW tu nguon khac -> giu nguyen
        return res
    res["decision_raw"] = raw
    res["decision"] = show_run(raw)
    res["pending_review"] = 0
    res["info_count"] = int(res.get("info_count") or 0) + n
    res["gate_pass"] = res["staging_ready"] = res["decision"] == "PASS"
    res["changed"] = True
    res["duyet_ca_luot"] = {"review_id": rv["id"], "nguoi_duyet": rv.get("reviewer"), "so_ham": n}
    return res


# ---- 29/11j: duyet di theo ma ham (ke thua chap nhan rui ro giua cac luot cung du an) ----
import hashlib as _hl_2911j  # noqa: E402

_DUYET_SQL_2911j = (
    "WITH last AS (SELECT DISTINCT ON (target_type, target_id) id, target_type, target_id, decision, gate "
    "FROM public.scan_reviews ORDER BY target_type, target_id, id DESC) "
    "SELECT l.id AS review_id, pr.id AS run_id FROM last l "
    "LEFT JOIN public.project_versions pv ON l.target_type <> 'pipeline_run' AND pv.id = l.target_id "
    "LEFT JOIN public.worker_jobs j ON j.id = pv.job_id "
    "JOIN public.pipeline_runs pr ON pr.id = CASE WHEN l.target_type = 'pipeline_run' THEN l.target_id ELSE j.pipeline_run_id END "
    "WHERE l.decision = 'approved' AND upper(coalesce(l.gate, '')) = 'REVIEW' AND pr.project_id = %s AND pr.id <> %s "
    "AND pr.created_at <= %s ORDER BY pr.id DESC LIMIT 20")
_FP_CACHE_2911j = {}          # run_id -> {dau van tay: set(lop REVIEW)}  (report khong doi sau khi ghi)


def _units_2911j(rep):
    if isinstance(rep, (str, bytes)):
        rep = json.loads(rep)
    return [u for u in (((rep or {}).get("gate") or {}).get("units") or []) if isinstance(u, dict) and u.get("id") is not None]


def _fp_2911j(u):
    s = u.get("snippet")
    code = s.get("code") if isinstance(s, dict) else (u.get("code") if isinstance(u.get("code"), str) else "")
    n = fpr.norm(code or "")
    tail = ("C", n) if n else ("L", u.get("start"), u.get("end"))
    return _hl_2911j.sha256("\x1f".join(str(x) for x in (u.get("file") or "", u.get("function") or "") + tail).encode("utf-8")).hexdigest()


def _review_classes_2911j(u):
    cs = {fpr.canon(c.get("class")) for c in (u.get("cells") or []) if isinstance(c, dict) and norm_gate(c.get("decision")) == "REVIEW"}
    return cs or {""}


def _da_duyet_2911j(conn, run_id):
    """{dau van tay ham: set(lop)} cua cac ham REVIEW trong luot run_id (luot nay da duoc duyet -> chap nhan)."""
    if run_id not in _FP_CACHE_2911j:
        row = conn.execute("SELECT report FROM public.pipeline_runs WHERE id = %s", (run_id,)).fetchone()
        out = {}
        for u in _units_2911j(row["report"] if row else None):
            if norm_gate(u.get("decision")) == "REVIEW":
                out.setdefault(_fp_2911j(u), set()).update(_review_classes_2911j(u))
                f2 = _fp2_2911t(u)   # 29/11t
                if f2:
                    out.setdefault(f2, set()).update(_review_classes_2911j(u))
        _FP_CACHE_2911j[run_id] = out
        while len(_FP_CACHE_2911j) > 200:
            _FP_CACHE_2911j.pop(next(iter(_FP_CACHE_2911j)))
    return _FP_CACHE_2911j[run_id]


def _ke_thua_duyet_2911j(res, run_id):
    if not isinstance(res, dict) or norm_gate(res.get("decision_raw") or res.get("decision")) != "REVIEW":
        return res
    try:
        with orch.db() as conn:
            me = conn.execute("SELECT project_id, created_at, report FROM public.pipeline_runs WHERE id = %s", (run_id,)).fetchone()
            if not me or me["project_id"] is None:
                return res
            src = conn.execute(_DUYET_SQL_2911j.replace("pr.project_id = %s", "pr.project_id = ANY(%s)"),   # 29/11t: + du an goc
                               (_du_an_lien_quan_2911t(conn, me), run_id, me["created_at"])).fetchall()
            if not src:
                return res
            ok = {}                                   # dau van tay -> (lop, run, review)
            for s in reversed(src):                   # moi nhat ghi sau cung
                for fp, cls in _da_duyet_2911j(conn, s["run_id"]).items():
                    ok[fp] = (ok.get(fp, (set(),))[0] | cls, s["run_id"], s["review_id"])
            units = {str(u["id"]): u for u in _units_2911j(me["report"])}
    except Exception as e:  # noqa: BLE001 - khong lam hong gate-after-review
        print(f"[ke_thua_3] ke thua duyet run {run_id}: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
        return res
    n, nguon = 0, set()
    for uid, gu in (res.get("units") or {}).items():
        if norm_gate(gu.get("decision")) != "REVIEW" or uid not in units:
            continue
        hit = ok.get(_fp_2911j(units[uid])) or ok.get(_fp2_2911t(units[uid]) or "")   # 29/11t
        if not hit:
            continue
        cells = gu.get("cells") or {}
        mo = [k for k, v in cells.items() if v in (None, "needs_info", "partial")]
        if any(v == "confirmed" for v in cells.values()) or not set(mo or [""]) <= (hit[0] | {""}):
            continue                                  # co lop chua tung duoc duyet -> van hoi
        for k in mo:
            cells[k] = "accepted_risk"
        gu["decision"] = "INFO"
        gu["ke_thua_duyet"] = {"run_id": hit[1], "review_id": hit[2]}
        nguon.add(hit[1]); n += 1
    if not n:
        return res
    lf = res.get("loc_file") or {}
    raw = gmax("PASS", *[u.get("decision") for u in (res.get("units") or {}).values()])
    if lf.get("nang_gate") == "BLOCK":
        raw = gmax(raw, "BLOCK")
    elif lf.get("nang_gate") == "REVIEW":
        raw = gmax(raw, "REVIEW")
    res["decision_raw"] = raw
    res["decision"] = show_run(raw)
    res["pending_review"] = sum(1 for u in (res.get("units") or {}).values() if norm_gate(u.get("decision")) == "REVIEW")
    res["info_count"] = int(res.get("info_count") or 0) + n
    res["gate_pass"] = res["staging_ready"] = res["decision"] == "PASS"
    res["changed"] = True
    res["ke_thua_duyet"] = {"so_ham": n, "tu_luot": sorted(nguon)}
    return res


# ---- 30/11k: duyet ca luot tren Dashboard -> ham REVIEW cua luot CI (cung ma, kiem trong kho ma nguon) ----
_LK_SQL_30k = (
    "WITH last AS (SELECT DISTINCT ON (target_type, target_id) id, target_type, target_id, decision, gate "
    "FROM public.scan_reviews ORDER BY target_type, target_id, id DESC) "
    "SELECT l.id AS review_id, pr.id AS run_id, pv.id AS version_id FROM last l "
    "JOIN public.project_versions pv ON l.target_type <> 'pipeline_run' AND pv.id = l.target_id "
    "JOIN public.worker_jobs j ON j.id = pv.job_id JOIN public.pipeline_runs pr ON pr.id = j.pipeline_run_id "
    "WHERE l.decision = 'approved' AND upper(coalesce(l.gate, '')) = 'REVIEW' AND pr.project_id = ANY(%s) "
    "AND pr.created_at <= %s ORDER BY pr.id DESC LIMIT 10")


def _kho_files_30k(version_id):
    try:
        import io as _io
        import zipfile as _zf
        import kho_ma
        data = kho_ma.ma_cua_version(version_id)
        if not data:
            return None
        z = _zf.ZipFile(_io.BytesIO(data))
        return {i.filename: z for i in z.infolist() if not i.is_dir()}
    except Exception as e:  # noqa: BLE001
        print(f"[ke_thua_3] kho version {version_id}: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
        return None


def _match_file_30k(names, f):
    hit = [n for n in names if n == f or n.endswith("/" + f)]
    return min(hit, key=len) if hit else None


# ---- 30/11k2: ma CI de doi chieu ----
def _ma_ci_30k2(me, u, cache):
    rep = me["report"]
    if isinstance(rep, (str, bytes)):
        rep = json.loads(rep)
    ci = (rep or {}).get("ci") or {}
    path, commit, f = ci.get("project_path"), ci.get("commit"), u.get("file")
    if path and commit and f:
        k = (path, commit, f)
        if k not in cache:
            cache[k] = None
            try:
                import base64 as _b64
                import onboard as _ob
                r = _ob.gl("GET", f"/projects/{_ob.q(path)}/repository/files/{_ob.q(f)}?ref={commit}")
                cache[k] = _b64.b64decode(r.get("content") or "").decode("utf-8", "replace")
            except Exception as e:  # noqa: BLE001
                print(f"[ke_thua_3] lay ma GitLab {path}:{f}@{str(commit)[:8]}: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
        txt = cache[k]
        if txt:
            lines = txt.replace("\r\n", "\n").split("\n")
            return "\n".join(lines[int(u["start"]) - 1:int(u["end"])])
    s_ = u.get("snippet")
    return u.get("code") if isinstance(u.get("code"), str) else (s_.get("code") if isinstance(s_, dict) else "")


def _cung_ma_30k2(seg, code):
    """Ma ban da duyet (kho) == ma CI. Chap nhan ca ban ma CI da bi p4 cat dong (240 ky tu + ' …', 400 dong, 60000 ky tu)."""
    a, b = fpr.norm(seg), fpr.norm(code)
    if a and a == b:
        return True
    cut = "\n".join(ln if len(ln) <= 240 else ln[:240] + " …" for ln in seg.replace("\r\n", "\n").split("\n")[:400])[:60000]
    return bool(b) and fpr.norm(cut) == b


def _ke_thua_lien_ket_30k(res, run_id):
    if not isinstance(res, dict) or norm_gate(res.get("decision_raw") or res.get("decision")) != "REVIEW":
        return res
    try:
        with orch.db() as conn:
            me = conn.execute("SELECT project_id, created_at, report FROM public.pipeline_runs WHERE id = %s", (run_id,)).fetchone()
            if not me or me["project_id"] is None or not kci.is_ci_report(me["report"]):
                return res
            goc = globals().get("_du_an_lien_quan_2911t")         # 29/11t (neu co) + lien ket cua ke_thua_ci
            pids = list(dict.fromkeys([p for p in (goc(conn, me) if goc else []) if p != me["project_id"]]
                                      + kci.linked_projects(conn, me["report"], me["project_id"])))
            if not pids:
                return res
            src = conn.execute(_LK_SQL_30k, (pids, me["created_at"])).fetchall()
            approved = []
            for s in src:
                row = conn.execute("SELECT report FROM public.pipeline_runs WHERE id = %s", (s["run_id"],)).fetchone()
                approved.append((s, [u for u in _units_2911j(row["report"] if row else None) if norm_gate(u.get("decision")) == "REVIEW"]))
            units = {str(u["id"]): u for u in _units_2911j(me["report"])}
    except Exception as e:  # noqa: BLE001
        print(f"[ke_thua_3] ke thua lien ket run {run_id}: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
        return res
    if not approved:
        return res
    kho, n, nguon, gl_cache = {}, 0, set(), {}
    for uid, gu in (res.get("units") or {}).items():
        u = units.get(uid)
        if norm_gate(gu.get("decision")) != "REVIEW" or not u or not u.get("file"):
            continue
        code = _ma_ci_30k2(me, u, gl_cache)            # 30/11k2: ma that tai commit CI (GitLab) | ma trong report
        if not fpr.norm(code or ""):
            continue                                   # khong co ma de doi chieu -> khong ke thua
        cells = gu.get("cells") or {}
        mo = [k for k, v in cells.items() if v in (None, "needs_info", "partial")]
        if any(v == "confirmed" for v in cells.values()):
            continue
        for s, dus in approved:
            cand = [d for d in dus if d.get("start") == u.get("start") and d.get("end") == u.get("end")
                    and (d.get("file") == u["file"] or str(d.get("file") or "").endswith("/" + u["file"]))]
            if not cand:
                continue
            cls = set().union(*[_review_classes_2911j(d) for d in cand])
            if not set(mo or [""]) <= (cls | {""}):
                continue
            if s["version_id"] not in kho:
                kho[s["version_id"]] = _kho_files_30k(s["version_id"])
            files = kho[s["version_id"]]
            name = _match_file_30k(files, u["file"]) if files else None
            if not name:
                continue
            try:
                lines = files[name].read(name).decode("utf-8", "replace").split("\n")
            except Exception:  # noqa: BLE001
                continue
            seg = "\n".join(lines[int(u["start"]) - 1:int(u["end"])])
            if not _cung_ma_30k2(seg, code):
                continue                               # ma da doi so voi ban da duyet -> van hoi
            for k in mo:
                cells[k] = "accepted_risk"
            gu["decision"] = "INFO"
            gu["ke_thua_duyet"] = {"run_id": s["run_id"], "review_id": s["review_id"], "version_id": s["version_id"], "nguon": "dashboard"}
            nguon.add(s["run_id"]); n += 1
            break
    if not n:
        return res
    lf = res.get("loc_file") or {}
    raw = gmax("PASS", *[x.get("decision") for x in (res.get("units") or {}).values()])
    if lf.get("nang_gate") in ("BLOCK", "REVIEW"):
        raw = gmax(raw, lf["nang_gate"])
    res["decision_raw"] = raw
    res["decision"] = show_run(raw)
    res["pending_review"] = sum(1 for x in (res.get("units") or {}).values() if norm_gate(x.get("decision")) == "REVIEW")
    res["info_count"] = int(res.get("info_count") or 0) + n
    res["gate_pass"] = res["staging_ready"] = res["decision"] == "PASS"
    res["changed"] = True
    res["ke_thua_dashboard"] = {"so_ham": n, "tu_luot": sorted(nguon)}
    return res


@router.get("/api/runs/{run_id}/gate-after-review")
def gate_after_review(run_id: int):
    with orch.db() as conn:
        row = conn.execute("SELECT report FROM public.pipeline_runs WHERE id = %s", (run_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="run not found")
        rep = row["report"]
        if isinstance(rep, (str, bytes)):
            rep = json.loads(rep)
        rep = rep or {}
        g = rep.get("gate") or {}
        units = g.get("units") or []
        finds = [dict(f) for f in conn.execute(fpr.FIND_SQL + "WHERE r.id = ANY(%s)", ([run_id],)).fetchall()]
        keys = [f"F{f['id']}" for f in finds]
        direct = {}
        if keys:
            for v in conn.execute("SELECT DISTINCT ON (finding_key) finding_key, decision FROM public.finding_verifications "
                                  "WHERE finding_key = ANY(%s) ORDER BY finding_key, id DESC", (keys,)).fetchall():
                direct[v["finding_key"]] = v["decision"]
        inh = match_runs(conn, [run_id]) if finds else {}
        nguon = "findings"
        if not finds and isinstance(rep.get("ci"), dict):            # 28/11c: luot CI -> canh bao lay tu report
            finds, inh, nguon = ci_findings(rep, run_id), kci.ci_matches(conn, run_id, rep), "ci_report"   # 28/11d: + ke thua
            keys = [f["id"] for f in finds]
            if keys:
                for v in conn.execute("SELECT DISTINCT ON (finding_key) finding_key, decision FROM public.finding_verifications "
                                      "WHERE finding_key = ANY(%s) ORDER BY finding_key, id DESC", (keys,)).fetchall():
                    direct[v["finding_key"]] = v["decision"]
    inherited = {(int(k[1:]) if re.fullmatch(r"F\d+", k) else k)   # 28/11d: ma CI giu nguyen chuoi
                 for k, m in inh.items() if m["kind"] == "strict" and k not in direct}

    def state_of(fid):
        d = direct.get(fid if isinstance(fid, str) else f"F{fid}")
        if d in DECISIONS:
            return d
        m = inh.get(fid if isinstance(fid, str) else f"F{fid}")   # 28/11d
        return m["decision"] if m and m["kind"] == "strict" and m["decision"] in DECISIONS else None

    res = evaluate(units, finds, state_of, frozenset(inherited),
                   run_before=rep.get("security_gate") or g.get("decision"))
    res.update({"version": VERSION, "run_id": run_id, "nguon_canh_bao": nguon})
    res = _loc_file_2811q(res, run_id)        # 28/11q
    res = _duyet_ca_luot_2911g(res, run_id)   # 29/11g
    res = _ke_thua_duyet_2911j(res, run_id)   # 29/11j
    res = _ke_thua_lien_ket_30k(res, run_id)   # 30/11k
    return res


# ---- 29/11j: moc "da qua Gate" cho Pipeline 1 (chay tay -> chi quet phan ma doi so voi moc) ----
_BASE_SQL_2911j = ("SELECT id, report->'ci'->>'commit' AS commit, report->'ci'->>'ref' AS ref, report->'ci'->>'pipeline_iid' AS iid "
                   "FROM public.pipeline_runs WHERE report ? 'ci' AND report->'ci'->>'project_path' = %s "
                   "ORDER BY (report->'ci'->>'ref' = %s) DESC, id DESC LIMIT 30")


@router.get("/api/runs/ci-baseline")
@router.get("/api/ci-baseline")
def ci_baseline(project_path: str = Query(..., min_length=3, max_length=200, pattern=r"^[A-Za-z0-9_.\-/]+$"),
                ref: str = Query(default="", max_length=200)):
    with orch.db() as conn:
        rows = conn.execute(_BASE_SQL_2911j, (project_path, ref)).fetchall()
    for r in rows:
        if not re.fullmatch(r"[0-9a-f]{40}", r["commit"] or ""):
            continue
        try:
            g = gate_after_review(r["id"])
        except Exception:  # noqa: BLE001
            continue
        if g.get("decision") == "PASS":
            return {"commit": r["commit"], "run_id": r["id"], "ref": r["ref"], "pipeline_iid": r["iid"], "cung_nhanh": r["ref"] == ref,
                    "version": "ci-baseline-1"}
    return {"commit": None, "ly_do": "chua co luot CI nao qua Gate", "version": "ci-baseline-1"}


# ---- 29/11t: ke thua duyet tu du an Dashboard goc + dau van tay theo ten file (ZIP co / khong thu muc goc) ----
def _fp2_2911t(u):
    s = u.get("snippet")
    code = s.get("code") if isinstance(s, dict) else (u.get("code") if isinstance(u.get("code"), str) else "")
    n = fpr.norm(code or "")
    if not n:
        return None
    return "F2:" + _hl_2911j.sha256("\x1f".join(((u.get("file") or "").replace("\\", "/").rsplit("/", 1)[-1], u.get("function") or "", n)).encode("utf-8")).hexdigest()


_GOC_CACHE_2911t = {}


def _du_an_lien_quan_2911t(conn, me):
    """[project_id cua luot] + project_id du an Dashboard goc cua repo CI (onboard projects.json: path -> version_id)."""
    ids = [me["project_id"]]
    try:
        rep = me.get("report") if hasattr(me, "get") else me["report"]
        if isinstance(rep, (str, bytes)):
            rep = json.loads(rep)
        path = (((rep or {}).get("ci") or {}).get("project_path") or "").strip()
        if not path:
            return ids
        import onboard  # noqa: PLC0415 - cung tien trinh whitesec-api
        st = json.loads(onboard._state_path().read_text())
        vids = sorted({int(p["version_id"]) for p in st.get("projects", []) if p.get("path") == path and p.get("version_id")})
        key = (path, tuple(vids))
        if key not in _GOC_CACHE_2911t:
            rows = conn.execute("SELECT DISTINCT project_id FROM public.project_versions WHERE id = ANY(%s)", (vids,)).fetchall() if vids else []
            _GOC_CACHE_2911t[key] = [r["project_id"] for r in rows if r["project_id"] is not None]
        ids += _GOC_CACHE_2911t[key]
    except Exception as e:  # noqa: BLE001 - khong lam hong gate-after-review
        print(f"[ke_thua_3] du an goc cua luot: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
    return list(dict.fromkeys(ids))
