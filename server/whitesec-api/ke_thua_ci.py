"""28/11d: KE THUA KET LUAN DUYET GIUA CAC LUOT CI (GitLab).

Luot CI chi co pipeline_runs.report (khong co dong public.findings), ma canh bao do dashboard dat:
    Semgrep  "CI<run>::S<i>"                  (i = vi tri trong tools[semgrep].normalized_findings)
    CodeBERT "CI<run>::AI::<unit id>::<lop>"   (lop CodeBERT ma Semgrep khong bao trong ham do)
Ma phu thuoc so luot nen KHONG dung lai duoc o luot sau -> tinh DAU VAN TAY tu report (cung cong thuc fingerprint.py):
    loose  = cong cu | lop | file | (rule|ham  hoac  ham)
    strict = loose + MA da chuan hoa (Semgrep: cac dong rule khop; CodeBERT: ca ham); khong co ma -> + so dong
Ket luan duyet (false_positive | needs_info | confirmed) ghi vao public.finding_suppressions nhu luot Dashboard
(ghi_du_lieu._suppress -> _suppress_ci), nen:
    - /api/suppressions/matches va /api/runs/{id}/gate-after-review cua luot CI sau doc lai duoc (quyet dinh MOI NHAT thang),
    - "Bo ke thua" (POST /api/suppressions/revoke) dung chung, khong can API moi.
Chi doc report; khong sua report / Gate goc."""
import hashlib
import json
import re
import sys
from collections import OrderedDict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fingerprint as fpr  # noqa: E402

DECISIONS = ("false_positive", "needs_info", "confirmed", "accepted_risk")   # 29/11b
KEY_RE = re.compile(r"CI(\d+)::(S\d+|AI::.+)")
_CACHE = OrderedDict()          # run_id -> {key: fp}   (report cua 1 luot khong doi sau khi ghi)
_CACHE_MAX = 64


def _h(*parts):
    return hashlib.sha256("\x1f".join("" if p is None else str(p) for p in parts).encode("utf-8")).hexdigest()


def _rep(v):
    if isinstance(v, (str, bytes)):
        try:
            v = json.loads(v)
        except ValueError:
            return {}
    return v if isinstance(v, dict) else {}


def is_ci_report(rep):
    return isinstance(_rep(rep).get("ci"), dict)


def ci_label(rep, run_id):
    ci = _rep(rep).get("ci") or {}
    n = ci.get("parent_pipeline_iid") or ci.get("pipeline_iid") or ci.get("pipeline_id")
    return f"CI #{n}" if n not in (None, "") else f"CI run {run_id}"


def _slice(snippet, line, end):
    """Cac dong [line..end] trong snippet {start, code}; khong du thong tin -> ''."""
    if not isinstance(snippet, dict) or not isinstance(snippet.get("code"), str):
        return ""
    st = snippet.get("start")
    lines = snippet["code"].split("\n")
    if not isinstance(st, int) or not isinstance(line, int):
        return snippet["code"]
    a = max(0, line - st)
    b = max(a, (end if isinstance(end, int) else line) - st)
    return "\n".join(lines[a:b + 1])


def ci_fingerprints(rep, run_id, prefix=""):   # 30/11k: + prefix (tang thu muc ma du an Dashboard con giu)
    """{ma canh bao CI: {strict, loose, tool, cls, file, unit, rule, line, code}} - DUNG danh sach/ma nhu whitesec.js ciFindings
    va ke_thua_3.ci_findings."""
    run_id = int(run_id)
    ck = (run_id, prefix or "")
    if ck in _CACHE:
        _CACHE.move_to_end(ck)
        return _CACHE[ck]
    rep = _rep(rep)
    canon = fpr.canon
    units = [u for u in ((rep.get("gate") or {}).get("units") or []) if isinstance(u, dict)]
    sem = next((t for t in (rep.get("tools") or []) if isinstance(t, dict) and t.get("tool_name") == "semgrep"), {}) or {}
    sem_cls = {id(u): {canon(c) for c in (u.get("sast_classes") or [])} for u in units}
    out = {}

    def unit_of(f):
        c = [u for u in units if u.get("file") == f.get("file") and (u.get("start") or 0) <= (f.get("line") or 0) <= (u.get("end") or 0)]
        return min(c, key=lambda u: (u.get("end") or 0) - (u.get("start") or 0)) if c else None

    def fname(u):
        return (u or {}).get("function") or ""

    for i, f in enumerate(sem.get("normalized_findings") or []):
        if not isinstance(f, dict):
            continue
        groups = [canon(c) for c in (f.get("classes") or []) if c]
        u = unit_of(f)
        if u is not None:
            sem_cls[id(u)].update(groups)
        cls, path, line, rule = (groups[0] if groups else ""), f.get("file") or "", f.get("line"), f.get("rule_id") or ""
        path = (prefix + path) if (prefix and path) else path   # 30/11k
        anchor = f"{rule}|{fname(u)}"
        code = _slice(f.get("snippet"), line, f.get("end_line")) or (f.get("code") if isinstance(f.get("code"), str) else "")
        n = fpr.norm(code)
        out[f"CI{run_id}::S{i}"] = {
            "tool": "semgrep", "cls": cls, "file": path, "unit": fname(u) or None, "rule": rule or None, "line": line,
            "loose": _h("semgrep", cls, path, anchor), "code": bool(n),
            "strict": _h("semgrep", cls, path, anchor, n) if n else _h("semgrep", cls, path, anchor, "L", line)}
    for u in units:
        have = sem_cls.get(id(u), set())
        cls_list = [c for c in dict.fromkeys(canon(x) for x in (u.get("codebert_classes") or []) if x) if c not in have]
        if not cls_list and u.get("vuln_class") and canon(u["vuln_class"]) not in have:
            cls_list = [canon(u["vuln_class"])]
        path, anchor = u.get("file") or "", fname(u)
        path = (prefix + path) if (prefix and path) else path   # 30/11k
        code = (u.get("snippet") or {}).get("code") if isinstance(u.get("snippet"), dict) else (u.get("code") if isinstance(u.get("code"), str) else "")
        n = fpr.norm(code or "")
        for c in cls_list:
            out[f"CI{run_id}::AI::{u.get('id')}::{c}"] = {
                "tool": "codebert", "cls": c, "file": path, "unit": anchor or None, "rule": None, "line": u.get("start"),
                "loose": _h("codebert", c, path, anchor), "code": bool(n),
                "strict": _h("codebert", c, path, anchor, n) if n else _h("codebert", c, path, anchor, "L", u.get("start"))}
    _CACHE[ck] = out
    while len(_CACHE) > _CACHE_MAX:
        _CACHE.popitem(last=False)
    return out


# ---- 30/11k: lien ket du an Dashboard <-> du an CI (repo whitesec-du-an/<slug> do Dashboard dua len)
import re as _re_k  # noqa: E402


def _slug_k(n):
    return _re_k.sub(r"[^a-z0-9]+", "-", str(n or "").lower()).strip("-")[:60]


def linked_projects(conn, rep, ci_project_id):
    """id du an Dashboard GOC cua repo CI: (a) onboard projects.json (path -> version_id da dua len, cung nguon voi 29/11t);
    (b) du phong: du an co slug(ten) = ten repo (bo du an CI 'nhom-repo')."""
    path = str((_rep(rep).get("ci") or {}).get("project_path") or "")
    if "/" not in path:
        return []
    out = []
    try:
        import json as _js
        import onboard  # noqa: PLC0415 - cung tien trinh whitesec-api
        st = _js.loads(onboard._state_path().read_text())
        vids = sorted({int(p["version_id"]) for p in st.get("projects", []) if p.get("path") == path and p.get("version_id")})
        if vids:
            out += [r["project_id"] for r in conn.execute(
                "SELECT DISTINCT project_id FROM public.project_versions WHERE id = ANY(%s)", (vids,)).fetchall() if r["project_id"] is not None]
    except Exception as e:  # noqa: BLE001
        print(f"[ke_thua_ci] du an goc (onboard): {type(e).__name__}: {e}", file=sys.stderr, flush=True)
    want = _slug_k(path.rsplit("/", 1)[-1])
    ci_names = {_slug_k(path.replace("/", "-"))}
    for p in conn.execute("SELECT id, name FROM public.projects").fetchall():
        if _slug_k(p["name"]) == want and _slug_k(p["name"]) not in ci_names:
            out.append(p["id"])
    return [x for x in dict.fromkeys(out) if x != ci_project_id]


def prefixes_of(sups, fps, ci_project_id):
    """Tien to thu muc ma ket luan Dashboard con giu so voi duong dan repo (vd 'cordon-1.4.2/'). Rong -> []."""
    files = {fp["file"] for fp in fps.values() if fp.get("file")}
    out = set()
    for s in sups:
        if s["project_id"] == ci_project_id or not s.get("s_file"):
            continue
        hp = fpr.rel_path(s["s_file"], s.get("s_root"))
        for f in files:
            if hp != f and hp.endswith("/" + f):
                out.add(hp[:-len(f)])
    return sorted(out)[:5]


def _run(conn, run_id):
    return conn.execute("SELECT id, project_id, created_at, report FROM public.pipeline_runs WHERE id = %s", (run_id,)).fetchone()


def suppress_row(conn, key):
    """Ma CI -> du lieu 1 dong finding_suppressions (None neu khong phai luot CI / khong tim thay canh bao / luot khong co du an)."""
    m = KEY_RE.fullmatch(key or "")
    if not m:
        return None
    r = _run(conn, int(m.group(1)))
    if not r or r["project_id"] is None or not is_ci_report(r["report"]):
        return None
    fp = ci_fingerprints(r["report"], r["id"]).get(key)
    if not fp:
        return None
    return {"project_id": r["project_id"], "tool": fp["tool"], "vuln_class": fp["cls"] or None, "file_path": (fp["file"] or None) and fp["file"][:1000],
            "unit_name": (fp["unit"] or None) and fp["unit"][:500], "rule_id": (fp["rule"] or None) and fp["rule"][:200],
            "fp_strict": fp["strict"], "fp_loose": fp["loose"], "run_id": r["id"]}


def ci_matches(conn, run_id, rep=None):
    """Ket luan ke thua cho MOT luot CI, cung dang voi ke_thua_3.match_runs:
    { ma CI: {kind: strict|loose, decision, decision_type, note, verifier, created_at, source_run_id, source_version (None),
              source_label 'CI #n' | 'vN', current_version (None), current_label, age_versions, fp_strict, project_id,
              suppression_id, nguon: 'ci'} }   strict = ke thua ; loose = cung cho nhung ma da doi -> can xac minh lai."""
    r = _run(conn, run_id)
    if not r or r["project_id"] is None:
        return {}
    rep = _rep(rep if rep is not None else r["report"])
    if not is_ci_report(rep):
        return {}
    fps = ci_fingerprints(rep, run_id)
    if not fps:
        return {}
    pids = [r["project_id"]] + linked_projects(conn, rep, r["project_id"])   # 30/11k: + du an Dashboard lien ket
    sups = conn.execute(
        "SELECT s.id, s.project_id, s.fp_strict, s.fp_loose, s.decision, s.note, s.verifier, s.created_at, s.source_run_id, "
        "pv.version AS source_version, sr.report->'ci' AS source_ci, sr.created_at AS source_created, "
        "s.file_path AS s_file, pv.root_folder AS s_root "   # 30/11k
        "FROM public.finding_suppressions s "
        "LEFT JOIN public.pipeline_runs sr ON sr.id = s.source_run_id "
        "LEFT JOIN public.worker_jobs j ON j.pipeline_run_id = s.source_run_id "
        "LEFT JOIN public.project_versions pv ON pv.job_id = j.id "
        "WHERE s.revoked_at IS NULL AND s.project_id = ANY(%s) AND (s.source_run_id IS NULL OR s.source_run_id <> %s) "
        "AND (sr.created_at IS NULL OR sr.created_at <= %s) "      # chi ket luan tu luot TRUOC (hoac cung luc)
        "ORDER BY s.id DESC",
        (pids, run_id, r["created_at"])).fetchall()
    if not sups:
        return {}
    strict, loose = {}, {}
    for s in sups:          # moi nhat truoc -> quyet dinh MOI NHAT thang cho moi dau van tay
        if s["decision"] not in DECISIONS:
            continue
        strict.setdefault(s["fp_strict"].strip(), s)
        loose.setdefault(s["fp_loose"].strip(), s)
    order = [x["id"] for x in conn.execute(
        "SELECT id FROM public.pipeline_runs WHERE project_id = %s AND report ? 'ci' AND created_at <= %s ORDER BY created_at, id",
        (r["project_id"], r["created_at"])).fetchall()]
    pos = {rid: i for i, rid in enumerate(order)}
    cur_label = ci_label(rep, run_id)
    out = {}
    variants = [fps] + [ci_fingerprints(rep, run_id, x) for x in prefixes_of(sups, fps, r["project_id"])]   # 30/11k
    for key, fp in fps.items():
        s = kind = None
        for vf in variants:                   # strict truoc tren moi bien the duong dan, roi moi den loose
            s = strict.get((vf.get(key) or {}).get("strict"))
            if s is not None:
                kind = "strict"
                break
        if s is None:
            for vf in variants:
                s = loose.get((vf.get(key) or {}).get("loose"))
                if s is not None:
                    kind = "loose"
                    break
        if s is None:
            continue
        src_ci = _rep(s["source_ci"]) if s["source_ci"] is not None else None
        if src_ci:
            label = ci_label({"ci": src_ci}, s["source_run_id"])
        elif s["source_version"] is not None:
            label = f"v{s['source_version']}"
        else:
            label = None
        age = (pos[run_id] - pos[s["source_run_id"]] + 1) if run_id in pos and s["source_run_id"] in pos else None
        out[key] = {
            "kind": kind, "decision": s["decision"], "decision_type": s["decision"], "note": s["note"], "verifier": s["verifier"],
            "created_at": s["created_at"].isoformat() if hasattr(s["created_at"], "isoformat") else s["created_at"],
            "source_run_id": s["source_run_id"], "source_version": s["source_version"], "source_label": label,
            "current_version": None, "current_label": cur_label, "age_versions": age,
            "fp_strict": s["fp_strict"].strip(), "project_id": s["project_id"], "suppression_id": s["id"], "nguon": "ci"}
    return out


def coverage(rep, run_id):
    """Thong ke cho kiem_tra.sh: so canh bao, so co ma (strict theo ma), so ma > 200 ky tu (vuot cot finding_key)."""
    fps = ci_fingerprints(rep, run_id)
    return {"canh_bao": len(fps), "co_ma": sum(1 for v in fps.values() if v["code"]),
            "semgrep": sum(1 for v in fps.values() if v["tool"] == "semgrep"),
            "codebert": sum(1 for v in fps.values() if v["tool"] == "codebert"),
            "ma_qua_200": sum(1 for k in fps if len(k) > 200)}
