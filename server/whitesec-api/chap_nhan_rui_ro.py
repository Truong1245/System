"""29/11b: "Duyet -> PASS" = CHAP NHAN RUI RO theo tung canh bao (accepted_risk), de quyet dinh di theo ma.

Truoc: duyet chi ghi scan_reviews; REVIEW -> PASS chi tinh o trinh duyet (whitesec.js applyApproval). Gate sau duyet
(ke_thua_3), Doi chieu khi dua len GitLab, nut Duyet len Staging va job deploy-staging tren CI KHONG biet -> van REVIEW.

Sau: khi ghi 1 dong scan_reviews 'approved' (gate REVIEW) cho luot X, Orchestrator ghi them, cho moi canh bao CHUA ket luan
(hoac needs_info) cua X ma o cua no khong phai BLOCK:
  - finding_verifications(decision='accepted_risk', note='[duyet #<review>] <ghi chu>')  -> Gate sau duyet cua X: o -> INFO
  - finding_suppressions(decision='accepted_risk', review_id)                         -> luot / version / luot CI SAU,
    cung dau van tay (ma khong doi) tu ke thua; ma doi -> chi khop long -> phai duyet lai.
  - muc "file bi loc can xac nhan" (LOC:<sha>) dang cho -> accepted_risk (ma = sha noi dung nen tu ke thua).
O BLOCK / canh bao 'confirmed' KHONG BAO GIO duoc chap nhan (BLOCK phai sua ma).
Duyet 'changes_requested' / 'rejected' sau do cho cung luot -> huy: ghi needs_info cho cac canh bao do + revoke dau van tay.
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

VERSION = "chap-nhan-1"
TAG = "[duyệt #{id}]"
OPEN = (None, "needs_info")


def _run_of(conn, tt, tid):
    if tt == "pipeline_run":
        return tid
    r = conn.execute("SELECT j.pipeline_run_id AS rid FROM public.project_versions pv JOIN public.worker_jobs j ON j.id = pv.job_id "
                     "WHERE pv.id = %s", (tid,)).fetchone()
    return r["rid"] if r else None


def _unit_of(by_file, f):
    line = f.get("line_start")
    c = [u for u in by_file.get(f.get("file_path"), []) if line is not None and (u.get("start") or 0) <= line <= (u.get("end") or 10 ** 9)]
    return min(c, key=lambda x: (x.get("end") or 0) - (x.get("start") or 0)) if c else None


def can_chap_nhan(run_id):
    """-> (keys canh bao + muc loc file can ghi accepted_risk, ket qua gate-after-review hien tai). Chi doc."""
    import ke_thua_3 as k3
    res = k3.gate_after_review(run_id)
    import orchestration as orch
    import fingerprint as fpr
    import json
    with orch.db() as conn:
        rep = conn.execute("SELECT report FROM public.pipeline_runs WHERE id = %s", (run_id,)).fetchone()["report"]
        rep = json.loads(rep) if isinstance(rep, (str, bytes)) else (rep or {})
        finds = [dict(f) for f in conn.execute(fpr.FIND_SQL + "WHERE r.id = ANY(%s)", ([run_id],)).fetchall()]
        if finds:
            for f in finds:
                f["key"] = f"F{f['id']}"
            inh = k3.match_runs(conn, [run_id])
        elif isinstance(rep.get("ci"), dict):
            finds = [{**f, "key": f["id"]} for f in k3.ci_findings(rep, run_id)]
            inh = k3.kci.ci_matches(conn, run_id, rep)
        else:
            inh = {}
        keys = [f["key"] for f in finds]
        direct = {}
        if keys:
            for v in conn.execute("SELECT DISTINCT ON (finding_key) finding_key, decision FROM public.finding_verifications "
                                  "WHERE finding_key = ANY(%s) ORDER BY finding_key, id DESC", (keys,)).fetchall():
                direct[v["finding_key"]] = v["decision"]
    units = [u for u in ((rep.get("gate") or {}).get("units") or []) if isinstance(u, dict) and u.get("id") is not None]
    by_file = {}
    for u in units:
        by_file.setdefault(u.get("file"), []).append(u)
    out = []
    for f in finds:
        st = direct.get(f["key"])
        if st is None:
            m = inh.get(f["key"])
            st = m["decision"] if m and m.get("kind") == "strict" else None
        if st not in OPEN:
            continue
        u = _unit_of(by_file, f)
        if u is None:
            continue
        cls = fpr.canon(f.get("vuln_class"))
        base = u.get("decision")
        for c in (u.get("cells") or []):        # muc cua DUNG o (ham, lop); luot cu khong co cells -> muc ca ham
            if isinstance(c, dict) and fpr.canon(c.get("class")) == cls:
                base = c.get("decision")
        if k3.norm_gate(base) == "BLOCK":        # BLOCK phai sua ma, khong chap nhan rui ro
            continue
        out.append(f)
    for it in ((res.get("loc_file") or {}).get("items") or []):
        if it.get("trang_thai") == "cho_xac_nhan":
            out.append({"key": it["key"], "file_path": it.get("file"), "line_start": None, "vuln_class": None, "tool": None, "rule_id": it.get("rule")})
    return out, res


def ghi_chap_nhan(conn, gd, review, run_id):
    """Ghi accepted_risk (goi trong ghi_du_lieu.review, conn cua Orchestrator). -> so canh bao da chap nhan."""
    items, _ = can_chap_nhan(run_id)
    note = (TAG.format(id=review["id"]) + " " + (review.get("note") or "Chấp nhận rủi ro khi duyệt lượt REVIEW → PASS"))[:1000]
    n = 0
    for f in items:
        v = conn.execute("INSERT INTO public.finding_verifications (finding_key, run_ref, tool, file_path, line, vuln_class, rule_id, "
                         "decision, note, verifier) VALUES (%s,%s,%s,%s,%s,%s,%s,'accepted_risk',%s,%s) RETURNING id",
                         (str(f["key"])[:200], str(run_id), (f.get("tool") or None) and str(f["tool"])[:20], (f.get("file_path") or None) and str(f["file_path"])[:500],
                          f.get("line_start") if isinstance(f.get("line_start"), int) else None, (f.get("vuln_class") or None) and str(f["vuln_class"])[:60],
                          (f.get("rule_id") or None) and str(f["rule_id"])[:200], note, review["reviewer"])).fetchone()
        gd._suppress(conn, str(f["key"]), "accepted_risk", note, review["reviewer"], v["id"], review_id=review["id"])
        n += 1
    return n


def huy_chap_nhan(conn, gd, review, run_id):
    """Duyet 'changes_requested' / 'rejected' -> canh bao dang accepted_risk do duyet truoc cua luot nay -> needs_info + revoke."""
    rv = [r["id"] for r in conn.execute("SELECT id FROM public.scan_reviews WHERE decision = 'approved' AND id < %s AND "
                                        "((target_type = 'pipeline_run' AND target_id = %s) OR (target_type = 'version' AND target_id IN "
                                        "(SELECT pv.id FROM public.project_versions pv JOIN public.worker_jobs j ON j.id = pv.job_id "
                                        "WHERE j.pipeline_run_id = %s)))", (review["id"], run_id, run_id)).fetchall()]
    if not rv:
        return 0
    rows = conn.execute("SELECT DISTINCT ON (finding_key) finding_key, decision, note FROM public.finding_verifications "
                        "WHERE run_ref = %s ORDER BY finding_key, id DESC", (str(run_id),)).fetchall()
    tags = tuple(TAG.format(id=i) for i in rv)
    note = (f"[hủy chấp nhận - duyệt #{review['id']}: {review['decision']}] " + (review.get("note") or ""))[:1000]
    n = 0
    for r in rows:
        if r["decision"] == "accepted_risk" and str(r["note"] or "").startswith(tags):
            conn.execute("INSERT INTO public.finding_verifications (finding_key, run_ref, decision, note, verifier) "
                         "VALUES (%s,%s,'needs_info',%s,%s)", (r["finding_key"], str(run_id), note, review["reviewer"]))
            n += 1
    conn.execute("UPDATE public.finding_suppressions SET revoked_at = now(), revoked_by = %s "
                 "WHERE review_id = ANY(%s) AND revoked_at IS NULL", (review["reviewer"], rv))
    return n


def sau_review(gd, review):
    """Goi SAU khi ghi scan_reviews (khong lam hong ban ghi duyet neu loi). -> {chap_nhan|huy_chap_nhan: n} hoac {}."""
    import orchestration as orch
    try:
        with orch.db("whitesec-orchestrator") as conn:
            run_id = _run_of(conn, review["target_type"], review["target_id"])
            if not run_id:
                return {}
            if review["decision"] == "approved" and str(review.get("gate") or "").upper() == "REVIEW":
                return {"chap_nhan_rui_ro": ghi_chap_nhan(conn, gd, review, run_id), "run_id": run_id}
            if review["decision"] in ("changes_requested", "rejected"):
                return {"huy_chap_nhan": huy_chap_nhan(conn, gd, review, run_id), "run_id": run_id}
    except Exception as e:  # noqa: BLE001
        print(f"[chap_nhan_rui_ro] review {review.get('id')}: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
        return {"chap_nhan_loi": f"{type(e).__name__}: {str(e)[:200]}"}
    return {}


def backfill(gd, p=None):
    """Nap bu: moi luot co duyet MOI NHAT la 'approved' (gate REVIEW) va chua co accepted_risk cua duyet do -> ghi. Chay lai duoc."""
    import orchestration as orch
    done, skip = [], 0
    with orch.db("whitesec-orchestrator") as conn:
        rows = conn.execute("SELECT DISTINCT ON (target_type, target_id) id, target_type, target_id, decision, gate, note, reviewer "
                            "FROM public.scan_reviews ORDER BY target_type, target_id, id DESC").fetchall()
    for r in rows:
        if r["decision"] != "approved" or str(r["gate"] or "").upper() != "REVIEW":
            skip += 1
            continue
        with orch.db("whitesec-orchestrator") as conn:
            run_id = _run_of(conn, r["target_type"], r["target_id"])
            if not run_id or conn.execute("SELECT 1 FROM public.finding_verifications WHERE note LIKE %s LIMIT 1",
                                          (TAG.format(id=r["id"]) + "%",)).fetchone():
                skip += 1
                continue
            n = ghi_chap_nhan(conn, gd, dict(r), run_id)
        done.append({"review": r["id"], "run_id": run_id, "chap_nhan": n})
    return {"version": VERSION, "da_nap": done, "bo_qua": skip}
