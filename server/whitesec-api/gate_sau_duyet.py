"""GATE SAU DUYỆT (27/11/2026) – tính lại Security Gate của 1 lượt quét theo quyết định xác minh của người duyệt.
Không sửa kết quả worker (report.gate giữ nguyên để đối chiếu); API gọi khi trả kết quả lượt quét. Hàm thuần, không DB.

Đầu vào:
  gate      : report->'gate' của pipeline_runs ("decision", "mode", "status", "units_truncated",
              "units": [{id, file, start, end, decision, cells: [{class, decision}]}])
  findings  : cảnh báo của lượt (bảng findings) [{key: "F123", tool, file_path, line_start, vuln_class}]
  decisions : {key: {"decision": confirmed|false_positive|needs_info, "source": "verify"|"inherit", ...}}
              (xác minh MỚI NHẤT của chính cảnh báo; không có thì kế thừa strict từ lượt trước)
Luật (người dùng chốt 27/11):
  Mỗi ô (hàm × nhóm) gom các cảnh báo của cả 2 công cụ rơi vào ô đó (cùng file, dòng trong hàm nhỏ nhất, cùng nhóm).
  có cảnh báo confirmed                    -> ô = BLOCK
  MỌI cảnh báo của ô đều false_positive     -> ô không tính
  còn lại (chưa duyệt / needs_info / một phần) -> giữ quyết định ô của worker
  Hàm = mức nặng nhất các ô còn lại (không còn ô -> PASS). Lượt = mức nặng nhất các hàm.
  mode != parallel (một công cụ lỗi) -> không xuống dưới REVIEW.  units_truncated > 0 -> không hạ mức lượt.
  FAIL / Gate lỗi -> giữ nguyên.  Không có quyết định nào khớp -> giữ nguyên lượt."""
import re

SEV = {"FAIL": 0, "BLOCK": 1, "REVIEW": 2, "INFO": 3, "PASS": 4}
ALIAS = {"INSECURE_AUTHENTICATION": "AUTHENTICATION_WEAKNESS", "AUTH": "AUTHENTICATION_WEAKNESS",
         "CROSS_SITE_SCRIPTING": "XSS", "OS_COMMAND": "OS_COMMAND_INJECTION", "COMMAND_INJECTION": "OS_COMMAND_INJECTION",
         "PATH": "PATH_TRAVERSAL", "SQL": "SQL_INJECTION", "SQLI": "SQL_INJECTION", "HARDCODED": "HARDCODED_CREDENTIALS",
         "HARD": "HARDCODED_CREDENTIALS"}
VERSION = "gate-sau-duyet-1"


def norm_class(c):
    k = re.sub(r"[^A-Z0-9]+", "_", str(c or "").upper()).strip("_")
    k = re.sub(r"_?\(?CWE_?\d+\)?$", "", k)
    return ALIAS.get(k, k)


def _np(p):
    return str(p or "").replace("\\", "/").lstrip("./")


def same_file(a, b):
    a, b = _np(a), _np(b)
    return bool(a and b) and (a == b or a.endswith("/" + b) or b.endswith("/" + a))


def _worst(ds, default="PASS"):
    return min(ds, key=lambda d: SEV.get(d, 99), default=default)


def cell_of(units, f):
    """(unit_id, class) của ô chứa cảnh báo f, hoặc None."""
    cls, line = norm_class(f.get("vuln_class")), f.get("line_start")
    cand = []
    for u in units:
        s, e = u.get("start"), u.get("end")
        if not same_file(u.get("file"), f.get("file_path")) or not isinstance(line, int):
            continue
        if isinstance(s, int) and isinstance(e, int) and not (s <= line <= e):
            continue
        cs = [c.get("class") for c in (u.get("cells") or []) if norm_class(c.get("class")) == cls]
        if cs:
            cand.append(((e or 10 ** 9) - (s or 0), u.get("id"), cs[0]))
    return min(cand)[1:] if cand else None


def gate_after_review(gate, findings, decisions):
    gate = gate or {}
    d0 = gate.get("decision")
    units = [u for u in (gate.get("units") or []) if isinstance(u, dict)]
    out = {"version": VERSION, "decision": d0, "decision_before_review": d0, "changed": False,
           "pending_review": 0, "counts": {"false_positive": 0, "confirmed": 0, "needs_info": 0, "inherited": 0,
                                           "unmatched": 0}, "units": {}}
    if not d0 or d0 == "FAIL" or gate.get("status") == "error":
        return out
    per_cell = {}                                     # (unit, class) -> [quyết định của từng cảnh báo trong ô]
    for f in findings or []:
        m = cell_of(units, f)
        dec = (decisions or {}).get(f.get("key")) or {}
        if dec.get("decision"):
            out["counts"][dec["decision"]] = out["counts"].get(dec["decision"], 0) + 1
            out["counts"]["inherited"] += dec.get("source") == "inherit"
            if m is None:
                out["counts"]["unmatched"] += 1
        if m is not None:
            per_cell.setdefault(m, []).append(dec.get("decision"))
    any_dec = False
    eff = []
    for u in units:
        uid, cells = u.get("id"), u.get("cells") or []
        if not cells or u.get("decision") == "FAIL":
            eff.append(u.get("decision") or "PASS")
            continue
        ds, marks = [], {}
        for c in cells:
            got = per_cell.get((uid, c.get("class")), [])
            if "confirmed" in got:
                mark, d = "confirmed", "BLOCK"
            elif got and all(x == "false_positive" for x in got):
                mark, d = "false_positive", None
            else:
                mark = "partial" if any(got) else None
                d = c.get("decision") or "PASS"
            marks[c.get("class")] = mark
            if d:
                ds.append(d)
        ud = _worst(ds)
        eff.append(ud)
        if any(m in ("confirmed", "false_positive") for m in marks.values()):
            any_dec = True
            out["units"][uid] = {"decision": ud, "decision_before_review": u.get("decision"), "cells": marks}
        elif ud == "REVIEW":
            out["pending_review"] += 1
    d = _worst(eff) if any_dec else d0
    if any_dec:
        if gate.get("mode") not in (None, "parallel") and SEV[d] > SEV["REVIEW"]:
            d = "REVIEW"
        if (gate.get("units_truncated") or 0) > 0 and SEV[d] > SEV.get(d0, 4):
            d = d0
    out["decision"], out["changed"] = d, d != d0
    return out
