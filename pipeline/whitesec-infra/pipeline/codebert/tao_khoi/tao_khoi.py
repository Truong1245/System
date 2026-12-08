"""Tạo KHỐI NGỮ CẢNH V25 (decl + caller, ≤150 token, cùng file) cho đơn vị lizard của hạ tầng.
Dùng NGUYÊN code đã dựng khối lúc train/test (ts_parse, ts_ngu_canh, ngu_canh_v19b, nguon_v22, ngu_canh_v24, ngu_canh_v25
– chép nguyên, kiểm sha trong MANIFEST.json cạnh file này). Không mạng, không nhãn.
add_context(units, text, language): mỗi đơn vị unit == "function" -> u["context"] = [snippet, ...] (không có khối -> không thêm).
Ghép đơn vị lizard với hàm tree-sitter bằng T.match_unit (dung sai đầu/cuối như lúc dựng dữ liệu)."""
import hashlib
import json
import os
import sys

_H = os.path.dirname(os.path.abspath(__file__))
os.environ.setdefault("AIWS_TOKENIZER_JSON", os.path.join(_H, "tokenizer.json"))
sys.path.insert(0, os.path.join(_H, "v19b_code", "v25"))
sys.path.insert(0, os.path.join(_H, "v19b_code"))
import ngu_canh_v25 as M  # noqa: E402

T, N, V = M.T, M.N, M.V
VERSION = "tao-khoi-v25-1 | " + M.VERSION


def manifest_ok():
    man = json.load(open(os.path.join(_H, "MANIFEST.json"), encoding="utf-8"))
    bad = [k for k, v in man["files"].items()
           if hashlib.sha256(open(os.path.join(_H, k), "rb").read()).hexdigest() != v]
    return not bad, bad


def payload_for(p, start, end, cache):
    if p is None:
        return {"target": None, "callees": [], "dropped": []}
    if "idx" not in cache:
        dfs = T.defs_v2(p)
        cache["idx"] = (dfs, T.targets_v2(p), V.decl_index(p), V.caller_index(p, dfs))
    defs, targets, dcl, cal = cache["idx"]
    return M.build_context_v24(p, start, end, N.default_tok(), defs=defs, targets=targets, decls=dcl, callers=cal)


def add_context(units, text, language):
    fn = [u for u in units if u.get("unit") == "function"]
    st = {"function_units": len(fn), "with_context": 0, "parse_error": 0}
    if not fn:
        return st
    try:
        p = T.parse_file(text, language)
    except Exception:  # noqa: BLE001 - lỗi parse -> không khối (model đọc "no context")
        p = None
    if p is None:
        st["parse_error"] = 1
        return st
    cache = {}
    for u in fn:
        try:
            pl = payload_for(p, int(u["start"]), int(u["end"]), cache)
        except Exception:  # noqa: BLE001
            continue
        cs = [c["snippet"] for c in pl.get("callees") or []]
        if cs:
            u["context"] = cs
            st["with_context"] += 1
    return st
