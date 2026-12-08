#!/usr/bin/env python3
"""Gợi ý VÙNG 5 DÒNG cho V27b (aiws_infer nạp từ gói model khi line_display.json method = "alpha_attention").
Giao diện dùng bởi aiws_infer._suspect_lines (giữ như V15/V25):
  explain_function(code, gi, B, methods, context=None) -> {"prob", "scores": {method: điểm từng dòng 0-based}, ...}
  select_lines(scores, cand, alpha, max_n) -> chỉ số dòng hiển thị
Điểm dòng = phương án A (α × attention), KHÔNG theo nhóm: cùng một vùng cho mọi nhóm bị gắn cờ của hàm.
Vùng = 5 dòng hợp lệ liên tiếp (không trống, không comment) có tổng điểm cao nhất (= line_hints_v26.best_regions,
phương án A đã đánh giá trên val: Region-Hit@1 59.8% vs ngẫu nhiên 45.7%).
V27b: một lượt encoder cho mỗi hàm (IW.lines_one, attention <s> tự tính), lô = win["chunk"] theo hạ tầng."""
import os
import sys

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import infer_window as IW  # noqa: E402

W_REGION = 5
_CACHE = {}


def explain_function(code, gi, B, methods=("alpha_attention",), context=None, **_):
    key = (hash(code), repr(context)[:4096])
    if key not in _CACHE:                      # cùng hàm, nhiều nhóm -> chấm 1 lần
        _CACHE.clear()
        _CACHE[key] = IW.lines_one(code, B["tok"], B["model"], B["dev"], B["win"], context)
    p, n, starts, trunc, L = _CACHE[key]
    ok = set(IW.eligible_lines(code))
    sc = np.array([L[j] if j in ok else -np.inf for j in range(len(L))], dtype=float)
    return {"prob": p, "scores": {m: sc for m in methods}, "n_windows": len(starts), "truncated": trunc,
            "n_tokens": n}


def select_lines(scores, cand, alpha=None, max_n=W_REGION):
    ok = [j for j in cand if j < len(scores) and np.isfinite(scores[j])]
    regs = IW.best_regions(scores, ok, W_REGION, 1)
    if not regs:
        return []
    a, b = regs[0]
    return ok[a:b]
