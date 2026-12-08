#!/usr/bin/env python3
"""
V26-MIL — Token hóa & chia cửa sổ (bản chốt 2026-12-03, claude/CHOT_TOKENIZATION_V26_MIL.md).

Khác V25:
  - Bỏ 16 token bộ nhớ RMT. Khuôn MỌI cửa sổ (case 1 và 2):  <s> thân </s></s> ngữ_cảnh </s>   (4 token đặc biệt)
  - Case 1: n + k + 4 <= 512 -> N = 1.  Case 2: thân W = 508 − k, bước = W − 86, cửa sổ cuối neo s = n − W.
  - Không trần 16. Train: cap=None (không trần). Quét: cap=128 -> giữ cap/2 đầu + cap/2 cuối, truncated=True.
  - k_real = độ dài khối THẬT (không có khối -> "no context" = 2 token). Ranh giới cửa sổ chỉ phụ thuộc (n, k_real),
    nên context dropout (thay đuôi bằng "no context" + <pad>) KHÔNG đổi số/vị trí cửa sổ.
  - Lưu token_line (0-based, tương đối với code của đơn vị; dòng file = start_line + token_line) để lấy top 5 dòng.
Ngữ cảnh (tree-sitter, decl + caller, không callee, ≤ 150 token) giữ nguyên V25: đọc ctx_<split>.jsonl của build_khoi_v25.
"""
import bisect
import json

WIN_TOTAL = 512
N_SPECIAL = 4            # <s> ... </s></s> ... </s>
OVERLAP = 86
CTX_RESERVE = 150
NO_CONTEXT = "no context"
SCAN_CAP = 128


# ----------------------------------------------------------------------------- cửa sổ
def body_budget(k, win_total=WIN_TOTAL):
    """Thân mỗi cửa sổ case 2: W = 512 − 4 − k."""
    return win_total - N_SPECIAL - int(k)


def is_case1(n, k, win_total=WIN_TOTAL):
    return n + k + N_SPECIAL <= win_total


def window_starts(n, k, overlap=OVERLAP, cap=None, win_total=WIN_TOTAL):
    """-> (starts, W, case, truncated, n_full).
    case 1: ([0], max(n,1), 1, False, 1).
    case 2: s = 0, stride, 2·stride … khi s + W < n; thêm s = n − W (bỏ nếu trùng). cap: giữ cap//2 đầu + (cap − cap//2) cuối."""
    n, k = int(n), int(k)
    if is_case1(n, k, win_total):
        return [0], max(n, 1), 1, False, 1
    W = body_budget(k, win_total)
    stride = W - int(overlap)
    if W <= 0 or stride <= 0:
        raise ValueError(f"W={W}, stride={stride} không hợp lệ (k={k}, overlap={overlap})")
    starts, s = [], 0
    while s + W < n:
        starts.append(s)
        s += stride
    last = n - W
    if not starts or starts[-1] != last:
        starts.append(last)
    n_full = len(starts)
    truncated = False
    if cap is not None and n_full > cap:
        head = cap // 2
        starts = starts[:head] + starts[n_full - (cap - head):]
        truncated = True
    return starts, W, 2, truncated, n_full


def window_ids(body_ids, s, W, tail, cls_id, sep_id):
    """Một cửa sổ (chưa đệm): <s> body[s:s+W] </s></s> tail </s>."""
    return [cls_id] + list(body_ids[s:s + W]) + [sep_id, sep_id] + list(tail) + [sep_id]


def pad_windows(wins, pad_id, length=WIN_TOTAL):
    """-> (input_ids [N, length], attention_mask [N, length]) dạng list (đệm <pad> bên phải)."""
    ids, mask = [], []
    for w in wins:
        if len(w) > length:
            raise ValueError(f"cửa sổ {len(w)} > {length}")
        p = length - len(w)
        ids.append(list(w) + [pad_id] * p)
        mask.append([1] * len(w) + [0] * p)
    return ids, mask


# ----------------------------------------------------------------------------- ngữ cảnh
def load_context(path, tok, reserve=CTX_RESERVE):
    """ctx_<split>.jsonl (build_khoi_v25) -> {id: {"ids": token khối ([] nếu không có), "reason": ly_do_rong|None,
    "clipped": bool}}. Khối = snippet các phần payload nối '\\n' (như V25), token hóa bằng CÙNG tokenizer."""
    out = {}
    if not path:
        return out
    with open(path, encoding="utf-8") as f:
        for line in f:
            d = json.loads(line)
            parts = (d.get("payload") or {}).get("callees") or []
            ids, clipped = [], False
            if parts:
                ids = tok("\n".join(c["snippet"] for c in parts), add_special_tokens=False,
                          truncation=False)["input_ids"]
                if len(ids) > reserve:
                    ids, clipped = ids[:reserve], True
            reason = None if ids else (d.get("ly_do_rong") or "khong_co_decl_caller")
            out[d["id"]] = {"ids": list(ids), "reason": reason, "clipped": clipped}
    return out


# ----------------------------------------------------------------------------- dòng
def token_lines(code, offsets):
    """offset_mapping -> dòng 0-based (tương đối code đơn vị) của từng token."""
    ls, p = [], 0
    for ln in code.split("\n"):
        ls.append(p)
        p += len(ln) + 1
    return [bisect.bisect_right(ls, a) - 1 for a, _ in offsets]


def target_lines(rec):
    """Dòng lỗi 0-based (bỏ dòng trống) cho hàm before_fix có nhãn: vuln_lines, không có thì insert_anchor_lines.
    -> (lines, nguồn) ; nguồn ∈ {"vuln_lines", "anchor", None}."""
    if rec.get("version") != "before_fix" or sum(rec.get("label_vector") or []) == 0:
        return [], None
    L = rec["code"].split("\n")
    ok = lambda xs: sorted({x - 1 for x in (xs or []) if 1 <= x <= len(L) and L[x - 1].strip()})  # noqa: E731
    v = ok(rec.get("vuln_lines"))
    if v:
        return v, "vuln_lines"
    a = ok(rec.get("insert_anchor_lines"))
    return (a, "anchor") if a else ([], None)


def windows_of_lines(tline, starts, W, lines):
    """Chỉ số cửa sổ có chứa ít nhất 1 token thuộc `lines`, sắp theo số token trúng giảm dần."""
    if not lines:
        return []
    want = set(lines)
    hit = [i for i, l in enumerate(tline) if l in want]
    if not hit:
        return []
    cnt = []
    for w, s in enumerate(starts):
        c = sum(1 for t in hit if s <= t < s + W)
        if c:
            cnt.append((-c, w))
    return [w for _, w in sorted(cnt)]


# ----------------------------------------------------------------------------- một hàm
class FnTok:
    """Kết quả token hóa MỘT hàm (không lưu ma trận đệm; dựng khi cần bằng .windows()/.padded())."""
    __slots__ = ("id", "body_ids", "ctx_ids", "nc_ids", "k_real", "n", "case", "W", "starts", "truncated",
                 "n_full", "token_line", "ctx_reason", "ctx_clipped", "vuln_windows", "vuln_src", "start_line")

    def windows(self, cls_id, sep_id, drop_context=False):
        tail = self.nc_ids if (drop_context or not self.ctx_ids) else self.ctx_ids
        return [window_ids(self.body_ids, s, self.W, tail, cls_id, sep_id) for s in self.starts]

    def padded(self, cls_id, sep_id, pad_id, drop_context=False):
        return pad_windows(self.windows(cls_id, sep_id, drop_context), pad_id)

    @property
    def N(self):
        return len(self.starts)

    def meta(self):
        return {"id": self.id, "n": self.n, "k_real": self.k_real, "case": self.case, "W": self.W, "N": self.N,
                "n_full": self.n_full, "truncated": self.truncated, "window_starts": self.starts,
                "ctx_reason": self.ctx_reason, "ctx_clipped": self.ctx_clipped, "vuln_windows": self.vuln_windows,
                "vuln_src": self.vuln_src, "start_line": self.start_line}


def tokenize_fn(rec, tok, ctx=None, nc_ids=None, overlap=OVERLAP, cap=None, with_lines=True):
    """rec: dòng dataset (id, code, start_line, version, label_vector, vuln_lines…). ctx: {id: load_context()[id]}."""
    e = tok(rec["code"], add_special_tokens=False, truncation=False, return_offsets_mapping=with_lines)
    nc = list(nc_ids if nc_ids is not None else tok(NO_CONTEXT, add_special_tokens=False)["input_ids"])
    c = (ctx or {}).get(rec["id"])
    f = FnTok()
    f.id = rec["id"]
    f.body_ids = list(e["input_ids"])
    f.ctx_ids = list(c["ids"]) if c else []
    f.nc_ids = nc
    f.ctx_reason = (c["reason"] if c else "khong_co_dong_ctx") if not f.ctx_ids else None
    f.ctx_clipped = bool(c and c["clipped"])
    f.k_real = len(f.ctx_ids) if f.ctx_ids else len(nc)
    f.n = len(f.body_ids)
    f.starts, f.W, f.case, f.truncated, f.n_full = window_starts(f.n, f.k_real, overlap, cap)
    f.start_line = rec.get("start_line")
    f.token_line = token_lines(rec["code"], e["offset_mapping"]) if with_lines else None
    lines, src = target_lines(rec)
    f.vuln_src = src
    f.vuln_windows = windows_of_lines(f.token_line, f.starts, f.W, lines) if (with_lines and lines) else []
    return f


def pair_dropout(pairs, singles, p, rng):
    """Context dropout theo CẶP: bốc thăm 1 lần cho (before_fix, after_fix); hàm lẻ bốc riêng.
    -> set chỉ số hàm bị thay khối bằng "no context" ở MỌI cửa sổ."""
    drop = set()
    for b, a in pairs:
        if rng.random() < p:
            drop.update((b, a))
    for i in singles:
        if rng.random() < p:
            drop.add(i)
    return drop
