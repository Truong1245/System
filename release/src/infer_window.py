#!/usr/bin/env python3
"""Suy luận V27b (= checkpoint V27, sửa bộ điều hợp chống OOM) cho hạ tầng. aiws_infer nạp file này từ gói model (scripts/), cùng giao diện V25:
  load(model_dir) -> (tok, net, dev, thresholds[6], win)
  score(codes, tok, net, dev, win, chunk=16, contexts=None, with_lines=False)
      -> [(probs[6], best_win[6], n_tokens, starts, truncated, offsets)]  (+ điểm từng dòng nếu with_lines)
  window_lines(code, offsets, start, n, base_line) -> (dòng đầu, dòng cuối) phần thân cửa sổ ; GROUPS ; BODY
Khối ngữ cảnh: None | chuỗi | list snippet | payload {"callees": [{"snippet"}]}; không có -> "no context".

Ba script hạ tầng khóa sha (aiws_ci.scoring.WINDOW_SCRIPTS): infer_window.py (file này), train_codebert_win.py
(= model_v26.py chép nguyên: MILHead, MILNet, encode_windows, pad_batch), eval_utils.py (GROUPS). tokenize_v26.py đi kèm.
Cách đọc = train_v26.predict lúc chấm val/test (V27, khóa 07/12/2026):
  n + k + 4 <= 512 -> 1 cửa sổ; ngược lại thân W = 508 − k, bước W − 86, cửa sổ cuối neo cuối hàm,
  KHÔNG giới hạn số cửa sổ; mỗi cửa sổ <s> thân </s></s> khối </s> -> CodeBERT <s> -> BiGRU -> Gated Attention MIL
  -> Linear(768, 6) + sigmoid. Gom 64 hàm / lần, mã hóa theo lô 16 cửa sổ (fp16 trên GPU), như lúc chấm.
Điểm dòng (phương án A, = line_hints_v26.py): α_i × attention(<s> -> token) lớp cuối, TB các head, chuẩn hóa trên
  phần thân cửa sổ; vùng chồng lấy max; điểm dòng = max token. Tính fp32, không ảnh hưởng xác suất.

V27b khác V27 (chỉ cách tính, không đổi model/ngưỡng):
  1. Encoder nạp attention MẶC ĐỊNH (sdpa) như model_v26.load lúc train/chấm val-test, không ép "eager"
     -> không dựng ma trận attention [lô, 12, 512, 512] (≈201 MB/lô 16 cửa sổ ở V27).
  2. Gợi ý dòng không xin output_attentions 12 lớp: bắt đầu vào lớp cuối (hook), tự tính softmax(q_<s>·K/√d)
     chỉ cho hàng <s> -> bộ nhớ O(L) thay vì O(L²); số học = hàng 0 attention eager lớp cuối.
  3. Dùng tham số chunk (= batch_size của aiws_infer, mặc định AIWS_PREDICT_BATCH 8, hạ tầng giảm một nửa khi hết
     VRAM) cho cả xác suất lẫn gợi ý dòng; V27 cố định 16 nên cơ chế giảm lô vô tác dụng.
     Lô cửa sổ = min(16, 2 × batch_size): batch 8 -> 16 = đúng lô lúc chấm val/test (xác suất khớp tuyệt đối);
     chỉ khi hạ tầng đã giảm lô (4 -> 8, 2 -> 4, 1 -> 2) mới khác, lệch fp16 do đệm (verify_V27b [4]).
  4. Vector <s> từng cửa sổ được clone (cả xác suất lẫn gợi ý dòng): dưới autocast LayerNorm cuối trả fp32 nên
     .float() của M.encode_windows là view -> giữ nguyên last_hidden_state [lô, L, 768] mỗi lô, VRAM tăng ~1.5 MB
     mỗi cửa sổ. _encode_windows dưới đây = M.encode_windows (cùng thứ tự, đệm, autocast) + clone.
"""
import json
import os
import sys
from types import SimpleNamespace

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True
import tokenize_v26 as T  # noqa: E402
import train_codebert_win as M  # noqa: E402  (= model_v26.py chép nguyên, đổi tên để khớp 3 script hạ tầng khóa sha)
from eval_utils import GROUPS  # noqa: E402
BODY = T.WIN_TOTAL - T.N_SPECIAL          # 508: thân DANH NGHĨA; thân thật W = 508 − k theo từng hàm
VERSION = "infer-v27b-1"
FN_GROUP = 64                             # = train_v26.predict(fn_group=64)
CHUNK = 16                                # = --eval-chunk 16 lúc chấm val/test


def window_chunk(batch_size):
    """batch_size hạ tầng -> lô cửa sổ: 8 (mặc định) -> 16 như lúc chấm; hạ tầng giảm lô -> giảm theo."""
    return max(1, min(CHUNK, 2 * int(batch_size or 8)))
COMMENT = ("#", "//", "/*", "*")          # = line_hints_v26.eligible_lines khi không biết ngôn ngữ


class _Offs(list):
    """offset_mapping của code + thân cửa sổ thật của CHÍNH hàm đó (W thay đổi theo khối)."""
    body = BODY


def load(model_dir, device=None):
    import torch
    from transformers import AutoModel, AutoTokenizer
    ck = os.path.join(model_dir, "checkpoint")
    cfg = json.load(open(os.path.join(model_dir, "run_config.json"), encoding="utf-8"))
    if list(cfg.get("groups") or GROUPS) != GROUPS:
        raise ValueError(f"run_config groups {cfg.get('groups')} khác GROUPS {GROUPS}")
    th = json.load(open(os.path.join(model_dir, "thresholds.json"), encoding="utf-8"))
    tok = AutoTokenizer.from_pretrained(ck)
    tok.model_max_length = 10 ** 9
    dev = torch.device(device or ("cuda" if torch.cuda.is_available() else "cpu"))
    # attention mặc định (sdpa) = model_v26.load lúc chấm val/test; gợi ý dòng tự tính hàng <s> (_lines_A)
    enc = AutoModel.from_pretrained(ck, add_pooling_layer=False)
    if getattr(enc.config, "position_embedding_type", "absolute") not in (None, "absolute"):
        raise ValueError("V27b chỉ hỗ trợ position_embedding_type absolute (tự tính attention <s>)")
    net = M.MILNet(enc, head=M.MILHead.load(ck, map_location="cpu")).to(dev).eval()
    for p in net.parameters():
        p.requires_grad_(False)
    net.config = SimpleNamespace(num_labels=len(GROUPS), hidden_size=enc.config.hidden_size)   # aiws_infer đọc
    nc = tok(T.NO_CONTEXT, add_special_tokens=False)["input_ids"]
    win = {"overlap": T.OVERLAP, "reserve": T.CTX_RESERVE, "nc": list(nc), "cap": None, "chunk": CHUNK,
           "fn_group": FN_GROUP, "amp": dev.type == "cuda", "version": VERSION,
           "stride": None, "k": "unlimited", "pool": "gated_attention_mil", "r": None,   # trường như V25 (mô tả)
           "attn": getattr(enc.config, "_attn_implementation", None)}
    return tok, net, dev, np.array([th[g] for g in GROUPS]), win


def context_ids(ctx, tok, reserve):
    """Khối -> (token, bị cắt?) giống tokenize_v26.load_context lúc train (snippet nối '\\n', cắt <= reserve)."""
    if not ctx:
        return [], False
    if isinstance(ctx, dict):
        ctx = (ctx.get("payload") or ctx).get("callees") or []
    if isinstance(ctx, (list, tuple)):
        ctx = "\n".join(c["snippet"] if isinstance(c, dict) else str(c) for c in ctx)
    if not ctx:
        return [], False
    ids = list(tok(ctx, add_special_tokens=False, truncation=False)["input_ids"])
    return ids[:reserve], len(ids) > reserve


def tokenize_all(codes, tok, win, contexts=None):
    contexts = contexts or [None] * len(codes)
    out = []
    for i, (c, cx) in enumerate(zip(codes, contexts)):
        ids, clip = context_ids(cx, tok, win["reserve"])
        ctx = {str(i): {"ids": ids, "reason": None, "clipped": clip}} if ids else {}
        out.append(T.tokenize_fn({"id": str(i), "code": c or ""}, tok, ctx, win["nc"], win["overlap"],
                                 cap=win["cap"], with_lines=True))
    return out


def _encode_windows(net, wins, pad_id, device, amp, chunk):
    """= train_codebert_win.encode_windows (gom độ dài gần nhau, đệm động, autocast fp16) nhưng clone vector <s>."""
    import torch
    if not wins:
        return torch.zeros((0, net.enc.config.hidden_size), device=device)
    order = sorted(range(len(wins)), key=lambda i: len(wins[i]))
    res = [None] * len(wins)
    with torch.no_grad():
        for s in range(0, len(order), chunk):
            idx = order[s:s + chunk]
            ids, am = M.pad_batch([wins[i] for i in idx], pad_id)
            with torch.autocast(device_type=device.type, dtype=torch.float16, enabled=amp):
                v = net.encode(ids.to(device), am.to(device))
            v = v.float().clone()
            for j, i in enumerate(idx):
                res[i] = v[j]
            del v
    return torch.stack(res)


def _probs(fs, tok, net, dev, win):
    """= train_v26.predict: gom FN_GROUP hàm, encode_windows (lô CHUNK cửa sổ, fp16 nếu GPU), aggregate, sigmoid."""
    import torch
    cls_id, sep_id, pad_id = tok.cls_token_id, tok.sep_token_id, tok.pad_token_id
    P = np.zeros((len(fs), len(GROUPS)), dtype=np.float32)
    A = [None] * len(fs)
    with torch.no_grad():
        for s0 in range(0, len(fs), win["fn_group"]):
            idx = list(range(s0, min(len(fs), s0 + win["fn_group"])))
            wins, spans = [], []
            for f in idx:
                w = fs[f].windows(cls_id, sep_id)
                spans.append((len(wins), len(wins) + len(w)))
                wins += w
            V = _encode_windows(net, wins, pad_id, dev, win["amp"], win["chunk"])
            logits, al = net.aggregate([V[a:b] for a, b in spans])
            P[idx] = torch.sigmoid(logits).float().cpu().numpy()
            for f, a_ in zip(idx, al):
                A[f] = a_.float().cpu().numpy()
    return P, A


# ---------------------------------------------------------------- điểm dòng (chép nguyên từ line_hints_v26.py)
def window_body_positions(start, W, n):
    L = min(W, n - start)
    return np.arange(1, L + 1), np.arange(start, start + L)


def token_scores(n, starts, W, per_window):
    sc = np.full(n, -np.inf)
    for i, s in enumerate(starts):
        js, ts = window_body_positions(s, W, n)
        sc[ts] = np.maximum(sc[ts], np.asarray(per_window[i])[js])
    sc[np.isinf(sc)] = 0.0
    return sc


def line_scores(tok_sc, token_line, n_lines):
    out = np.full(n_lines, -np.inf)
    np.maximum.at(out, np.asarray(token_line, dtype=int), tok_sc)
    out[np.isinf(out)] = 0.0
    return out


def normalize_body(per_window, starts, W, n):
    out = []
    for a, s in zip(per_window, starts):
        js, _ = window_body_positions(s, W, n)
        z = np.zeros_like(a)
        tot = a[js].sum()
        z[js] = a[js] / tot if tot > 0 else 0.0
        out.append(z)
    return out


def eligible_lines(code):
    return [i for i, l in enumerate(code.split("\n")) if l.strip() and not l.strip().startswith(COMMENT)]


def best_regions(line_sc, elig, w=5, k=1):
    m = len(elig)
    if m == 0:
        return []
    if m <= w:
        return [(0, m)]
    v = np.asarray([line_sc[i] for i in elig], dtype=float)
    cs = np.r_[0.0, np.cumsum(v)]
    sums = cs[w:] - cs[:-w]
    out, used = [], np.zeros(m, bool)
    for _ in range(k):
        best, bs = None, -np.inf
        for a in range(m - w + 1):
            if used[a:a + w].any():
                continue
            if sums[a] > bs + 1e-12:
                best, bs = a, sums[a]
        if best is None:
            break
        out.append((best, best + w))
        used[best:best + w] = True
    return out


def _cls_attention(sa, h, am, n_heads):
    """Hàng <s> của attention lớp cuối, TB các head = o.attentions[-1][:, :, 0, :].mean(1) bản eager.
    sa: khối self-attention lớp cuối (query/key); h: đầu vào lớp cuối [B, L, H] (fp32); am: mask [B, L]."""
    import torch
    B, L, H = h.shape
    d = H // n_heads
    q = sa.query(h[:, 0]).view(B, n_heads, d)                       # chỉ truy vấn của <s>
    k = sa.key(h).view(B, L, n_heads, d)
    sc = torch.einsum("bhd,blhd->bhl", q, k) / (d ** 0.5)
    sc = sc.masked_fill(am[:, None, :] == 0, torch.finfo(sc.dtype).min)
    return torch.softmax(sc, dim=-1).mean(1)                        # [B, L]


def _lines_A(f, code, tok, net, dev, win):
    """-> (điểm từng dòng, xác suất 6 nhóm tính fp32 cùng lượt). Lô = win["chunk"]."""
    import torch
    wins = f.windows(tok.cls_token_id, tok.sep_token_id)
    att, vec = [None] * len(wins), [None] * len(wins)
    last = net.enc.encoder.layer[-1]
    sa = last.attention.self
    nh = net.enc.config.num_attention_heads
    box = {}

    def _grab(_m, args, kwargs):                                    # đầu vào lớp cuối = hidden state lớp 11
        box["h"] = args[0] if args else kwargs["hidden_states"]

    hk = last.register_forward_pre_hook(_grab, with_kwargs=True)
    try:
        with torch.no_grad():
            for s0 in range(0, len(wins), win["chunk"]):
                idx = list(range(s0, min(len(wins), s0 + win["chunk"])))
                ids, am = M.pad_batch([wins[i] for i in idx], tok.pad_token_id)
                ids, am = ids.to(dev), am.to(dev)
                o = net.enc(input_ids=ids, attention_mask=am)
                a = _cls_attention(sa, box.pop("h").float(), am, nh).cpu().numpy()
                cls = o.last_hidden_state[:, 0].float().clone()     # clone: không giữ cả lô hidden state
                for j, i in enumerate(idx):
                    att[i] = a[j]
                    vec[i] = cls[j]
                del o, cls
            logits, al = net.aggregate([torch.stack(vec)])
    finally:
        hk.remove()
    alpha = al[0].float().cpu().numpy()
    prob = torch.sigmoid(logits[0]).float().cpu().numpy()
    attn = normalize_body(att, f.starts, f.W, f.n)
    ts = token_scores(f.n, f.starts, f.W, [alpha[k] * attn[k] for k in range(f.N)])
    return line_scores(ts, f.token_line, len(code.split("\n"))), prob


def lines_one(code, tok, net, dev, win, context=None):
    """Gợi ý dòng cho MỘT hàm, một lượt encoder (localize_lines dùng): -> (prob fp32, n, starts, truncated, điểm dòng).
    Lô = win["chunk"] (score() cập nhật theo batch_size hạ tầng)."""
    f = tokenize_all([code or ""], tok, win, [context])[0]
    L, p = _lines_A(f, code or "", tok, net, dev, win)
    return p, int(f.n), list(f.starts), bool(f.truncated), L


def score(codes, tok, model, dev, win, chunk=16, contexts=None, with_lines=False):
    """chunk = batch_size của aiws_infer (hạ tầng giảm một nửa khi hết VRAM rồi chấm lại) -> lô cửa sổ window_chunk().
    Ghi lại vào win["chunk"] để gợi ý dòng (localize_lines) dùng cùng cỡ lô."""
    if not codes:
        return []
    win["chunk"] = window_chunk(chunk)
    codes = [c or "" for c in codes]
    fs = tokenize_all(codes, tok, win, contexts)
    P, A = _probs(fs, tok, model, dev, win)
    offs = tok(codes, add_special_tokens=False, truncation=False, return_offsets_mapping=True)["offset_mapping"]
    out = []
    for i, f in enumerate(fs):
        o = _Offs(offs[i])
        o.body = int(f.W)
        best = np.full(len(GROUPS), int(np.argmax(A[i])))      # MIL: một α cho cả 6 nhóm
        row = (P[i], best, int(f.n), list(f.starts), bool(f.truncated), o)
        if with_lines:
            row = row + (_lines_A(f, codes[i], tok, model, dev, win)[0],)
        out.append(row)
    return out


def window_lines(code, offsets, start, n, base_line, pin=0):
    if n == 0:
        return base_line, base_line
    body = getattr(offsets, "body", BODY)
    a = offsets[start][0]
    b = offsets[min(start + body, n) - 1][1]
    return base_line + code[:a].count("\n"), base_line + code[:b].count("\n")
