#!/usr/bin/env python3
"""Phase 2 – kiểm bộ điều hợp V27b (src/) với checkpoint + ngưỡng V27 đã chốt (../V27_infra/model_V27). Không đụng test.
  [1] Xác suất TOÀN BỘ val với batch_size hạ tầng 8 (mặc định -> lô cửa sổ 16) so val_probs.npy của gói
      (= lúc chấm val/test): ĐẠT nếu max|Δ| < 1e-2 và 0 quyết định đổi tại T1 (thresholds.json).
  [2] Gợi ý dòng: attention <s> tự tính (V27b) so attention eager (cách V27) trên --n-lines hàm nhiều cửa sổ nhất:
      ĐẠT nếu max|Δ điểm dòng| ≤ 1e-4 và vùng 5 dòng giống nhau 100%. Kèm: trùng line_hints_v26 (phương án A).
  [3] Giả lập GPU nhỏ (--cap-gb, mặc định 1.5 GB cho bộ cấp phát PyTorch): hàm dài nhất val + hàm tổng hợp --synth-windows
      cửa sổ, batch hạ tầng 8/4/2 (lô 16/8/4): xác suất + gợi ý dòng. ĐẠT nếu không OOM và VRAM đỉnh (batch 8) hàm tổng hợp ≤ hàm dài nhất × 1.15
      (bộ nhớ không tăng theo số cửa sổ). Tham khảo: adapter V27 cũ (eager) cùng giới hạn.
  [4] Khi hạ tầng đã giảm lô (batch 4 -> lô 8 toàn val; batch 2 -> lô 4, --n-sub hàm dài nhất): lệch fp16 do đệm,
      ĐẠT nếu quyết định đổi ≤ 0.2% (chuẩn verify V27) – chỉ xảy ra sau khi đã hết VRAM.
Chạy (máy Windows có GPU, thư mục này):
  python verify_V27b.py
  python verify_V27b.py --cap-gb 1.5 --synth-windows 120
  python verify_V27b.py --pkg model_V27b      (Phase 3: kiểm GÓI đã đóng, script nạp từ model_V27b/scripts như aiws_infer)
Kết quả: verify_V27b.json, mã thoát 0 = cả 4 ĐẠT.
"""
import argparse
import importlib.util
import json
import os
import sys
import time

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", "..", "..", ".."))
PKG = os.path.normpath(os.path.join(HERE, "..", "V27_infra", "model_V27"))
SRC = os.path.join(HERE, "src")
OLD_SRC = os.path.normpath(os.path.join(HERE, "..", "V27_infra", "src"))


def mod(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def probs(iw, codes, ctxs, tok, net, dev, win, chunk):
    res = iw.score(codes, tok, net, dev, win, chunk, ctxs)
    return np.stack([r[0] for r in res]), [len(r[3]) for r in res]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--val", default=os.path.join(ROOT, "dataset", "v2.8", "val.jsonl"))
    ap.add_argument("--hints", default=os.path.join(ROOT, "runs", "V27", "line_hints_v26.json"))
    ap.add_argument("--n-lines", type=int, default=50)
    ap.add_argument("--n-sub", type=int, default=200)
    ap.add_argument("--cap-gb", type=float, default=1.5)
    ap.add_argument("--synth-windows", type=int, default=120)
    ap.add_argument("--skip-old", action="store_true", help="bỏ phần tham khảo adapter V27 cũ ở [3]")
    ap.add_argument("--pkg", default=None, help="kiểm gói đã đóng: checkpoint/ngưỡng/script đều lấy từ gói này")
    a = ap.parse_args()
    global PKG, SRC
    out_name = "verify_V27b.json"
    if a.pkg:
        PKG = os.path.abspath(a.pkg)
        SRC = os.path.join(PKG, "scripts")
        out_name = "verify_V27b_pkg.json"
    sys.dont_write_bytecode = True
    import torch
    sys.path.insert(0, SRC)
    iw = mod("v27b_infer_window", os.path.join(SRC, "infer_window.py"))
    ll = mod("v27b_localize_lines", os.path.join(SRC, "localize_lines.py"))
    M = iw.M
    rep = {"adapter": iw.VERSION, "pkg": PKG, "torch": torch.__version__}
    import transformers
    rep["transformers"] = transformers.__version__
    t0 = time.time()
    tok, net, dev, th, win = iw.load(PKG)
    rep["attn"] = win.get("attn")
    print(f"Nạp {iw.VERSION} ({rep['attn']}) trên {dev} ({time.time() - t0:.1f}s) | transformers {rep['transformers']}")
    print(f"T1 = {np.round(th, 4).tolist()}")
    recs = [json.loads(l) for l in open(a.val, encoding="utf-8")]
    cx = {}
    for l in open(os.path.join(PKG, "context", "ctx_val.jsonl"), encoding="utf-8"):
        d = json.loads(l)
        cx[d["id"]] = d.get("payload")
    ref = np.load(os.path.join(PKG, "val_probs.npy"))
    codes, ctxs = [r["code"] for r in recs], [cx.get(r["id"]) for r in recs]
    D = ref >= th

    # ---------------- [1] + [4]
    P = {}
    for bs in (8, 4):
        t0 = time.time()
        P[bs], nw = probs(iw, codes, ctxs, tok, net, dev, win, bs)
        d = float(np.abs(P[bs] - ref).max())
        fl = int(((P[bs] >= th) != D).sum())
        rep[f"val_batch{bs}"] = {"lo": iw.window_chunk(bs), "max_abs": d, "flips": fl, "cells": int(P[bs].size),
                                 "s": round(time.time() - t0, 1)}
        print(f"[{'1' if bs == 8 else '4'}] batch {bs} (lô {iw.window_chunk(bs)}): {len(recs)} hàm val "
              f"({time.time() - t0:.0f}s, N max {max(nw)}): max|Δ| {d:.2e}, đổi quyết định {fl}/{P[bs].size}")
    ok1 = rep["val_batch8"]["max_abs"] < 1e-2 and rep["val_batch8"]["flips"] == 0
    print(f"[1] -> {'ĐẠT' if ok1 else 'KHÔNG ĐẠT'}")
    order = sorted(range(len(recs)), key=lambda i: -nw[i])
    sub = order[:a.n_sub]
    P4, _ = probs(iw, [codes[i] for i in sub], [ctxs[i] for i in sub], tok, net, dev, win, 2)
    f16_8 = int(((P[8] >= th) != (P[4] >= th)).sum())
    f16_4 = int(((P[8][sub] >= th) != (P4 >= th)).sum())
    d16_4 = float(np.abs(P[8][sub] - P4).max())
    rep["chunk_reduced"] = {"flips_lo16_lo8": f16_8, "flips_lo16_lo4_sub": f16_4, "max_abs_lo16_lo4_sub": d16_4,
                            "n_sub": len(sub)}
    ok4 = f16_8 <= 0.002 * P[8].size and f16_4 <= 0.002 * P4.size
    print(f"[4] hạ tầng giảm lô: lô 16↔8 đổi {f16_8}/{P[8].size}; lô 16↔4 ({len(sub)} hàm dài nhất) đổi {f16_4}, "
          f"max|Δ| {d16_4:.2e} -> {'ĐẠT' if ok4 else 'KHÔNG ĐẠT'}")

    # ---------------- [2]
    from transformers import AutoModel
    enc_e = AutoModel.from_pretrained(os.path.join(PKG, "checkpoint"), add_pooling_layer=False,
                                      attn_implementation="eager")
    net_e = M.MILNet(enc_e, head=net.head).to(dev).eval()
    sys.path.insert(0, OLD_SRC)
    old = mod("v27_old_infer_window", os.path.join(OLD_SRC, "infer_window.py"))
    sys.path.remove(OLD_SRC)
    H = {h["id"]: h for h in json.load(open(a.hints, encoding="utf-8"))["functions"]}
    pick = order[:a.n_lines]
    wl = dict(win, chunk=8)
    dmax, same_e, same_h, n_h = 0.0, 0, 0, 0
    for i in pick:
        code = codes[i]
        f = iw.tokenize_all([code], tok, wl, [ctxs[i]])[0]
        Lb, _p = iw._lines_A(f, code, tok, net, dev, wl)
        La = old._lines_A(f, code, tok, net_e, dev, wl)
        dmax = max(dmax, float(np.abs(Lb - La).max()))
        el = iw.eligible_lines(code)
        same_e += int(iw.best_regions(Lb, el) == iw.best_regions(La, el))
        # đường aiws_infer: localize_lines.explain_function + select_lines
        Bd = {"tok": tok, "model": net, "dev": dev, "th": None, "win": wl, "head": None, "blocks": {}}
        o = ll.explain_function(code, 0, Bd, ["alpha_attention"], context=ctxs[i])
        h = H.get(recs[i]["id"])
        if h and h.get("A", {}).get("regions_file_lines"):
            cand = [j for j, x in enumerate(code.splitlines()) if x.strip()]
            shown = ll.select_lines(o["scores"]["alpha_attention"], cand, 0.0, 5)
            base = int(recs[i].get("start_line") or 1)
            got = [base + shown[0], base + shown[-1]] if shown else None
            n_h += 1
            same_h += int(got == h["A"]["regions_file_lines"][0])
    del net_e, enc_e
    if dev.type == "cuda":
        torch.cuda.empty_cache()
    rep["lines"] = {"n": len(pick), "max_abs": dmax, "region_same_eager": same_e, "hints_same": same_h, "hints_n": n_h}
    ok2 = dmax <= 1e-4 and same_e == len(pick)
    print(f"[2] {len(pick)} hàm nhiều cửa sổ nhất: max|Δ điểm dòng| {dmax:.2e}, vùng giống eager {same_e}/{len(pick)}; "
          f"trùng line_hints_v26 {same_h}/{n_h} -> {'ĐẠT' if ok2 else 'KHÔNG ĐẠT'}")

    # ---------------- [3]
    ok3, mem = True, {}
    if dev.type != "cuda":
        print("[3] bỏ qua (không có GPU)")
        rep["vram"] = None
    else:
        total = torch.cuda.get_device_properties(0).total_memory
        frac = min(1.0, a.cap_gb * 2 ** 30 / total)
        torch.cuda.empty_cache()
        torch.cuda.set_per_process_memory_fraction(frac, 0)
        longest = order[0]
        base_code = codes[longest]
        synth = base_code
        while True:
            n_syn = len(iw.tokenize_all([synth], tok, win, [None])[0].starts)
            if n_syn >= a.synth_windows:
                break
            synth = synth + "\n" + base_code
        cases = {"dai_nhat_val": (base_code, ctxs[longest]), f"tong_hop_{n_syn}_cua_so": (synth, None)}

        def run(fn):
            torch.cuda.synchronize()
            torch.cuda.reset_peak_memory_stats()
            try:
                fn()
                torch.cuda.synchronize()
                return round(torch.cuda.max_memory_allocated() / 2 ** 20)
            except Exception as e:  # noqa: BLE001
                torch.cuda.empty_cache()
                return "OOM" if "out of memory" in str(e).lower() else f"{type(e).__name__}: {str(e)[:120]}"

        for name, (c, x) in cases.items():
            nwin = len(iw.tokenize_all([c], tok, win, [x])[0].starts)
            for ch in (8, 4, 2):
                def f_all(c=c, x=x, ch=ch):
                    iw.score([c], tok, net, dev, win, ch, [x])
                    ll._CACHE.clear()
                    ll.explain_function(c, 0, {"tok": tok, "model": net, "dev": dev, "win": win}, ["alpha_attention"],
                                        context=x)
                mem[f"{name}|batch{ch}"] = run(f_all)
                print(f"[3] {name} ({nwin} cửa sổ), batch {ch} (lô {iw.window_chunk(ch)}): VRAM đỉnh "
                      f"{mem[f'{name}|batch{ch}']} MB (giới hạn {a.cap_gb} GB)")
        if not a.skip_old:
            enc_o = AutoModel.from_pretrained(os.path.join(PKG, "checkpoint"), add_pooling_layer=False,
                                              attn_implementation="eager")
            net_o = M.MILNet(enc_o, head=net.head).to(dev).eval()
            del net
            torch.cuda.empty_cache()
            sys.path.insert(0, OLD_SRC)
            wo = dict(win, chunk=16)
            c, x = cases["dai_nhat_val"]
            mem["V27_cu_eager|dai_nhat_val|lo16"] = run(lambda: old.score([c], tok, net_o, dev, wo, 16, [x],
                                                                         with_lines=True))
            print(f"[3] tham khảo V27 cũ (eager, lô 16 cố định) hàm dài nhất: {mem['V27_cu_eager|dai_nhat_val|lo16']}")
        k_long, k_syn = "dai_nhat_val|batch8", f"tong_hop_{n_syn}_cua_so|batch8"
        ok3 = (isinstance(mem[k_long], int) and isinstance(mem[k_syn], int) and mem[k_syn] <= mem[k_long] * 1.15
               and all(isinstance(v, int) for k, v in mem.items() if not k.startswith("V27_cu")))
        rep["vram"] = {"cap_gb": a.cap_gb, "gpu_total_mb": round(total / 2 ** 20), "peak_mb": mem}
        print(f"[3] -> {'ĐẠT' if ok3 else 'KHÔNG ĐẠT'}")

    rep["pass"] = {"1_val": ok1, "2_lines": ok2, "3_vram": ok3, "4_chunk": ok4}
    out = os.path.join(HERE, out_name)
    json.dump(rep, open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    allok = ok1 and ok2 and ok3 and ok4
    print(f"\nTỔNG: {'ĐẠT' if allok else 'KHÔNG ĐẠT'} -> {out}")
    sys.exit(0 if allok else 1)


if __name__ == "__main__":
    main()
