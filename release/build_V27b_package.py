#!/usr/bin/env python3
"""Phase 3 – dựng gói model_V27b (máy bạn, không cần GPU). Không đụng test.
V27b = gói model_V27 (checkpoint, ngưỡng T1, khối ngữ cảnh, val_probs, line_display – GIỮ NGUYÊN) + bộ điều hợp
src/ (infer_window.py, localize_lines.py) đã qua verify_V27b.py (TỔNG ĐẠT).
  python build_V27b_package.py
-> model_V27b/ (gói đầy đủ, để kiểm), to_dataset/patch_V27b/ (chỉ file đổi + SHA256SUMS_V27b.txt; Dataset ghép từ bản V27
   đã có, không gửi lại checkpoint), to_pipeline/ (locks/V27b.json, app/aiws_infer.py, config/gate_5x5.json = như V27).
Một ngưỡng/nhóm (T1), không file mức Mạnh/Yếu, không lượt 2, vùng 5 dòng."""
import datetime
import hashlib
import json
import os
import shutil
import sys

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", "..", "..", ".."))
V27 = os.path.normpath(os.path.join(HERE, "..", "V27_infra"))
SRC_PKG = os.path.join(V27, "model_V27")
SUMS_V27 = os.path.join(V27, "to_dataset", "SHA256SUMS_V27.txt")
TP_V27 = os.path.join(V27, "to_pipeline")
VAL = os.path.join(ROOT, "dataset", "v2.8", "val.jsonl")
OUT = os.path.join(HERE, "model_V27b")
GROUPS = ["PATH_TRAVERSAL", "XSS", "OS_COMMAND_INJECTION", "SQL_INJECTION", "INSECURE_AUTHENTICATION",
          "HARDCODED_CREDENTIALS"]
G_SHORT = ["PATH", "XSS", "OS", "SQL", "AUTH", "HARD"]
NEW_SCRIPTS = ("infer_window.py", "localize_lines.py")
SAME_SCRIPTS = ("train_codebert_win.py", "eval_utils.py", "tokenize_v26.py")
FORBIDDEN = ("thresholds_np_candidates.json", "thresholds_f1_train.json")     # có -> hạ tầng bật lại Mạnh/Yếu
EXPECT_PIPE = {"app/aiws_infer.py": "440ba5e9", "config/gate_5x5.json": "128ed46a"}
VAL_SHA = "da97ded5d2e3b8a5b736a236bfc5ce5bb695eea47ca06e747de92af8efa2fb7b"


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def main():
    # 0. verify Phase 2 phải ĐẠT và chạy SAU lần sửa cuối của src/
    vj = os.path.join(HERE, "verify_V27b.json")
    v = json.load(open(vj, encoding="utf-8"))
    if not all(v["pass"].values()):
        sys.exit(f"verify_V27b.json chưa ĐẠT: {v['pass']}")
    for f in NEW_SCRIPTS:
        if os.path.getmtime(os.path.join(HERE, "src", f)) > os.path.getmtime(vj):
            sys.exit(f"src/{f} sửa sau lần verify -> chạy lại verify_V27b.py")
    # 1. gói V27 nguồn đúng như đã phát hành
    base = {}
    for line in open(SUMS_V27, encoding="utf-8"):
        s, rel = line.split()
        rel = rel.split("/", 1)[1]
        if sha(os.path.join(SRC_PKG, rel)) != s:
            sys.exit(f"model_V27/{rel} khác bản đã phát hành V27")
        base[rel] = s
    for f in SAME_SCRIPTS:
        if sha(os.path.join(HERE, "src", f)) != base[f"scripts/{f}"]:
            sys.exit(f"src/{f} khác gói V27 (phải giữ nguyên)")
    if sha(VAL) != VAL_SHA:
        sys.exit("val.jsonl khác bản khóa")
    for d in (OUT, os.path.join(HERE, "to_dataset"), os.path.join(HERE, "to_pipeline")):
        if os.path.exists(d):
            sys.exit(f"Đã có {d} - dời vào _to_delete rồi chạy lại")

    # 2. chép gói, thay 2 script, bỏ KHOA_V27.json
    shutil.copytree(SRC_PKG, OUT, ignore=shutil.ignore_patterns("KHOA_V27.json", "__pycache__"))
    for f in NEW_SCRIPTS:
        shutil.copy(os.path.join(HERE, "src", f), os.path.join(OUT, "scripts", f))

    # 3. kiểm một ngưỡng = T1 đã chốt test; không file mức; vùng 5 dòng
    tau = json.load(open(os.path.join(OUT, "thresholds.json"), encoding="utf-8"))
    t1 = json.load(open(os.path.join(OUT, "np_thresholds_v26_t1.json"), encoding="utf-8"))["main"]["T1_weak"]
    for g, s in zip(GROUPS, G_SHORT):
        if abs(float(tau[g]) - float(t1[s])) > 1e-9:
            sys.exit(f"thresholds.json {g} {tau[g]} khác T1 {t1[s]}")
    for root, _, fs in os.walk(OUT):
        for f in fs:
            if f in FORBIDDEN or "xacminh" in f.lower():
                sys.exit(f"gói có {f} -> hạ tầng sẽ bật mức Mạnh/Yếu hoặc lượt 2")
    ld = json.load(open(os.path.join(OUT, "line_display.json"), encoding="utf-8"))
    assert ld["method"] == "alpha_attention" and ld["region_lines"] == 5, ld
    # mốc worker: macro-F1 val TRONG MẪU tại T1 (= metrics_val.json của V27, ngưỡng không đổi)
    recs = [json.loads(l) for l in open(VAL, encoding="utf-8")]
    Y = np.array([r["label_vector"] for r in recs]) == 1
    P = np.load(os.path.join(OUT, "val_probs.npy"))
    F = P >= np.array([tau[g] for g in GROUPS])
    f1 = []
    for j in range(6):
        tp, fp, fn = int((F[:, j] & Y[:, j]).sum()), int((F[:, j] & ~Y[:, j]).sum()), int((~F[:, j] & Y[:, j]).sum())
        p = tp / (tp + fp) if tp + fp else 0.0
        r = tp / (tp + fn) if tp + fn else 0.0
        f1.append(round(2 * p * r / (p + r), 4) if p + r else 0.0)
    macro = round(float(np.mean(f1)), 4)
    fa = round(float(F[~Y.any(1)].any(1).mean()), 4)
    mv = json.load(open(os.path.join(OUT, "metrics_val.json"), encoding="utf-8"))
    if abs(mv["macro_f1"] - macro) > 1e-4:
        sys.exit(f"metrics_val.json macro_f1 {mv['macro_f1']} khác tính lại {macro}")

    # 4. run_config + KHOA_V27b
    cfg = json.load(open(os.path.join(OUT, "run_config.json"), encoding="utf-8"))
    cfg.update({"deploy": "V27b", "adapter": "infer-v27b-1",
                "adapter_note": "V27b = checkpoint/nguong V27; sdpa, attention <s> tu tinh, lo cua so = min(16, 2*batch), "
                                "clone vector <s> (VRAM khong tang theo so cua so)"})
    json.dump(cfg, open(os.path.join(OUT, "run_config.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    files = {}
    for d, _, fs in os.walk(OUT):
        for f in sorted(fs):
            p = os.path.join(d, f)
            files[os.path.relpath(p, OUT).replace(os.sep, "/")] = sha(p)
    now = datetime.datetime.now().isoformat(timespec="seconds")
    khoa = {"model": "V27b", "base": "V27", "base_khoa_sha256": base["KHOA_V27.json"], "run": "V27", "seed": 42,
            "architecture": "CodeBERT + BiGRU + Gated Attention MIL (V26-MIL)", "created": now, "dataset_version": "v2.8",
            "thresholds": tau, "threshold_policy": "1 nguong/nhom = T1 (np_thresholds_v26_t1.json), da chot test 07/12",
            "val_in_sample": {"macro_f1": macro, "false_alarm": fa},
            "val_out_of_sample": {"macro_f1": 0.503, "false_alarm": 0.215},
            "test": {"macro_f1": 0.453, "false_alarm": 0.196, "pr_auc": 0.397, "scored": "2026-12-07T20:21:54",
                     "note": "checkpoint + nguong khong doi; V27b khop xac suat val tuyet doi (verify_V27b [1])"},
            "verify_V27b": {"pass": v["pass"], "val_batch8": v["val_batch8"], "lines": v["lines"],
                            "vram_peak_mb": (v.get("vram") or {}).get("peak_mb"), "transformers": v["transformers"]},
            "levels": "none (1 nguong/nhom)", "verify_pass2": "none",
            "line_display": {"method": "alpha_attention", "region_lines": 5}, "files": files}
    json.dump(khoa, open(os.path.join(OUT, "KHOA_V27b.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    allf = dict(files)
    allf["KHOA_V27b.json"] = sha(os.path.join(OUT, "KHOA_V27b.json"))
    changed = sorted(k for k in allf if base.get(k) != allf[k])
    unchanged = sorted(k for k in allf if base.get(k) == allf[k])

    # 5. to_dataset: chỉ file đổi + danh sách đầy đủ
    TD = os.path.join(HERE, "to_dataset")
    for k in changed:
        os.makedirs(os.path.dirname(os.path.join(TD, "patch_V27b", k)), exist_ok=True)
        shutil.copy(os.path.join(OUT, k), os.path.join(TD, "patch_V27b", k))
    with open(os.path.join(TD, "SHA256SUMS_V27b.txt"), "w", newline="\n") as fh:
        fh.write("".join(f"{allf[k]}  {k}\n" for k in sorted(allf)))
    with open(os.path.join(TD, "BASE_FROM_V27.txt"), "w", newline="\n") as fh:   # file lấy nguyên từ bản V27 trên Dataset
        fh.write("".join(f"{allf[k]}  {k}\n" for k in unchanged))
    with open(os.path.join(TD, "SHA256SUMS_patch.txt"), "w", newline="\n") as fh:
        fh.write("".join(f"{allf[k]}  patch_V27b/{k}\n" for k in changed))

    # 6. to_pipeline: lock mới; aiws_infer + gate như V27 (đã duyệt)
    TP = os.path.join(HERE, "to_pipeline")
    for sub in ("app", "locks", "config"):
        os.makedirs(os.path.join(TP, sub))
    for rel, s8 in EXPECT_PIPE.items():
        src = os.path.join(TP_V27, rel)
        if sha(src)[:8] != s8:
            sys.exit(f"{src} không phải {s8}")
        shutil.copy(src, os.path.join(TP, rel))
    lock = json.load(open(os.path.join(TP_V27, "locks", "V27.json"), encoding="utf-8"))
    lock.update({"name": "V27b", "package": "model_V27b", "model": "V27b", "packed_at": now, "files": allf,
                 "val_macro_f1": macro, "val_false_alarm": fa, "thresholds": tau,
                 "script_sha256": {f"scripts/{f}": allf[f"scripts/{f}"] for f in NEW_SCRIPTS + SAME_SCRIPTS},
                 "khoa_goc_sha256": allf["KHOA_V27b.json"],
                 "ghi_chu": "V27b = checkpoint + nguong T1 cua V27 (test 07/12: macro-F1 0.453), 1 nguong/nhom, khong luot 2, "
                            "vung 5 dong. Sua bo dieu hop chong OOM GPU 2 GB (infer-v27b-1): sdpa, attention <s> tu tinh, "
                            "lo cua so = min(16, 2*batch), clone vector <s>. Xac suat val khop V27 tuyet doi."})
    json.dump(lock, open(os.path.join(TP, "locks", "V27b.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    with open(os.path.join(TP, "SHA256SUMS_pipeline.txt"), "w", newline="\n") as fh:
        for rel in ("app/aiws_infer.py", "locks/V27b.json", "config/gate_5x5.json"):
            fh.write(f"{sha(os.path.join(TP, rel))}  {rel}\n")
    print(f"model_V27b: {len(allf)} file, đổi {len(changed)}: {changed}")
    print(f"mốc worker macro-F1 val trong mẫu {macro} (báo nhầm {fa}) | KHOA_V27b {allf['KHOA_V27b.json'][:8]} "
          f"| lock {sha(os.path.join(TP, 'locks', 'V27b.json'))[:8]}")


if __name__ == "__main__":
    main()
