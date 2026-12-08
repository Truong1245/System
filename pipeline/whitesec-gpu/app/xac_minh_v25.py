"""LƯỢT 2 – KIỂM BÁO NHẦM cho V25, CHỈ DỰA DATASET (bản 2, 27/11). Chạy trong dịch vụ GPU, gọi từ
aiws_infer.MultiLabelInference.predict sau lượt 1. Tên file giữ nguyên để aiws_infer (f4285249) không phải đổi.

Chỉ xét các CỜ của lượt 1 (cặp hàm × nhóm có p >= ngưỡng α10). Không chấm lại, không xóa cờ, không nâng mức.
R2 = nhãn của k hàm TRAIN giống nhất (vector pen_mean của chính V25, cosine, trọng số = độ giống), 7 lớp: 6 nhóm + SẠCH.
So R1 (nhóm bị gắn cờ g) với R2:
  XAC_NHAN       : phiếu nhóm g >= xac_nhan_min (0.3)                    -> giữ kết quả lượt 1
  NGHI_BAO_NHAM  : phiếu nhóm g <  bao_nham_max (0.1) VÀ SẠCH dẫn đầu    -> nhiều khả năng báo nhầm hàm sạch (worker hạ mức)
  NGUOI_DUYET    : còn lại (không nghiêng rõ)                           -> cần người duyệt; dataset nghiêng nhóm khác -> goi_y_nhom
Không dùng model thứ hai, không dùng mẫu sink. Lỗi trong lượt 2 -> verify.status=error (lượt 1 nguyên vẹn).
Hàm tương tự chỉ trả ID + nhãn + độ giống (KHÔNG trả code; index có CredData)."""
import hashlib
import json
import os
import time

import numpy as np

GROUPS_FULL = ["PATH_TRAVERSAL", "XSS", "OS_COMMAND_INJECTION", "SQL_INJECTION", "INSECURE_AUTHENTICATION",
               "HARDCODED_CREDENTIALS"]
ALIASES = {"INSECURE_AUTHENTICATION": "AUTHENTICATION_WEAKNESS"}
CANON = [ALIASES.get(g, g) for g in GROUPS_FULL]
CLEAN = 6
CASES = ("XAC_NHAN", "NGUOI_DUYET", "NGHI_BAO_NHAM")          # thứ tự tăng dần mức cần chú ý
LABEL_VI = {"XAC_NHAN": "Xác nhận", "NGHI_BAO_NHAM": "Nhiều khả năng báo nhầm", "NGUOI_DUYET": "Cần người duyệt"}


def _sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def decide(V, g, xac_nhan_min=0.3, bao_nham_max=0.1):
    """V: phiếu 7 lớp (tổng 1) của 1 hàm; g: chỉ số nhóm bị gắn cờ. Trả (case, goi_y_nhom | None)."""
    top = int(np.argmax(V))
    if V[g] >= xac_nhan_min:
        return "XAC_NHAN", None
    if V[g] < bao_nham_max and top == CLEAN:
        return "NGHI_BAO_NHAM", None
    return "NGUOI_DUYET", (CANON[top] if top not in (g, CLEAN) else None)


def votes(S, Y7, k):
    """S: độ giống [n, N]; Y7: nhãn 7 lớp đã chuẩn hóa [N, 7] -> (V [n, 7], chỉ số láng giềng [n, k])."""
    nb = np.argsort(-S, 1)[:, :k]
    w = np.maximum(np.take_along_axis(S, nb, 1), 0)
    V = (w[:, :, None] * Y7[nb]).sum(1)
    return V / (V.sum(1, keepdims=True) + 1e-12), nb


class Verifier:
    def __init__(self, vdir, eng):
        self.dir = str(vdir)
        man = json.load(open(os.path.join(self.dir, "MANIFEST.json"), encoding="utf-8"))
        bad = [k for k, v in man["files"].items() if _sha(os.path.join(self.dir, k)) != v]
        if bad:
            raise RuntimeError(f"xac minh: sha lech {bad}")
        self.p = json.load(open(os.path.join(self.dir, "params.json"), encoding="utf-8"))
        if self.p.get("method") != "dataset-knn":
            raise RuntimeError("xac minh: goi khong phai ban dataset-knn (can xacminh-v25-2)")
        self.version = self.p["version"] + "/" + _sha(os.path.join(self.dir, "MANIFEST.json"))[:12]
        ix = np.load(os.path.join(self.dir, "index.npz"))
        self.X = ix["emb"].astype(np.float32); self.Y = ix["y"].astype(np.float32); self.ids = ix["ids"]
        Y7 = np.concatenate([self.Y, (self.Y.sum(1) == 0)[:, None]], 1)
        self.Y7 = Y7 / Y7.sum(1, keepdims=True)
        self.eng, self.iw = eng, getattr(eng, "iw", None)
        if self.iw is not None and "contexts" not in __import__("inspect").signature(self.iw.score).parameters:
            raise RuntimeError("xac minh can goi model V25 (infer_window ho tro contexts)")
        self.k = int(self.p["k"]); self.xn = float(self.p["xac_nhan_min"]); self.bn = float(self.p["bao_nham_max"])
        self.stats = {"calls": 0, "flags": 0, "seconds": 0.0}

    def info(self):
        return {"version": self.version, "method": "dataset-knn", "k": self.k, "xac_nhan_min": self.xn,
                "bao_nham_max": self.bn, "cases": list(CASES)}

    # ---------------------------------------------------------------- vector pen_mean của V25 (như nhung_v25.py)
    def _embed(self, codes, contexts, chunk=16):
        import torch
        eng, IW = self.eng, self.iw
        T, net, tok, dev, win = IW.T, eng.model, eng.tok, eng.dev, eng.win
        recs = [{"id": str(i), "code": c or "", "label_vector": [0] * 6} for i, c in enumerate(codes)]
        ctx = {str(i): ids for i, c in enumerate(contexts) if (ids := IW.context_ids(c, tok, win["reserve"]))}
        ds = T.WinDS(recs, tok, win["stride"], win["k"], ctx=ctx, mem=win["mem"], win_total=win["win_total"],
                     reserve=win["reserve"], nc_ids=win["nc"], overlap=win["overlap"])
        head = net.base.classifier
        E = [[] for _ in recs]
        cur = {f: (net.mem0.detach() if (net.k and ds.kf[f]) else None) for f in range(len(recs))}
        amp = dev.type == "cuda"
        with torch.no_grad():
            for t in range(int(max(ds.n_win))):
                act = sorted([f for f in range(len(recs)) if ds.n_win[f] > t], key=lambda f: len(ds.win[f][t]))
                for s0 in range(0, len(act), chunk):
                    grp = act[s0:s0 + chunk]
                    ids, am = T.pad([ds.win[f][t] for f in grp], tok.pad_token_id)
                    has = [cur[f] is not None for f in grp]
                    mem = torch.stack([cur[f] if cur[f] is not None else torch.zeros_like(net.mem0) for f in grp]) \
                        if any(has) else None
                    with torch.autocast(device_type=dev.type, dtype=torch.float16, enabled=amp):
                        _z, hs, mo = net(ids.to(dev), am.to(dev), mem, has, need_hs=True)
                        pen = torch.tanh(head.dense(hs[:, 0]))
                    for j, f in enumerate(grp):
                        E[f].append(pen[j].float().cpu().numpy())
                        if has[j]:
                            cur[f] = mo[j].float().detach()
        X = np.stack([np.mean(e, 0) for e in E]).astype(np.float32)
        return X / (np.linalg.norm(X, axis=1, keepdims=True) + 1e-8)

    # ---------------------------------------------------------------- áp lượt 2 lên kết quả lượt 1
    def apply(self, units, results):
        t0 = time.perf_counter()
        idx = [i for i, r in enumerate(results) if r.get("flagged_classes")]
        if not idx:
            return
        X = self._embed([units[i]["code"] for i in idx], [units[i].get("context") for i in idx])
        S = X @ self.X.T
        V, nb = votes(S, self.Y7, self.k)
        rank = {c: n for n, c in enumerate(CASES)}
        for n, i in enumerate(idx):
            r, per, worst = results[i], {}, "XAC_NHAN"
            for c in r["flagged_classes"]:
                g = CANON.index(c)
                case, hint = decide(V[n], g, self.xn, self.bn)
                per[c] = {"case": case, "label": LABEL_VI[case], "knn_share": round(float(V[n, g]), 4),
                          "clean_share": round(float(V[n, CLEAN]), 4), "goi_y_nhom": hint}
                worst = max(worst, case, key=lambda x: rank[x])
            top = nb[n][:int(self.p.get("show_neighbors", 5))]
            r["verify"] = {"status": "ok", "version": self.version, "case": worst, "label": LABEL_VI[worst],
                           "per_class": per,
                           "knn_votes": {**{CANON[j]: round(float(V[n, j]), 4) for j in range(6)},
                                         "CLEAN": round(float(V[n, CLEAN]), 4)},
                           "neighbors": [{"id": str(self.ids[m]), "sim": round(float(S[n, m]), 4),
                                          "labels": [CANON[j] for j in range(6) if self.Y[m, j]] or ["CLEAN"]}
                                         for m in top]}
        self.stats["calls"] += 1; self.stats["flags"] += sum(len(results[i]["flagged_classes"]) for i in idx)
        self.stats["seconds"] += time.perf_counter() - t0


def load_for(model_root, eng):
    """models/<ten> -> models/<ten>_xacminh (nếu có). Không có / lỗi -> None (lượt 2 tắt, lượt 1 không đổi)."""
    d = os.environ.get("AIWS_VERIFY_DIR") or (str(model_root).rstrip("/\\") + "_xacminh")
    if not os.path.isdir(d):
        return None, f"khong co {d}"
    try:
        return Verifier(d, eng), None
    except Exception as e:  # noqa: BLE001
        return None, f"{type(e).__name__}: {e}"[:300]
