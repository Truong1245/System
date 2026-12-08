"""MOT dich vu GPU cho ca CHAM DIEM + GIAI THICH CodeBERT (thu phuong an VPS GPU 2 GB) - chay tren laptop.

Nap model MOT LAN (models\\ACTIVE.txt, vd V15) roi phuc vu 2 cong tu cung 1 tien trinh, cung 1 ban model tren VRAM:
  :8090  GET /health, POST /v1/predict  - cham diem cho worker (NGUYEN aiws_infer.make_handler + aiws_gpu_serve /health)
  :8091  GET /health, POST /v1/score    - cham lai cho phan giai thich (NGUYEN aiws_explain_serve.make_handler)
Pipeline KHONG phai doi gi (van goi 2 cong nhu cu).

Dung GPU LAN LUOT: 1 khoa GPU chung - moi luc chi 1 yeu cau (cham diem HOAC giai thich). Cham xong -> giai phong bo nho
tam (torch.cuda.empty_cache) -> nhuong GPU cho giai thich. Worker von goi giai thich SAU khi cham diem xong.
Gioi han VRAM de thu VPS: AIWS_GPU_MEM_GB (mac dinh 2) = tong ca tien trinh (bo cap phat cua PyTorch duoc gioi han
= AIWS_GPU_MEM_GB - phan CUDA context do duoc). Het bo nho -> tu giam kich thuoc lo va cham lai (khong bao loi ngay).
Moi yeu cau in 1 dong: viec gi, bao nhieu ham, bao lau, VRAM dang dung / dinh / gioi han.

Khong viet lai cach cham: aiws_infer.MultiLabelInference (ban dang chay 8090) nap infer_window.py cua goi model;
phan giai thich dung aiws_ci.scoring.Scorer (ban dang chay 8091) nhung GAN vao CHINH model/tokenizer da nap
(Scorer.score chi goi iw.score(..., tok, model, dev, win) - giong het aiws_infer). Truoc khi mo cong: kiem SHA-256
checkpoint/tokenizer/run_config/thresholds + 3 script cua so truot voi locks\\<ten>.json (nhu aiws_explain_serve).
Chay: run-gpu-chung.ps1
"""
import json
import os
import sys
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path



class _Tee:                            # in ra cua so + ghi file log UTF-8 (AIWS_GPU_LOG) - ca stdout lan stderr
    def __init__(self, stream, fh):
        self.stream, self.fh = stream, fh

    def write(self, s):
        self.stream.write(s)
        if self.fh:
            self.fh.write(s)
            self.fh.flush()
        return len(s)

    def flush(self):
        self.stream.flush()


_LOGF = os.environ.get("AIWS_GPU_LOG")
_FH = open(_LOGF, "a", encoding="utf-8") if _LOGF else None
sys.stdout = _Tee(sys.__stdout__, _FH)
sys.stderr = sys.stdout                # log yeu cau cua aiws_infer (stderr) cung vao 1 luong, khong bi PowerShell bao loi do
APP = Path(__file__).resolve().parent
BASE = APP.parent
sys.path.insert(0, str(APP))

import torch  # noqa: E402

MB = 1024 * 1024
GPU = threading.Lock()                 # khoa GPU chung cho ca 2 cong
STATE = {"cap_mb": None, "ctx_mb": None, "pred_batch": None, "exp_batch": None}
EXP_LOCK = threading.Lock()
EXP = {"calls": 0, "codes": 0, "secs": 0.0, "last": 0.0, "batch": None}


def vram():
    """(dang dung boi PyTorch, dinh, tong tien trinh uoc tinh) MB."""
    if not torch.cuda.is_available():
        return 0, 0, 0
    alloc = torch.cuda.memory_allocated() / MB
    peak = torch.cuda.max_memory_reserved() / MB
    return round(alloc), round(peak), round(torch.cuda.memory_reserved() / MB + (STATE["ctx_mb"] or 0))


def log(kind, n, secs, extra=""):
    a, p, tot = vram()
    print(f"{time.strftime('%H:%M:%S')} [{kind}] {n} ham, {secs:.1f} s | VRAM dang dung {a} MB, dinh {p} MB "
          f"(+context {STATE['ctx_mb']} MB) / gioi han {STATE['cap_mb']} MB{extra}", flush=True)


def is_oom(e):
    return isinstance(e, getattr(torch.cuda, "OutOfMemoryError", ())) or "out of memory" in str(e).lower()


def set_cap():
    gb = float(os.environ.get("AIWS_GPU_MEM_GB", "2"))
    if not torch.cuda.is_available():
        raise SystemExit("Khong co CUDA - dich vu chung chi chay GPU")
    torch.cuda.init()
    free0, total = torch.cuda.mem_get_info()
    torch.zeros(1, device="cuda")            # tao CUDA context de do
    free1, _ = torch.cuda.mem_get_info()
    ctx = max(0, (free0 - free1) / MB)
    ctx = ctx if ctx > 50 else 300            # Windows doi khi do khong ra -> uoc 300 MB
    cap = gb * 1024 - ctx
    if cap < 512:
        raise SystemExit(f"AIWS_GPU_MEM_GB={gb} qua nho (context da {ctx:.0f} MB)")
    torch.cuda.set_per_process_memory_fraction(min(1.0, cap * MB / total), 0)
    STATE.update(cap_mb=round(gb * 1024), ctx_mb=round(ctx))
    print(f"Gioi han VRAM tien trinh: {gb} GB (PyTorch toi da {cap:.0f} MB + CUDA context ~{ctx:.0f} MB); "
          f"GPU {torch.cuda.get_device_name(0)} tong {total / MB:.0f} MB", flush=True)


def main():
    token = os.environ.get("AIWS_API_TOKEN", "").strip()
    if len(token) < 16:
        raise SystemExit("Thieu AIWS_API_TOKEN")
    host = os.environ.get("AIWS_HOST", "192.168.12.1")
    name = (BASE / "models" / "ACTIVE.txt").read_text(encoding="utf-8").strip()
    mdir, lock_file = BASE / "models" / name, BASE / "locks" / f"{name}.json"
    if not lock_file.is_file():
        raise SystemExit(f"Thieu {lock_file} (model-lock cho phan giai thich)")
    set_cap()

    import aiws_gpu_serve                   # them checkpoint_sha256 + gpu_name vao /health (nhu 8090 cu)
    import aiws_infer as A
    import aiws_explain_serve as X
    from aiws_ci import common as C
    from aiws_ci.scoring import Scorer, check_window_scripts, inference_of
    assert aiws_gpu_serve.A is A

    lock = json.loads(lock_file.read_text(encoding="utf-8"))
    files = lock.get("files") or {}
    for rel in X.CHECK:                     # cung danh sach file aiws_explain_serve kiem
        if files.get(rel) and C.sha256_file(mdir / rel) != files[rel]:
            raise SystemExit(f"SHA-256 lech: {rel} (model {mdir} khac {lock_file})")
    bad = check_window_scripts(mdir, lock)
    if bad:
        raise SystemExit("; ".join(bad))

    # ---- nap model MOT LAN (dung ban aiws_infer dang chay 8090)
    pb = int(os.environ.get("AIWS_PREDICT_BATCH", "8"))
    t0 = time.time()
    eng = A.make_engine(str(mdir), "cuda", pb)
    if getattr(eng, "window", None) is None or not str(eng.device).startswith("cuda"):
        raise SystemExit(f"Can model doc theo cua so truot tren cuda (inference={eng.info().get('inference')}, device={eng.device})")
    if [C.canon_class(g) for g in eng.iw.GROUPS] != C.GROUPS:
        raise SystemExit(f"thu tu nhom cua goi model {eng.iw.GROUPS} khac aiws_ci common.GROUPS")
    torch.cuda.empty_cache()
    print(f"Da nap {name} 1 lan trong {time.time() - t0:.1f} s", flush=True)
    log("nap model", 0, time.time() - t0)

    # ---- Scorer cua phan giai thich GAN vao chinh model vua nap (KHONG nap ban thu 2)
    sc = Scorer.__new__(Scorer)
    sc.torch, sc.mdir, sc.lock = torch, mdir, lock
    sc.inf = inference_of(lock)
    sc.mode = sc.inf["mode"]
    if sc.mode != "window":
        raise SystemExit(f"lock {lock_file} khong phai che do window")
    sc.iw, sc.tok, sc.net, sc.dev, sc.win, sc.body = eng.iw, eng.tok, eng.model, eng.dev, eng.win, eng.iw.BODY

    # ---- cham diem (8090): khoa GPU, tu giam lo khi het bo nho, giai phong bo nho tam sau moi lan
    STATE["pred_batch"] = pb
    orig_report = eng.report

    def report(units, extra=None):
        with GPU:
            t = time.time()
            try:
                while True:
                    try:
                        out = orig_report(units, extra)
                        break
                    except Exception as e:  # noqa: BLE001
                        if not is_oom(e) or eng.batch_size <= 1:
                            raise
                        torch.cuda.empty_cache()
                        eng.batch_size = max(1, eng.batch_size // 2)
                        STATE["pred_batch"] = eng.batch_size
                        print(f"   het VRAM khi cham diem -> giam lo con {eng.batch_size}, cham lai", flush=True)
                log("cham diem", len(units), time.time() - t, f" | lo {eng.batch_size}")
                return out
            finally:
                torch.cuda.empty_cache()      # nhuong GPU sach cho phan giai thich
    eng.report = report

    # ---- giai thich (8091): goi CHINH Scorer.score; khoa GPU do handler cua aiws_explain_serve giu (X.GPU = GPU)
    raw_score = Scorer.score

    def score(codes, batch=8, start_lines=None):
        b = min(batch, STATE["exp_batch"] or batch)
        t = time.time()
        while True:
            try:
                out = raw_score(sc, codes, b, start_lines)
                break
            except Exception as e:  # noqa: BLE001
                if not is_oom(e) or b <= 1:
                    raise
                torch.cuda.empty_cache()
                b = max(1, b // 2)
                STATE["exp_batch"] = b
                print(f"   het VRAM khi giai thich -> giam lo con {b}, cham lai", flush=True)
        with EXP_LOCK:                        # gom thong ke 1 dot giai thich (in khi het yeu cau > 3 s)
            EXP["calls"] += 1
            EXP["codes"] += len(codes)
            EXP["secs"] += time.time() - t
            EXP["last"] = time.time()
            EXP["batch"] = b
        return out
    sc.score = score

    def summary():                          # 1 dong cho moi dot giai thich (thay vi 1 dong / ham)
        while True:
            time.sleep(1)
            with EXP_LOCK:
                if EXP["calls"] and time.time() - EXP["last"] > 3:
                    c, n, secs, b = EXP["calls"], EXP["codes"], EXP["secs"], EXP["batch"]
                    EXP.update(calls=0, codes=0, secs=0.0)
                else:
                    continue
            torch.cuda.empty_cache()
            log("giai thich", c // 2 if c > 1 else c, secs,
                f" ({c} lan cham, {n} doan code ke ca bien the che khoi) | lo {b}")
    threading.Thread(target=summary, daemon=True, name="tong-ket").start()

    X.GPU = GPU                             # handler 8091 khoa bang CHINH khoa nay
    gpu_name = torch.cuda.get_device_name(0)
    info = {"ok": True, "service": "aiws-explain-gpu", "model": lock.get("name"), "mode": sc.mode,
            "checkpoint": files.get("checkpoint/model.safetensors"), "device": str(sc.dev), "gpu_name": gpu_name,
            "load_seconds": round(time.time() - t0, 1), "shared_with_8090": True,
            "vram_limit_mb": STATE["cap_mb"]}
    with GPU:                               # tu thu 1 ham nhu aiws_explain_serve
        p = sc.score(["def f(u, p):\n    password = 'admin123'\n    return u == 'root' and p == password\n"], 8, [1])[0]
    print(json.dumps({**info, "self_test_probs": [round(x, 4) for x in p["probs"]]}, ensure_ascii=False), flush=True)

    s1 = ThreadingHTTPServer((host, 8090), A.make_handler(eng, token))
    s2 = ThreadingHTTPServer((host, 8091), X.make_handler(sc, info, token, max(1, int(os.environ.get("AIWS_EXPLAIN_MAX_BATCH", "8")))))
    threading.Thread(target=s2.serve_forever, daemon=True, name="8091").start()
    print(f"GPU CHUNG: http://{host}:8090 (cham diem) + http://{host}:8091 (giai thich) - model {name}, 1 ban tren VRAM. "
          f"Ctrl+C de dung.", flush=True)
    try:
        s1.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
