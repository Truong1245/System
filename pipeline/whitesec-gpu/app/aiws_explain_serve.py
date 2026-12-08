"""Dich vu GPU cho aiws-explain (giai thich CodeBERT bang occlusion) - chay tren laptop, CANH dich vu quet :8090.

Khong viet lai cach cham diem: nap DUNG aiws_ci.scoring.Scorer cua nhom (repo AI-WhiteSec-Ci, ci/aiws_ci) voi model
trong C:\\whitesec-gpu\\models\\<ten> va model-lock.json cua kho CI (locks\\<ten>.json). Scorer -> infer_window.py cua goi
model -> tu chon cuda. Truoc khi mo cong: kiem SHA-256 checkpoint + tokenizer + run_config + thresholds + 3 script
cua so truot voi lock. Chi 1 yeu cau duoc tinh tai 1 thoi diem (GPU dung chung voi dich vu quet).

  GET  /health                       -> model, checkpoint (SHA-256 model.safetensors), device, gpu, mode
  POST /v1/score {codes, batch, start_lines, model}  -> {"results": Scorer.score(...)}   (Bearer token)

Chay:  run-explain-gpu.ps1   (bien: AIWS_API_TOKEN, AIWS_MODEL_DIR, AIWS_LOCK_FILE; tuy chon AIWS_EXPLAIN_MAX_BATCH)
"""
import argparse
import hashlib
import hmac
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from aiws_ci import common as C  # noqa: E402
from aiws_ci.scoring import Scorer  # noqa: E402

MAX_BODY = 16 * 1024 * 1024        # 1 yeu cau: toi da 16 MB JSON
MAX_CODES = 64                     # toi da 64 doan code / yeu cau (1 ham + toi da 6 bien the occlusion)
MAX_CODE = 512 * 1024              # 1 doan code toi da 512 KB
CHECK = ["checkpoint/model.safetensors", "checkpoint/config.json", "checkpoint/tokenizer.json",
         "checkpoint/tokenizer_config.json", "run_config.json", "thresholds.json"]
GPU = threading.Lock()


def load(model_dir: Path, lock_file: Path):
    lock = json.loads(lock_file.read_text(encoding="utf-8"))
    files = lock.get("files") or {}
    for rel in CHECK:
        want = files.get(rel)
        if want and C.sha256_file(model_dir / rel) != want:
            raise SystemExit(f"SHA-256 lech: {rel} (model {model_dir} khac model-lock.json {lock_file})")
    t0 = time.time()
    sc = Scorer(model_dir, lock)            # kiem SHA-256 3 script cua so truot, nap len cuda neu co
    dev = str(getattr(sc, "dev", "cpu"))
    gpu = None
    if dev.startswith("cuda"):
        import torch
        gpu = torch.cuda.get_device_name(0)
    info = {"ok": True, "service": "aiws-explain-gpu", "model": lock.get("name"), "mode": sc.mode,
            "checkpoint": files.get("checkpoint/model.safetensors"), "device": dev, "gpu_name": gpu,
            "load_seconds": round(time.time() - t0, 1)}
    return sc, info


def make_handler(sc, info, token, max_batch):
    class H(BaseHTTPRequestHandler):
        server_version = "aiws-explain-gpu"

        def log_message(self, fmt, *args):     # 1 dong / yeu cau, khong in noi dung code
            sys.stdout.write("%s %s\n" % (time.strftime("%H:%M:%S"), fmt % args))
            sys.stdout.flush()

        def send(self, code, obj):
            b = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def authed(self):
            got = self.headers.get("Authorization", "")
            return hmac.compare_digest(got.encode(), f"Bearer {token}".encode())

        def do_GET(self):
            if self.path != "/health":
                return self.send(404, {"error": "khong co"})
            if not self.authed():
                return self.send(401, {"error": "sai token"})
            self.send(200, {**info, "busy": GPU.locked()})

        def do_POST(self):
            if self.path != "/v1/score":
                return self.send(404, {"error": "khong co"})
            if not self.authed():
                return self.send(401, {"error": "sai token"})
            n = int(self.headers.get("Content-Length") or 0)
            if n <= 0 or n > MAX_BODY:
                return self.send(413, {"error": "yeu cau rong hoac qua lon"})
            try:
                req = json.loads(self.rfile.read(n))
                codes, starts = req["codes"], req.get("start_lines")
                ok = (isinstance(codes, list) and 0 < len(codes) <= MAX_CODES
                      and all(isinstance(c, str) and len(c) <= MAX_CODE for c in codes)
                      and (starts is None or (isinstance(starts, list) and len(starts) == len(codes)
                                              and all(isinstance(s, int) and s >= 1 for s in starts))))
                if not ok:
                    return self.send(400, {"error": "codes / start_lines khong hop le"})
                if req.get("model") != info["model"]:
                    return self.send(409, {"error": f"dich vu dang nap model {info['model']}"})
                batch = max(1, min(int(req.get("batch") or 8), max_batch))
            except (ValueError, KeyError, TypeError):
                return self.send(400, {"error": "JSON khong hop le"})
            with GPU:                             # 1 yeu cau / lan
                try:
                    res = sc.score(codes, batch, starts)
                except Exception as e:  # noqa: BLE001 - het bo nho GPU... -> client thu lai / quay ve CPU
                    try:
                        import torch
                        torch.cuda.empty_cache()
                    except Exception:  # noqa: BLE001
                        pass
                    return self.send(503, {"error": f"{type(e).__name__}: {str(e)[:300]}"})
            self.send(200, {"results": res})
    return H


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="192.168.12.1")
    ap.add_argument("--port", type=int, default=8091)
    ap.add_argument("--check", action="store_true", help="chi nap model + cham thu 1 ham roi thoat (khong mo cong)")
    a = ap.parse_args()
    token = os.environ.get("AIWS_API_TOKEN", "").strip()
    if len(token) < 16:
        raise SystemExit("Thieu AIWS_API_TOKEN")
    model_dir, lock_file = Path(os.environ["AIWS_MODEL_DIR"]), Path(os.environ["AIWS_LOCK_FILE"])
    sc, info = load(model_dir, lock_file)
    t0 = time.time()
    p = sc.score(["def f(u, p):\n    password = 'admin123'\n    return u == 'root' and p == password\n"], 8, [1])[0]
    info["self_test_ms"] = round((time.time() - t0) * 1000)
    print(json.dumps({**info, "self_test_probs": [round(x, 4) for x in p["probs"]]}, ensure_ascii=False))
    if a.check:
        return 0 if info["device"].startswith("cuda") else 1
    if not info["device"].startswith("cuda"):
        raise SystemExit("Khong nap duoc len GPU (device cpu) - khong mo dich vu")
    mb = max(1, int(os.environ.get("AIWS_EXPLAIN_MAX_BATCH", "8")))
    srv = ThreadingHTTPServer((a.host, a.port), make_handler(sc, info, token, mb))
    print(f"aiws-explain GPU: http://{a.host}:{a.port}  model {info['model']}  ({info['gpu_name']}). Ctrl+C de dung.",
          flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
