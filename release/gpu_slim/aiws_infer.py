import argparse, hashlib, inspect, json, os, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

LABELS = ["SQL_INJECTION", "XSS", "OS_COMMAND_INJECTION", "PATH_TRAVERSAL", "AUTHENTICATION_WEAKNESS",
          "HARDCODED_CREDENTIALS"]
LANGUAGES = ("Python", "Java", "JavaScript", "PHP")
MAX_LEN = 512
MAX_BODY = 20 * 2 ** 20
MAX_UNITS = 2000
SCHEMA_V2 = "aiws.codebert.v2"
try:
    SCANNER_VERSION = hashlib.sha256(open(__file__, "rb").read()).hexdigest()[:12]
except Exception:
    SCANNER_VERSION = "unknown"
TEAM_GROUPS = ["PATH_TRAVERSAL", "XSS", "OS_COMMAND_INJECTION", "SQL_INJECTION", "INSECURE_AUTHENTICATION",
               "HARDCODED_CREDENTIALS"]
ALIASES = {"INSECURE_AUTHENTICATION": "AUTHENTICATION_WEAKNESS"}


def _read_json(path, default=None):
    p = Path(path)
    return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else default


def canon(name):
    return ALIASES.get(name, name)


def is_multilabel_dir(root):
    root = Path(root)
    return (root / "thresholds.json").is_file() and (root / "checkpoint" / "config.json").is_file()


class MultiLabelInference:
    def __init__(self, root, device="auto", batch_size=8):
        t0 = time.perf_counter()
        self.root = Path(root)
        cfg = _read_json(self.root / "run_config.json", {}) or {}
        self.groups = list(cfg.get("groups") or TEAM_GROUPS)
        if sorted(canon(g) for g in self.groups) != sorted(LABELS):
            raise ValueError(f"run_config.json groups khong phai 6 nhom cua de tai: {self.groups}")
        th = _read_json(self.root / "thresholds.json", {}) or {}
        missing = [g for g in self.groups if g not in th]
        if missing:
            raise ValueError(f"thresholds.json thieu nguong cho {missing}")
        self.thresholds = {canon(g): float(th[g]) for g in self.groups}
        self.max_len = int(cfg.get("max_len") or MAX_LEN)
        if not cfg.get("max_windows"):
            raise ValueError("chi ho tro model doc theo cua so (run_config.max_windows)")
        if not (self.root / "scripts" / "infer_window.py").is_file():
            raise ValueError("model doc theo cua so (run_config.max_windows) nhung thieu scripts/infer_window.py")
        self.window = {"stride": cfg.get("stride"), "max_windows": cfg.get("max_windows"), "pool": cfg.get("pool"),
                       "lse_r": cfg.get("lse_r"), "truncation": cfg.get("truncation")}
        self.context_mode = "none"
        self.verifier, self.verify_off = None, "khong ap dung"
        metrics = _read_json(self.root / "metrics_val.json", {}) or {}
        self.val_macro_f1 = metrics.get("macro_f1")
        self.meta = {"run_config": {k: cfg.get(k) for k in ("model", "max_len", "truncation", "threshold_policy",
                                                              "dataset_sha256", "versions") if k in cfg}}
        self.batch_size = batch_size
        self.lines, self._lines_s = None, 0.0
        import importlib.util
        import torch
        self.torch = torch
        sys.dont_write_bytecode = True
        spec = importlib.util.spec_from_file_location("model_infer_window", self.root / "scripts" / "infer_window.py")
        iw = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(iw)
        if [canon(g) for g in iw.GROUPS] != [canon(g) for g in self.groups]:
            raise ValueError(f"scripts/eval_utils.GROUPS {iw.GROUPS} khac run_config groups {self.groups}")
        self.iw = iw
        self.tok, self.model, self.dev, _th, self.win = iw.load(str(self.root))
        self.context_mode = "v25-block" if "contexts" in inspect.signature(iw.score).parameters else "none"
        if self.context_mode != "none" and os.environ.get("AIWS_VERIFY", "1") != "0":
            import xac_minh_v25
            self.verifier, self.verify_off = xac_minh_v25.load_for(self.root, self)
            print(f"Luot 2: {self.verifier.version if self.verifier else 'TAT - ' + str(self.verify_off)}",
                  file=sys.stderr, flush=True)
        self.device = str(self.dev)
        if int(self.model.config.num_labels) != len(self.groups):
            raise ValueError(f"model co {self.model.config.num_labels} dau ra, can {len(self.groups)}")
        self.scorer = self._win_scores
        if os.environ.get("AIWS_LINES", "1") != "0":
            self.lines = self._load_lines()
        self.load_seconds = round(time.perf_counter() - t0, 3)

    def _load_lines(self):
        ll_py = self.root / "scripts" / "localize_lines.py"
        cfg = _read_json(self.root / "line_display.json", None)
        if not cfg:
            for k in sorted(self.root.glob("KHOA_*.json")):
                cfg = (_read_json(k, {}) or {}).get("line_display")
                if cfg:
                    break
        cfg = cfg or {}
        method = cfg.get("method", "head")
        if method != "alpha_attention":
            raise ValueError(f"line_display.method {method!r}: chi ho tro 'alpha_attention' (V27)")
        if not ll_py.is_file():
            return None
        import importlib.util
        spec = importlib.util.spec_from_file_location("model_localize_lines", ll_py)
        ll = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ll)
        self._gidx = {canon(g): i for i, g in enumerate(self.groups)}
        B = {"tok": self.tok, "model": self.model, "dev": self.dev, "th": None, "win": self.win, "head": None,
             "blocks": {}}
        return {"ll": ll, "B": B, "method": method, "alpha": float(cfg.get("alpha", 0.5)),
                "max_n": int(cfg.get("max_n", 3))}

    def _suspect_lines(self, u, classes):
        L, code = self.lines, u["code"]
        lines = code.splitlines()
        base = int(u.get("start") or u.get("start_line") or 1)
        cand = [j for j, x in enumerate(lines) if x.strip()]
        out, t0 = {}, time.perf_counter()
        for c in classes:
            try:
                kw = {"context": u.get("context")} if "context" in inspect.signature(L["ll"].explain_function).parameters else {}
                o = L["ll"].explain_function(code, self._gidx[c], L["B"], [L["method"]], **kw)
                sc = o["scores"][L["method"]]
                shown = L["ll"].select_lines(sc, cand, L["alpha"], L["max_n"])
                out[c] = [{"line": base + j, "code": lines[j].strip()[:200], "score": round(float(sc[j]), 4)}
                          for j in shown]
            except Exception as e:
                out[c] = {"error": f"{type(e).__name__}: {str(e)[:200]}"}
        self._lines_s += time.perf_counter() - t0
        return out

    def _win_scores(self, codes):
        kw = {}
        if self.context_mode != "none":
            ctx = getattr(self, "_ctx", None)
            kw["contexts"] = ctx if ctx is not None and len(ctx) == len(codes) else None
        res = self.iw.score(codes, self.tok, self.model, self.dev, self.win, chunk=self.batch_size, **kw)
        self._last_trunc = [bool(r[4]) for r in res]
        self._last_windows = [len(r[3]) for r in res]
        return [[float(x) for x in r[0]] for r in res], [int(r[2]) for r in res]

    def info(self):
        return {"schema": SCHEMA_V2, "format": "multilabel_sigmoid", "labels": LABELS, "model_dir": str(self.root),
                "groups_model_order": [canon(g) for g in self.groups], "thresholds": self.thresholds,
                "threshold_levels": None, "level_thresholds": None,
                "scanner_version": SCANNER_VERSION,
                "model_val_macro_f1": self.val_macro_f1, "verifier": "none (multi-label)", "verifier_threshold": None,
                "line_hints": ({k: self.lines[k] for k in ("method", "alpha", "max_n")} if self.lines else None),
                "max_len": self.max_len, "device": self.device,
                "inference": "window", "window": self.window,
                "context_mode": self.context_mode,
                "verify": (self.verifier.info() if self.verifier is not None else {"status": "off", "reason": self.verify_off}),
                "truncation": self.window.get("truncation") or f"head {self.max_len} tokens",
                "load_seconds": self.load_seconds, "run_config": self.meta["run_config"]}

    def predict(self, units):
        units = [validate_unit(u, i) for i, u in enumerate(units)]
        if not units:
            return []
        t0 = time.perf_counter()
        self._last_trunc = self._last_windows = None
        self._lines_s = 0.0
        self._ctx = [u.get("context") for u in units]
        probs, ntok = self.scorer([u["code"] for u in units])
        t_cls = time.perf_counter() - t0
        trunc = self._last_trunc or [n > self.max_len for n in ntok]
        wins = self._last_windows or [None] * len(units)
        out = []
        for u, p, n, tr, nw in zip(units, probs, ntok, trunc, wins):
            pd = {canon(g): float(v) for g, v in zip(self.groups, p)}
            hits = sorted((c for c in LABELS if pd[c] >= self.thresholds[c]), key=lambda c: -pd[c])
            cls = hits[0] if hits else max(pd, key=pd.get)
            rec = {k: v for k, v in u.items() if k != "code"}
            rec.update({"class": cls, "prob": round(pd[cls], 6), "probabilities": {k: round(pd[k], 6) for k in LABELS},
                        "flagged_classes": hits, "flagged": bool(hits), "flag_source": "per_group_threshold",
                        "p_vulnerable": None, "tokens": n, "truncated": bool(tr), "windows": nw})
            if self.lines and hits:
                rec["suspect_lines"] = self._suspect_lines(u, hits)
            out.append(rec)
        t_v = time.perf_counter()
        if self.verifier is not None:
            try:
                self.verifier.apply(units, out)
            except Exception as e:
                for r in out:
                    if r.get("flagged_classes"):
                        r["verify"] = {"status": "error", "error": f"{type(e).__name__}: {str(e)[:200]}"}
        t_v = time.perf_counter() - t_v
        self.last_timing = {"classifier_s": round(t_cls, 3), "verifier_s": round(t_v, 3), "units": len(units),
                            "lines_s": round(self._lines_s, 3)}
        return out

    def report(self, units, extra=None):
        results = self.predict(units)
        return {"schema": SCHEMA_V2, "model": self.info(), "timing_seconds": getattr(self, "last_timing", {}),
                "summary": {"units": len(results), "flagged": sum(r["flagged"] for r in results),
                            "by_class": {c: sum(c in r["flagged_classes"] for r in results) for c in LABELS}},
                **(extra or {}), "results": results}


def make_engine(model_root=None, device="auto", batch_size=8):
    root = Path(model_root) if model_root else Path(os.environ.get("AIWS_CHECKPOINT_ROOT") or ROOT / "checkpoints")
    if not is_multilabel_dir(root):
        raise ValueError(f"{root}: khong phai goi model nhieu nhan (thieu thresholds.json / checkpoint/config.json)")
    return MultiLabelInference(root, device, batch_size)


def validate_unit(u, i=0):
    if not isinstance(u, dict):
        raise ValueError(f"unit {i}: phai la object")
    code, lang = u.get("code"), u.get("language")
    if not isinstance(code, str):
        raise ValueError(f"unit {i}: thieu 'code' (chuoi)")
    canon = {l.casefold(): l for l in LANGUAGES}
    if not isinstance(lang, str) or lang.casefold() not in canon:
        raise ValueError(f"unit {i}: 'language' phai la mot trong {LANGUAGES}")
    ctx = u.get("context")
    if ctx is not None and not (isinstance(ctx, list) and len(ctx) <= 20
                                and all(isinstance(x, str) and len(x) <= 20000 for x in ctx)):
        raise ValueError(f"unit {i}: 'context' phai la danh sach chuoi (<= 20 phan, moi phan <= 20000 ky tu)")
    return {**u, "id": str(u.get("id", i)), "language": canon[lang.casefold()]}


def make_handler(ai, token=None):
    class Handler(BaseHTTPRequestHandler):
        server_version = "aiws-infer/1"

        def _send(self, code, obj):
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _authorized(self):
            return not token or self.headers.get("Authorization", "") == f"Bearer {token}"

        def do_GET(self):
            if self.path == "/health":
                return self._send(200, {"status": "ok", **ai.info()})
            self._send(404, {"error": "not found"})

        def do_POST(self):
            if self.path != "/v1/predict":
                return self._send(404, {"error": "not found"})
            if not self._authorized():
                return self._send(401, {"error": "unauthorized"})
            try:
                n = int(self.headers.get("Content-Length") or 0)
                if n <= 0 or n > MAX_BODY:
                    return self._send(413, {"error": f"body rong hoac > {MAX_BODY} byte"})
                req = json.loads(self.rfile.read(n).decode("utf-8"))
                units = req.get("units") if isinstance(req, dict) else None
                if not isinstance(units, list) or len(units) > MAX_UNITS:
                    return self._send(400, {"error": f"can 'units' la danh sach (<= {MAX_UNITS})"})
                self._send(200, ai.report(units, {"job_id": req.get("job_id")}))
            except ValueError as e:
                self._send(400, {"error": str(e)})
            except Exception as e:
                self._send(500, {"error": f"{type(e).__name__}: {e}"})

        def log_message(self, fmt, *args):
            sys.stderr.write("[aiws-infer] " + (fmt % args) + "\n")
    return Handler


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["serve"])
    ap.add_argument("--device", default="auto")
    ap.add_argument("--batch-size", type=int, default=8)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8090)
    a = ap.parse_args(argv)
    ai = make_engine(None, a.device, a.batch_size)
    token = os.environ.get("AIWS_API_TOKEN")
    if a.host not in ("127.0.0.1", "localhost", "::1") and not token and not os.environ.get("AIWS_ALLOW_NO_TOKEN"):
        sys.exit("Nghe ngoai localhost thi dat AIWS_API_TOKEN (hoac AIWS_ALLOW_NO_TOKEN=1 neu da co lop bao ve khac)")
    print(f"aiws-infer tren http://{a.host}:{a.port}  (token: {'bat' if token else 'TAT'})", file=sys.stderr)
    ThreadingHTTPServer((a.host, a.port), make_handler(ai, token)).serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
