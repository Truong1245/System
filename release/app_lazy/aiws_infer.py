"""
aiws_infer.py - Module suy luan CodeBERT de dua vao job quet (AI-WhiteSec-CI, do an FCA26IA18).

Hai mo hinh, doc lap voi SAST:
  * Phan loai 6 lop  (models/c03_v51)              -> lop lo hong + xac suat 6 lop
  * Verifier nhi phan (models/verifier_codebert_v51) -> p_vulnerable (xac suat ham con lo hong)
"AI bao" (flagged) = p_vulnerable >= nguong verifier trong gate_config.json (0,594 chon tren val);
khong co verifier -> xac suat lop cao nhat >= codebert_threshold (giong compare_gate.normalize_codebert).

Cach dung:
  python aiws_infer.py predict --input units.json --out ai.json          # JSON {"units":[{"id","language","code"}]}
  python aiws_infer.py files --root <repo> --files app/a.py src/B.java --out ai.json   # tach ham roi du doan
  python aiws_infer.py diff  --root <repo> --base origin/main --head HEAD --out ai.json  # chi ham bi sua (git)
  python aiws_infer.py serve --host 127.0.0.1 --port 8090               # HTTP: GET /health, POST /v1/predict

Trong Python:
  from aiws_infer import CodeBertInference
  ai = CodeBertInference()                     # doc AIWS_MODEL_DIR / AIWS_VERIFIER_DIR / AIWS_GATE_CONFIG
  ai.predict([{"id": "u1", "language": "Python", "code": "def f(x): os.system(x)"}])

Ket qua moi don vi (schema "aiws.codebert.v1") xem README / docs.

v2.6 - THEM model nhieu nhan cua nhom (dataset_model: v22_sel_e8, schema "aiws.codebert.v2"):
  thu muc model co checkpoint/ (config, tokenizer, model.safetensors) + thresholds.json (+ run_config.json, metrics_val.json)
  -> 6 diem sigmoid, so voi nguong RIENG tung nhom; khong nhom nao vuot nguong -> PASS. 512 token dau, khong tien xu ly.
  Tach don vi giong luc tao dataset: ham lizard >= 2 dong + doan cap module (ngoai moi ham) 11 dong.
  python aiws_infer.py units --root /src [--exclude node_modules ...]     # in JSON cac don vi (chay trong container)
  Model cu (c03_v51 + verifier) van chay nhu truoc neu thu muc model khong co thresholds.json.

V27 (07/12/2026) - goi model V26-MIL (scripts/infer_window.py + localize_lines.py, cung giao dien V25), MOT nguong
  moi nhom (thresholds.json, khong file nguong thu hai -> khong co muc strong/weak), khong luot 2 (khong co
  models/<ten>_xacminh); goi y dong: line_display.json method "alpha_attention" (vung 5 dong, khong can line_head.pt).
v2.8 / V15 - GOI Y DONG NGHI VAN: goi model co scripts/localize_lines.py + checkpoint/line_head.pt -> moi don vi bi bao
  co them "suspect_lines" {nhom: [{line, code, score}]} (dau cham dong, toi da 3 dong). Chi la goi y, khong doi flagged.
  Tat bang bien moi truong AIWS_LINES=0.

Gate 3x3 (20/11/2026) - muc tin cay CodeBERT theo tung nhom: Cao (strong) = diem >= alpha10 (thresholds.json),
  Thap (weak) = alpha20 <= diem < alpha10 (thresholds_np_candidates.json "0.20"), Khong (none) = < alpha20.
  Lenh units tra them "not_scored": don vi CodeBERT KHONG cham (ham < 2 dong, .ts/.tsx, .min.js, file qua lon) kem ly do.
"""
import argparse, ast, hashlib, inspect, json, os, re, subprocess, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
# code_preprocess / func_extract: chi duong cu dung (HFClassifier head512, file_units cho diff/files) -> import tai cho
# (08/12/2026, V27b): che do window + lenh units (lizard) khong can hai file nay.

SCHEMA = "aiws.codebert.v1"
LABELS = ["SQL_INJECTION", "XSS", "OS_COMMAND_INJECTION", "PATH_TRAVERSAL", "AUTHENTICATION_WEAKNESS",
          "HARDCODED_CREDENTIALS"]
LANGUAGES = ("Python", "Java", "JavaScript", "PHP")
# v2.7.9 (nhom chot): 7 duoi cho 4 ngon ngu. Them .mjs/.cjs (JavaScript thuan, lizard JavaScriptReader).
# BO .ts: truoc day bi gan nham "JavaScript" trong khi model chua hoc TypeScript -> file .ts chi con Semgrep quet.
LANG_BY_EXT = {".py": "Python", ".java": "Java", ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript",
               ".cjs": "JavaScript", ".php": "PHP"}
OUT_OF_SCOPE_EXT = {".ts", ".tsx"}   # model chua hoc TypeScript: chi Semgrep quet; chi dem, khong chay CodeBERT
MAX_LEN = 512
MAX_BODY = 20 * 2 ** 20          # HTTP: toi da 20 MB moi request
MAX_UNITS = 2000                 # HTTP: toi da so don vi moi request
SCHEMA_V2 = "aiws.codebert.v2"
try:
    SCANNER_VERSION = hashlib.sha256(open(__file__, "rb").read()).hexdigest()[:12]
except Exception:  # noqa: BLE001
    SCANNER_VERSION = "unknown"
# Thu tu 6 nhom cua model nhieu nhan (train_codebert.py GROUPS); run_config.json "groups" (neu co) duoc uu tien
TEAM_GROUPS = ["PATH_TRAVERSAL", "XSS", "OS_COMMAND_INJECTION", "SQL_INJECTION", "INSECURE_AUTHENTICATION",
               "HARDCODED_CREDENTIALS"]
ALIASES = {"INSECURE_AUTHENTICATION": "AUTHENTICATION_WEAKNESS"}   # ten trong dataset_model -> ten chung ha tang
MIN_FUNC_LINES = 2               # giong add_unchanged_negatives.py --min-lines
SNIPPET_CONTEXT = 5              # giong build_creddata_hardcoded.py --context (doan module = 2*5+1 dong)

DEFAULTS = {
    "model_dir": ROOT / "checkpoints" / "c03_v51",
    "verifier_dir": ROOT / "checkpoints" / "verifier_codebert_v51",
    "gate_config": ROOT / "checkpoints" / "gate_config.json",
}


def _env_path(name, default):
    v = os.environ.get(name)
    return Path(v) if v else Path(default)


def _read_json(path, default=None):
    p = Path(path)
    return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else default


# ------------------------------------------------------------------------------------- backend Hugging Face
class HFClassifier:
    """CodeBERT da fine-tune: logic giong 05_pipeline.Classifier / 02_train_codebert.predict_probs."""

    def __init__(self, model_dir, device="auto", batch_size=8, expect_labels=None):
        import torch
        from transformers import AutoTokenizer, AutoModelForSequenceClassification
        self.torch = torch
        self.dir = Path(model_dir)
        if expect_labels is not None:
            labels = _read_json(self.dir / "labels.json")
            if labels != expect_labels:
                raise ValueError(f"{self.dir}/labels.json khong khop: {labels}")
        from code_preprocess import Preprocess  # noqa: E402 - chi model head512 doi cu
        meta = _read_json(self.dir / "run_info.json", {})
        self.meta = meta
        self.cfg = Preprocess.from_dict(meta.get("preprocess"))
        if self.cfg.sast_hints:
            raise ValueError("mo hinh huan luyen voi --sast-hints (C04): khong dung trong kien truc song song")
        if device == "auto":
            device = "cuda" if torch.cuda.is_available() else "cpu"
        self.device = device
        self.batch_size = batch_size
        self.tok = AutoTokenizer.from_pretrained(str(self.dir))
        self.model = AutoModelForSequenceClassification.from_pretrained(str(self.dir)).to(device).eval()

    def n_tokens(self, text):
        return len(self.tok(text)["input_ids"])

    def __call__(self, codes, languages):
        """-> (danh sach vector xac suat, danh sach so token sau tien xu ly)."""
        from code_preprocess import apply, chunks  # noqa: E402 - chi model head512 doi cu
        torch = self.torch
        texts = [apply(c, l, self.cfg) for c, l in zip(codes, languages)]
        ntok = [self.n_tokens(t) for t in texts]
        out = []
        with torch.no_grad():
            if self.cfg.chunk == "none":
                for i in range(0, len(texts), self.batch_size):
                    enc = self.tok(texts[i:i + self.batch_size], truncation=True, max_length=MAX_LEN,
                                   padding=True, return_tensors="pt").to(self.device)
                    out += torch.softmax(self.model(**enc).logits, dim=-1).cpu().tolist()
            else:  # ham dai: cua so chong lan, gop mean/max (giong _predict_chunked)
                for t in texts:
                    ids = self.tok(t, add_special_tokens=False)["input_ids"]
                    ps = [torch.softmax(self.model(input_ids=torch.tensor([c], device=self.device)).logits, -1)[0]
                          for c in chunks(ids, MAX_LEN, self.tok.cls_token_id, self.tok.sep_token_id)]
                    st = torch.stack(ps)
                    p = st.max(0).values if self.cfg.chunk == "max" else st.mean(0)
                    out.append((p / p.sum()).cpu().tolist())
        return out, ntok


# ------------------------------------------------------------------------------------- suy luan
class CodeBertInference:
    """Nap mo hinh mot lan, goi predict() cho moi job.

    classifier_fn / verifier_fn: tuy chon thay backend (test, hoac backend khac nhu ONNX):
      classifier_fn(codes, languages) -> (list[list[6 xac suat]], list[so token])
      verifier_fn(codes, languages)   -> list[p_vulnerable]
    """

    def __init__(self, model_dir=None, verifier_dir=None, gate_config=None, device="auto", batch_size=8,
                 use_verifier=None, classifier_fn=None, verifier_fn=None):
        t0 = time.perf_counter()
        self.model_dir = Path(model_dir) if model_dir else _env_path("AIWS_MODEL_DIR", DEFAULTS["model_dir"])
        self.gate_path = Path(gate_config) if gate_config else _env_path("AIWS_GATE_CONFIG", DEFAULTS["gate_config"])
        gate = _read_json(self.gate_path, {}) or {}
        ver = gate.get("verifier") or {}
        self.codebert_threshold = float(gate.get("codebert_threshold", 0.5))
        if use_verifier is None:
            use_verifier = bool(ver.get("enabled", True))
        self.verifier_dir = None
        if use_verifier:
            self.verifier_dir = Path(verifier_dir) if verifier_dir else _env_path("AIWS_VERIFIER_DIR",
                                                                                   DEFAULTS["verifier_dir"])
        self.verifier_threshold = float(ver.get("threshold", 0.594)) if use_verifier else None
        self.classifier = classifier_fn or HFClassifier(self.model_dir, device, batch_size, expect_labels=LABELS)
        self.verifier_status = "disabled"
        self.verifier = None
        if use_verifier:
            if verifier_fn is not None:
                self.verifier, self.verifier_status = verifier_fn, "custom"
            else:
                try:
                    clf = HFClassifier(self.verifier_dir, device, batch_size)
                    self.verifier = lambda codes, langs: [p[1] for p in clf(codes, langs)[0]]  # nhan 1 = VULNERABLE
                    self.verifier_status = f"codebert:{self.verifier_dir.name}"
                except Exception as e:  # verifier loi -> van chay phan loai, ghi ro (giong scan.load_verifier)
                    self.verifier_status = f"unavailable: {type(e).__name__}: {e}"
        self.load_seconds = round(time.perf_counter() - t0, 3)

    def info(self):
        meta = getattr(self.classifier, "meta", {}) or {}
        return {"schema": SCHEMA, "labels": LABELS, "model_dir": str(self.model_dir),
                "model_languages": meta.get("languages"), "model_val_macro_f1": meta.get("best_val_macro_f1"),
                "verifier": self.verifier_status, "verifier_threshold": self.verifier_threshold,
                "codebert_threshold": self.codebert_threshold, "gate_config": str(self.gate_path),
                "device": getattr(self.classifier, "device", "custom"), "load_seconds": self.load_seconds}

    def predict(self, units):
        """units: [{"id", "language", "code", ...}] -> list ket qua cung thu tu (giu nguyen cac truong khac)."""
        units = [validate_unit(u, i) for i, u in enumerate(units)]
        if not units:
            return []
        codes = [u["code"] for u in units]
        langs = [u["language"] for u in units]
        t0 = time.perf_counter()
        probs, ntok = self.classifier(codes, langs)
        t_cls = time.perf_counter() - t0
        pvs = [None] * len(units)
        if self.verifier is not None:
            t1 = time.perf_counter()
            pvs = [float(p) for p in self.verifier(codes, langs)]
            t_ver = time.perf_counter() - t1
        else:
            t_ver = 0.0
        out = []
        for u, p, n, pv in zip(units, probs, ntok, pvs):
            pd = {k: float(v) for k, v in zip(LABELS, p)}
            cls = max(pd, key=pd.get)
            if pv is not None and self.verifier_threshold is not None:
                flagged, src = pv >= self.verifier_threshold, "verifier"
            else:
                flagged, src = pd[cls] >= self.codebert_threshold, "max_class_prob"
            rec = {k: v for k, v in u.items() if k != "code"}
            rec.update({"class": cls, "prob": round(pd[cls], 6),
                        "probabilities": {k: round(v, 6) for k, v in pd.items()},
                        "p_vulnerable": None if pv is None else round(pv, 6), "flagged": bool(flagged),
                        "flag_source": src, "tokens": n, "truncated": n > MAX_LEN})
            out.append(rec)
        self.last_timing = {"classifier_s": round(t_cls, 3), "verifier_s": round(t_ver, 3), "units": len(units)}
        return out

    def report(self, units, extra=None):
        results = self.predict(units)
        return {"schema": SCHEMA, "model": self.info(), "timing_seconds": getattr(self, "last_timing", {}),
                "summary": {"units": len(results), "flagged": sum(r["flagged"] for r in results),
                            "by_class": {c: sum(r["flagged"] and r["class"] == c for r in results) for c in LABELS}},
                **(extra or {}), "results": results}


def canon(name):
    return ALIASES.get(name, name)


def is_multilabel_dir(root):
    root = Path(root)
    return (root / "thresholds.json").is_file() and (root / "checkpoint" / "config.json").is_file()


class MultiLabelInference:
    """Model nhieu nhan cua nhom (v22_sel_e8): sigmoid 6 nhom + nguong rieng tung nhom (thresholds.json).
    scorer_fn(codes) -> (list[list[6 diem theo thu tu groups]], list[so token]) de test khong can torch."""

    def __init__(self, root, device="auto", batch_size=8, scorer_fn=None):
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
        # Hai muc (them moi): neu goi model co thresholds_f1_train.json (nguong F1 luc train) thi moi nhom co 2 vach:
        # strong = diem >= max(2 vach), weak = giua 2 vach, none = duoi min. Khong co file -> khong them truong moi.
        self.threshold_lo = self.threshold_hi = None
        self.level_source = None
        cand = ((_read_json(self.root / "thresholds_np_candidates.json", {}) or {}).get("candidates") or {}).get("0.20") or {}
        a20 = cand.get("thresholds") if isinstance(cand, dict) else None
        alt = _read_json(self.root / "thresholds_f1_train.json", None)
        if isinstance(a20, dict) and all(g in a20 for g in self.groups):
            # Gate 3x3: Cao = alpha10 (thresholds.json), Thap = alpha20 .. alpha10
            lo = {canon(g): float(a20[g]) for g in self.groups}
            self.threshold_hi = dict(self.thresholds)
            self.threshold_lo = {c: min(lo[c], self.threshold_hi[c]) for c in lo}
            self.level_source = "alpha10/alpha20"
        elif isinstance(alt, dict) and all(g in alt for g in self.groups):
            # du phong (goi model cu khong co alpha20): hai vach alpha10 + F1 nhu ban truoc
            a2 = {canon(g): float(alt[g]) for g in self.groups}
            self.threshold_lo = {c: min(self.thresholds[c], a2[c]) for c in a2}
            self.threshold_hi = {c: max(self.thresholds[c], a2[c]) for c in a2}
            self.level_source = "alpha10/f1_train (du phong)"
        self.max_len = int(cfg.get("max_len") or MAX_LEN)
        # v3-window-patch: model train theo cua so truot (run_config.max_windows, vd V3) -> cham bang
        # scripts/infer_window.py DI KEM goi model (dung nhu leader, khong viet lai); khong co -> 512 token dau nhu cu
        self.window = None
        self.context_mode = "none"
        self.verifier, self.verify_off = None, "khong ap dung"
        if cfg.get("max_windows"):
            if not (self.root / "scripts" / "infer_window.py").is_file():
                raise ValueError("model doc theo cua so (run_config.max_windows) nhung thieu scripts/infer_window.py")
            self.window = {"stride": cfg.get("stride"), "max_windows": cfg.get("max_windows"), "pool": cfg.get("pool"),
                           "lse_r": cfg.get("lse_r"), "truncation": cfg.get("truncation")}
        metrics = _read_json(self.root / "metrics_val.json", {}) or {}
        self.val_macro_f1 = metrics.get("macro_f1")
        self.meta = {"run_config": {k: cfg.get(k) for k in ("model", "max_len", "truncation", "threshold_policy",
                                                              "dataset_sha256", "versions") if k in cfg}}
        self.batch_size = batch_size
        self.lines, self._lines_s = None, 0.0
        if scorer_fn is not None:
            self.scorer, self.device = scorer_fn, "custom"
        elif self.window:
            import importlib.util
            import torch
            self.torch = torch
            sys.dont_write_bytecode = True          # thu muc model mount chi doc
            spec = importlib.util.spec_from_file_location("model_infer_window", self.root / "scripts" / "infer_window.py")
            iw = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(iw)             # tu them scripts/ vao sys.path (train_codebert_win, eval_utils)
            if [canon(g) for g in iw.GROUPS] != [canon(g) for g in self.groups]:
                raise ValueError(f"scripts/eval_utils.GROUPS {iw.GROUPS} khac run_config groups {self.groups}")
            self.iw = iw
            self.tok, self.model, self.dev, _th, self.win = iw.load(str(self.root))   # stride/K/pool tu run_config
            self.context_mode = "v25-block" if "contexts" in inspect.signature(iw.score).parameters else "none"
            if self.context_mode != "none" and os.environ.get("AIWS_VERIFY", "1") != "0":
                import xac_minh_v25                     # luot 2: kiem bao nham (models/<ten>_xacminh)
                self.verifier, self.verify_off = xac_minh_v25.load_for(self.root, self)
                print(f"Luot 2: {self.verifier.version if self.verifier else 'TAT - ' + str(self.verify_off)}",
                      file=sys.stderr, flush=True)
            self.device = str(self.dev)
            if int(self.model.config.num_labels) != len(self.groups):
                raise ValueError(f"model co {self.model.config.num_labels} dau ra, can {len(self.groups)}")
            self.scorer = self._win_scores
            if os.environ.get("AIWS_LINES", "1") != "0":
                self.lines = self._load_lines()
        else:
            import torch
            from transformers import AutoTokenizer, AutoModelForSequenceClassification
            self.torch = torch
            if device == "auto":
                device = "cuda" if torch.cuda.is_available() else "cpu"
            self.device = device
            ck = self.root / "checkpoint"
            self.tok = AutoTokenizer.from_pretrained(str(ck))
            self.model = AutoModelForSequenceClassification.from_pretrained(str(ck)).to(device).eval()
            if int(self.model.config.num_labels) != len(self.groups):
                raise ValueError(f"model co {self.model.config.num_labels} dau ra, can {len(self.groups)}")
            self.scorer = self._hf_scores
        self.load_seconds = round(time.perf_counter() - t0, 3)

    def _load_lines(self):
        """Goi y dong (V15+): dung localize_lines.py DI KEM goi model + line_head.pt; dung lai model da nap."""
        ll_py, hp = self.root / "scripts" / "localize_lines.py", self.root / "checkpoint" / "line_head.pt"
        cfg = _read_json(self.root / "line_display.json", None)
        if not cfg:
            for k in sorted(self.root.glob("KHOA_*.json")):
                cfg = (_read_json(k, {}) or {}).get("line_display")
                if cfg:
                    break
        cfg = cfg or {}
        method = cfg.get("method", "head")
        if method not in ("head", "alpha_attention"):
            raise ValueError(f"line_display.method {method!r}: chi ho tro 'head' (V15/V25) va 'alpha_attention' (V27)")
        # V27: vung 5 dong = alpha x attention, tinh trong localize_lines.py cua goi model -> KHONG can line_head.pt
        if not (ll_py.is_file() and (method == "alpha_attention" or hp.is_file())):
            return None
        import importlib.util
        spec = importlib.util.spec_from_file_location("model_localize_lines", ll_py)
        ll = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ll)
        head = None
        if method == "head":
            torch = self.torch
            head = torch.nn.Linear(self.model.config.hidden_size, 1)
            head.load_state_dict(torch.load(str(hp), map_location="cpu"))
            head.to(self.dev).eval()
        self._gidx = {canon(g): i for i, g in enumerate(self.groups)}
        B = {"tok": self.tok, "model": self.model, "dev": self.dev, "th": None, "win": self.win, "head": head,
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
            except Exception as e:  # noqa: BLE001 - goi y dong loi khong duoc lam hong ket qua chinh
                out[c] = {"error": f"{type(e).__name__}: {str(e)[:200]}"}
        self._lines_s += time.perf_counter() - t0
        return out

    def _hf_scores(self, codes):
        """Giong eval_checkpoint.py --inference head: tok(truncation, max_length=512), sigmoid; khong tien xu ly."""
        torch = self.torch
        full = [len(x) for x in self.tok(codes, truncation=False)["input_ids"]]
        enc = self.tok(codes, truncation=True, max_length=self.max_len)["input_ids"]
        order = sorted(range(len(enc)), key=lambda i: len(enc[i]))
        probs = [None] * len(enc)
        pad = self.tok.pad_token_id
        with torch.no_grad():
            for b in range(0, len(order), self.batch_size):
                idx = order[b:b + self.batch_size]
                L = max(len(enc[i]) for i in idx)
                ids = torch.full((len(idx), L), pad, dtype=torch.long)
                am = torch.zeros((len(idx), L), dtype=torch.long)
                for k, i in enumerate(idx):
                    ids[k, :len(enc[i])] = torch.tensor(enc[i])
                    am[k, :len(enc[i])] = 1
                lg = self.model(input_ids=ids.to(self.device), attention_mask=am.to(self.device)).logits
                for k, row in enumerate(torch.sigmoid(lg.float()).cpu().tolist()):
                    probs[idx[k]] = row
        return probs, full

    def _win_scores(self, codes):
        """Giong infer_window.py --input: cua so than 510 + <s></s>, stride, toi da K, gop (LSE/max) roi sigmoid.
        So token = do dai than (khong tinh <s></s>); truncated = ham qua K cua so (phan giua khong duoc doc)."""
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
                "threshold_levels": ({"low": self.threshold_lo, "high": self.threshold_hi}
                                     if self.threshold_hi else None),
                "level_thresholds": ({"high": self.threshold_hi, "low": self.threshold_lo, "source": self.level_source}
                                     if self.threshold_hi else None),
                "scanner_version": SCANNER_VERSION,
                "model_val_macro_f1": self.val_macro_f1, "verifier": "none (multi-label)", "verifier_threshold": None,
                "line_hints": ({k: self.lines[k] for k in ("method", "alpha", "max_n")} if self.lines else None),
                "max_len": self.max_len, "device": self.device,
                "inference": "window" if self.window else "head512", "window": self.window,
                "context_mode": self.context_mode,
                "verify": (self.verifier.info() if self.verifier is not None else {"status": "off", "reason": self.verify_off}),
                "truncation": (self.window or {}).get("truncation") or f"head {self.max_len} tokens",
                "load_seconds": self.load_seconds, "run_config": self.meta["run_config"]}

    def predict(self, units):
        units = [validate_unit(u, i) for i, u in enumerate(units)]
        if not units:
            return []
        t0 = time.perf_counter()
        self._last_trunc = self._last_windows = None
        self._lines_s = 0.0
        self._ctx = [u.get("context") for u in units]          # v25: khoi ngu canh (None = "no context")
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
            if self.threshold_hi:
                lv = {c: ("strong" if pd[c] >= self.threshold_hi[c] else "weak" if pd[c] >= self.threshold_lo[c] else "none")
                      for c in LABELS}
                rec.update({"levels": lv, "strong_classes": [c for c in LABELS if lv[c] == "strong"],
                            "weak_classes": [c for c in LABELS if lv[c] == "weak"], "level_source": self.level_source})
            if self.lines and hits:
                rec["suspect_lines"] = self._suspect_lines(u, hits)
            out.append(rec)
        t_v = time.perf_counter()
        if self.verifier is not None:
            try:
                self.verifier.apply(units, out)
            except Exception as e:  # noqa: BLE001 - luot 2 loi khong duoc lam hong luot 1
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


def make_engine(model_root=None, device="auto", batch_size=8, **legacy):
    """Thu muc mount co thresholds.json + checkpoint/ -> model nhieu nhan; nguoc lai -> model cu (c03 + verifier)."""
    root = Path(model_root) if model_root else _env_path("AIWS_CHECKPOINT_ROOT", ROOT / "checkpoints")
    if is_multilabel_dir(root):
        return MultiLabelInference(root, device, batch_size)
    return CodeBertInference(device=device, batch_size=batch_size, **legacy)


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


# ------------------------------------------------------------------------------------- tach ham
def file_units(rel, text, language, changed=None):
    """Ham chua dong bi sua (changed=None: moi ham); dong sua ngoai ham -> <module>; khong tach duoc -> <file>.
    Python: ast; Java/JS/PHP: func_extract (dung bo trich da dung de tao du lieu CrossVul). Giong scan.units_for."""
    lines = text.splitlines()
    if language == "Python":
        try:
            tree = ast.parse(text)
            funcs = [(n.name, n.lineno, n.end_lineno) for n in ast.walk(tree)
                     if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        except SyntaxError:
            funcs = []
    else:
        import func_extract  # noqa: E402 - chi lenh diff/files (worker dung units -> lizard)
        funcs = func_extract.functions(lines, language) or []
    n_lines = len(lines) or 1
    if not funcs:
        return [{"id": f"{rel}::<file>", "file": rel, "function": "<file>", "start": 1, "end": n_lines,
                 "language": language, "code": text}]
    seen = {}
    for name, _, _ in funcs:
        seen[name] = seen.get(name, 0) + 1
    units = [{"file": rel, "function": name if seen[name] == 1 else f"{name}@L{s}", "start": s, "end": e,
              "language": language, "code": "\n".join(lines[s - 1:e])} for name, s, e in funcs]
    hit = [u for u in units if changed is None or any(u["start"] <= l <= u["end"] for l in changed)]
    hit = [u for u in hit if not any(o is not u and o["start"] >= u["start"] and o["end"] <= u["end"]
                                     and (changed is None or any(o["start"] <= l <= o["end"] for l in changed))
                                     for o in hit)]
    if changed is not None:
        outside = sorted(l for l in changed if not any(u["start"] <= l <= u["end"] for u in units))
        if outside:
            hit.append({"file": rel, "function": "<module>", "start": 1, "end": n_lines, "language": language,
                        "code": text, "module_lines": outside})
    for u in hit:
        u["id"] = f"{rel}::{u['function']}"
    return hit


def lizard_units(rel, text, language, min_lines=MIN_FUNC_LINES, context=SNIPPET_CONTEXT, not_scored=None):
    """Don vi giong luc tao dataset_model: moi ham lizard >= min_lines dong; dong ngoai moi ham -> doan module
    toi da 2*context+1 dong (khong lan vao than ham), bo doan co < 2 dong khac rong."""
    import lizard
    lines = text.splitlines()
    try:
        funcs = lizard.analyze_file.analyze_source_code(rel, text).function_list
    except Exception:  # noqa: BLE001 - khong phan tich duoc -> chi doan module
        funcs = []
    units, inside = [], [False] * (len(lines) + 2)
    seen = {}
    for f in funcs:
        s, e = int(f.start_line), int(f.end_line)
        for i in range(s, min(e, len(lines)) + 1):
            inside[i] = True
        if e - s + 1 < min_lines:
            if not_scored is not None:
                nm = f.name or "<anonymous>"
                not_scored.append({"id": f"{rel}::{nm}@L{s}", "file": rel, "function": nm, "start": s, "end": e,
                                   "language": language, "unit": "function", "reason": "lt_min_lines"})
            continue
        name = f.name or "<anonymous>"
        key = f"{rel}::{name}@L{s}"
        if key in seen:
            continue
        seen[key] = 1
        units.append({"id": key, "file": rel, "function": name, "start": s, "end": e, "language": language,
                      "unit": "function", "code": "\n".join(lines[s - 1:e])})
    size = 2 * context + 1
    i = 1
    while i <= len(lines):
        if inside[i]:
            i += 1
            continue
        j = i
        while j <= len(lines) and not inside[j]:
            j += 1
        for s in range(i, j, size):                  # khoi lien tuc ngoai ham [i, j-1], chia doan 11 dong
            e = min(s + size - 1, j - 1)
            chunk = lines[s - 1:e]
            if sum(1 for x in chunk if x.strip()) >= 2:
                units.append({"id": f"{rel}::<module:{s}-{e}>", "file": rel, "function": f"<module:{s}-{e}>",
                              "start": s, "end": e, "language": language, "unit": "module_snippet",
                              "code": "\n".join(chunk)})
        i = j
    return units


def _whole_file(rel, f, language, reason):
    """Don vi ca file KHONG cham (gate 3x3: not_scored) - chi dem dong, khong doc noi dung vao ket qua."""
    try:
        with open(f, "rb") as fh:
            n = sum(chunk.count(b"\n") for chunk in iter(lambda: fh.read(1 << 20), b"")) + 1
    except OSError:
        n = None
    return {"id": f"{rel}::<file>", "file": rel, "function": "<file>", "start": 1, "end": n, "language": language,
            "unit": "file", "reason": reason}


def scan_units(root, excludes=(), max_file_bytes=1_000_000, not_scored=None, context=False):
    """Moi file .py/.java/.js/.jsx/.mjs/.cjs/.php trong root (bo thu muc trong excludes) -> don vi lizard.
    not_scored (list, tuy chon): them don vi KHONG cham kem ly do (gate 3x3)."""
    root = Path(root)
    ns = not_scored if not_scored is not None else []
    units, skipped = [], {"too_large": 0, "excluded": 0, "files": 0, "minified": 0, "out_of_scope_ext": 0}
    for f in sorted(root.rglob("*")):
        if not f.is_file() or f.is_symlink():
            continue
        ext = f.suffix.lower()
        rel = f.relative_to(root).as_posix()
        in_excl = any(part in excludes for part in rel.split("/")[:-1])     # thu muc bo qua: Semgrep cung bo -> khong ghi not_scored
        if ext in OUT_OF_SCOPE_EXT:
            skipped["out_of_scope_ext"] += 1
            if not in_excl:
                ns.append(_whole_file(rel, f, "TypeScript", "out_of_scope_ext"))
            continue
        if ext not in LANG_BY_EXT:
            continue
        if f.name.lower().endswith(".min.js"):
            skipped["minified"] += 1
            if not in_excl:
                ns.append(_whole_file(rel, f, LANG_BY_EXT[ext], "minified"))
            continue
        if in_excl:
            skipped["excluded"] += 1
            continue
        if f.stat().st_size > max_file_bytes:
            skipped["too_large"] += 1
            ns.append(_whole_file(rel, f, LANG_BY_EXT[ext], "too_large"))
            continue
        skipped["files"] += 1
        text = f.read_text(encoding="utf-8", errors="replace")
        fu = lizard_units(rel, text, LANG_BY_EXT[ext], not_scored=ns)
        if context and fu:                     # v25: khoi ngu canh cung file (tree-sitter), khong mang
            import tao_khoi
            st = tao_khoi.add_context(fu, text, LANG_BY_EXT[ext])
            skipped["context_units"] = skipped.get("context_units", 0) + st["with_context"]
            skipped["context_parse_error"] = skipped.get("context_parse_error", 0) + st["parse_error"]
        units += fu
    return units, skipped


def _git(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, encoding="utf-8",
                          errors="replace", check=True).stdout


REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/~^@{}-]{0,199}$")


def check_ref(ref):
    if not ref or not REF_RE.match(ref) or ".." in ref:
        raise ValueError(f"ref git khong hop le: {ref!r}")
    return ref


def diff_units(root, base, head):
    """Don vi = ham bi sua giua base..head (file them/sua, bo file xoa)."""
    check_ref(base), check_ref(head)
    diff = _git(root, "diff", "--unified=0", "--no-color", "--diff-filter=AM", base, head, "--")
    changed, path = {}, None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else None
            if path:
                changed.setdefault(path, set())
        elif line.startswith("@@") and path:
            new = line.split("+")[1].split(" ")[0]
            start, _, count = new.partition(",")
            count = int(count) if count else 1
            changed[path].update(range(int(start), int(start) + count))
    units = []
    for rel, lines in changed.items():
        lang = LANG_BY_EXT.get(Path(rel).suffix.lower())
        if lang and lines:
            units += file_units(rel, _git(root, "show", f"{head}:{rel}"), lang, lines)
    return units


def safe_rel(root, rel):
    p = (Path(root) / rel).resolve()
    if not p.is_relative_to(Path(root).resolve()):
        raise ValueError(f"file ngoai thu muc repo: {rel}")
    return p


def files_units(root, files, per_function=True):
    units = []
    for rel in files:
        lang = LANG_BY_EXT.get(Path(rel).suffix.lower())
        if not lang:
            continue
        text = safe_rel(root, rel).read_text(encoding="utf-8", errors="replace")
        units += file_units(rel, text, lang) if per_function else \
            [{"id": f"{rel}::<file>", "file": rel, "function": "<file>", "start": 1,
              "end": text.count("\n") + 1, "language": lang, "code": text}]
    return units


# ------------------------------------------------------------------------------------- HTTP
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
            except Exception as e:  # noqa: BLE001
                self._send(500, {"error": f"{type(e).__name__}: {e}"})

        def log_message(self, fmt, *args):
            sys.stderr.write("[aiws-infer] " + (fmt % args) + "\n")
    return Handler


# ------------------------------------------------------------------------------------- CLI
def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["predict", "files", "diff", "serve", "info", "units"])
    ap.add_argument("--input", help="predict: file JSON {'units': [...]} hoac danh sach")
    ap.add_argument("--root", default=".", help="files/diff: thu muc repo")
    ap.add_argument("--files", nargs="+")
    ap.add_argument("--whole-file", action="store_true", help="files: khong tach ham")
    ap.add_argument("--base")
    ap.add_argument("--head", default="HEAD")
    ap.add_argument("--out", help="file JSON ket qua (mac dinh in ra stdout)")
    ap.add_argument("--model-dir")
    ap.add_argument("--verifier-dir")
    ap.add_argument("--gate-config")
    ap.add_argument("--no-verifier", action="store_true")
    ap.add_argument("--device", default="auto", help="auto | cpu | cuda | cuda:0")
    ap.add_argument("--batch-size", type=int, default=8)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8090)
    ap.add_argument("--exclude", action="append", default=[], help="units: ten thu muc bo qua (lap lai duoc)")
    ap.add_argument("--max-file-bytes", type=int, default=1_000_000)
    ap.add_argument("--context", action="store_true", help="units: gan khoi ngu canh V25 (tao_khoi/)")
    a = ap.parse_args(argv)
    if a.mode == "units":       # khong nap model: chi tach don vi (worker goi trong container --network none)
        ns = []
        if a.context:
            sys.path.insert(0, str(Path(__file__).resolve().parent / "tao_khoi"))
            import tao_khoi
            ok, bad = tao_khoi.manifest_ok()
            if not ok:
                sys.exit(f"tao_khoi bi sua (sha lech): {bad}")
        units, skipped = scan_units(a.root, set(a.exclude), a.max_file_bytes, not_scored=ns, context=a.context)
        sys.stdout.write(json.dumps({"units": units, "skipped": skipped, "not_scored": ns,
                                     "scanner_version": SCANNER_VERSION,
                                     "context_version": tao_khoi.VERSION if a.context else None}, ensure_ascii=False))
        return 0
    if a.mode == "files" and not a.files:
        ap.error("files can --files")
    if a.mode == "diff" and not a.base:
        ap.error("diff can --base")
    ai = make_engine(None, a.device, a.batch_size, model_dir=a.model_dir, verifier_dir=a.verifier_dir,
                     gate_config=a.gate_config, use_verifier=False if a.no_verifier else None)
    if a.mode == "info":
        print(json.dumps(ai.info(), indent=2, ensure_ascii=False))
        return 0
    if a.mode == "serve":
        token = os.environ.get("AIWS_API_TOKEN")
        if a.host not in ("127.0.0.1", "localhost", "::1") and not token and not os.environ.get("AIWS_ALLOW_NO_TOKEN"):
            sys.exit("Nghe ngoai localhost thi dat AIWS_API_TOKEN (hoac AIWS_ALLOW_NO_TOKEN=1 neu da co lop bao ve khac)")
        print(f"aiws-infer tren http://{a.host}:{a.port}  (token: {'bat' if token else 'TAT'})", file=sys.stderr)
        ThreadingHTTPServer((a.host, a.port), make_handler(ai, token)).serve_forever()
        return 0
    extra = {}
    if a.mode == "predict":
        data = json.loads(Path(a.input).read_text(encoding="utf-8"))
        units = data["units"] if isinstance(data, dict) else data
    elif a.mode == "files":
        units = files_units(a.root, a.files, per_function=not a.whole_file)
        extra = {"root": str(Path(a.root).resolve()), "files": a.files}
    else:
        units = diff_units(a.root, a.base, a.head)
        extra = {"root": str(Path(a.root).resolve()), "base": a.base, "head": a.head}
    rep = ai.report(units, extra)
    text = json.dumps(rep, indent=2, ensure_ascii=False)
    if a.out:
        Path(a.out).write_text(text, encoding="utf-8")
        s = rep["summary"]
        print(f"{s['units']} don vi, AI bao {s['flagged']} | {rep['timing_seconds']} -> {a.out}", file=sys.stderr)
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
