#!/usr/bin/env python3
import fcntl
import fnmatch
import hashlib
import io
import json
import os
import re
import shutil
import socket
import sqlite3
import stat
import subprocess
import sys
import tarfile
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path


HOME = Path.home()
INFRA = Path(__file__).resolve().parents[2]
CONF = HOME / ".config" / "whitesec"
WORK = HOME / "whitesec-work"
CA = CONF / "db-ca.pem"
DB_DSN = os.environ.get("WHITESEC_DB_DSN",
                        f"host=dataset port=5432 dbname=whitesec user=whitesec_worker sslmode=verify-full sslrootcert={CA}")
LOG_DSN = os.environ.get("WHITESEC_LOG_DSN",
                         f"host=dataset port=5432 dbname=whitesec_logs user=whitesec_worker sslmode=verify-full sslrootcert={CA}")
WORKER_ID = os.environ.get("WHITESEC_WORKER_ID", "pipeline")
HOSTNAME = socket.gethostname()
INBOX = WORK / "inbox"
LEASE_SECONDS = 900
RULESET = INFRA / "security-config" / "semgrep"
SEMGREP_IMAGE = "whitesec-semgrep:1.181.0"
CODEBERT_IMAGE = "aiws-codebert:cpu"
CODEBERT_DIR = INFRA / "pipeline" / "codebert"
MODELS = WORK / "models"
MODEL_STORE = MODELS / "store"
ACTIVE_FILE = MODELS / "active.json"
REJECTED_FILE = MODELS / "rejected.json"
DATASETS = WORK / "datasets"
SNIP_CONTEXT = 12
SNIP_MAX_FUNC_LINES = 400
SNIP_MAX_BYTES = 64 * 1024
SNIP_MAX_COUNT = 6000
SNIP_MAX_TOTAL = 32 * 1024 * 1024
LOCAL_ZIP_RE = re.compile(r"job-[0-9]{8}\.zip")
AI_GPU_URL = os.environ.get("WHITESEC_AI_GPU_URL", "").strip().rstrip("/")
if AI_GPU_URL and urllib.parse.urlsplit(AI_GPU_URL).scheme not in ("http", "https"):
    raise SystemExit(f"WHITESEC_AI_GPU_URL phai la http/https: {AI_GPU_URL!r}")
AI_GPU_TIMEOUT = 900
AI_ACTIVE = {"url": AI_GPU_URL, "kind": "gpu", "model_dir": None, "device": None, "gpu_name": None}
AI_MAX_UNITS = int(os.environ.get("WHITESEC_AI_MAX_UNITS", "4000"))
AI_LONG_MODE = os.environ.get("WHITESEC_AI_LONG_MODE", "chunk").strip().lower()
if AI_LONG_MODE not in ("head", "chunk"):
    AI_LONG_MODE = "chunk"
AI_BATCH = 200
STALL_SECONDS = int(float(os.environ.get("WHITESEC_STALL_MINUTES", "60")) * 60)
LAST_ACTIVITY = [time.time()]
PARALLEL_ENGINES = os.environ.get("WHITESEC_PARALLEL_ENGINES", "1").strip().lower() not in ("0", "false", "no", "off")
AI_MAX_FILE_BYTES = 1_000_000
MODEL_CHECK_TOLERANCE = 0.01
TRIAGE_POLICY = INFRA / "security-config" / "triage" / "triage-policy.json"
AI_CACHE = os.environ.get("WHITESEC_AI_CACHE", "1").strip().lower() not in ("0", "false", "no", "off")
CACHE_DIR = Path(os.environ.get("WHITESEC_AI_CACHE_DIR", str(Path.home() / "whitesec-work" / "cache" / "codebert")))
AI_CACHE_TTL_HOURS = float(os.environ.get("WHITESEC_AI_CACHE_TTL_HOURS", "24"))
AI_CACHE_MAX_MB = float(os.environ.get("WHITESEC_AI_CACHE_MAX_MB", "1024"))
GATE_5X5 = INFRA / "security-config" / "gate" / "gate_5x5.json"
TOOL_TIMEOUT = 900
EXPLAIN_ON = os.environ.get("WHITESEC_EXPLAIN", "1").strip().lower() not in ("0", "false", "no", "off")
EXPLAIN_SECONDS = int(os.environ.get("WHITESEC_EXPLAIN_SECONDS", "300"))
EXPLAIN_BACKFILL_SECONDS = int(os.environ.get("WHITESEC_EXPLAIN_BACKFILL_SECONDS", "1800"))
EXPLAIN_IMAGE = os.environ.get("WHITESEC_EXPLAIN_IMAGE", "aiws-codebert:0.1.0")
EXPLAIN_SCRIPT = Path(__file__).resolve().parent / "aiws_explain_run.py"
EXPLAIN_ENV = HOME / ".config" / "aiws" / "explain.env"
EXPLAIN_MODELS = Path(os.environ.get("WHITESEC_EXPLAIN_MODELS", "/srv/aiws/models"))
EXPLAIN_MAX_BLOCKS = 6
SEVERITY = {"SQL_INJECTION": "critical", "OS_COMMAND_INJECTION": "critical", "PATH_TRAVERSAL": "high",
            "AUTHENTICATION_WEAKNESS": "high", "HARDCODED_CREDENTIALS": "high", "XSS": "medium"}
EXCLUDES = ["node_modules", "vendor", "bower_components", ".venv", "venv", "env", "__pycache__",
            "dist", "build", "target", ".git", "data", "data_versions", "models", "ckpt",
            "security-config/semgrep/tests"]
CLASSES = ("SQL_INJECTION", "XSS", "OS_COMMAND_INJECTION", "PATH_TRAVERSAL",
           "AUTHENTICATION_WEAKNESS", "HARDCODED_CREDENTIALS")
CWE_TO_CLASS = {"89": "SQL_INJECTION", "79": "XSS", "78": "OS_COMMAND_INJECTION", "77": "OS_COMMAND_INJECTION",
                "88": "OS_COMMAND_INJECTION", "22": "PATH_TRAVERSAL", "23": "PATH_TRAVERSAL", "36": "PATH_TRAVERSAL",
                "287": "AUTHENTICATION_WEAKNESS", "306": "AUTHENTICATION_WEAKNESS", "307": "AUTHENTICATION_WEAKNESS",
                "798": "HARDCODED_CREDENTIALS", "259": "HARDCODED_CREDENTIALS", "321": "HARDCODED_CREDENTIALS"}


def now():
    return datetime.now(timezone.utc).isoformat()


def out(msg):
    print(msg, flush=True)


def sh(cmd, timeout=120, cwd=None, env=None, check=True):
    r = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd[:4])}... exit {r.returncode}: {(r.stderr or r.stdout)[-1500:]}")
    return r


SQL = {
    "heartbeat": ("UPDATE public.worker_jobs SET heartbeat_at=now(), lease_expires_at=now() + %s * interval '1 second' "
                  "WHERE id=%s AND lease_token=%s::uuid AND status='running'"),
    "fail": ("UPDATE public.worker_jobs SET status='failed', error_message=%s, finished_at=now(), lease_token=NULL "
             "WHERE id=%s AND lease_token=%s::uuid AND status='running'"),
    "run_exists": "SELECT id FROM public.pipeline_runs WHERE run_key=%s",
    "lock_job": ("SELECT id, project_id, job_type, branch, requested_commit, worker_id FROM public.worker_jobs "
                 "WHERE id=%s AND lease_token=%s::uuid AND status='running' FOR UPDATE"),
    "insert_run": (
        "INSERT INTO public.pipeline_runs (project_id, run_key, run_type, executor, worker_id, branch, commit_sha, "
        "status, report, started_at, finished_at) VALUES (%s,%s,%s,'python_worker',%s,%s,%s,%s,%s,%s::timestamptz,%s::timestamptz) RETURNING id"),
    "insert_tool": (
        "INSERT INTO public.tool_runs (pipeline_run_id, tool_name, tool_version, status, exit_code, error_message, "
        "config, raw_report, started_at, finished_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s::timestamptz,%s::timestamptz) RETURNING id"),
    "insert_finding": (
        "INSERT INTO public.findings (tool_run_id, rule_id, vuln_class, cwes, confidence, severity, file_path, "
        "line_start, line_end, message) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"),
    "finish_job": ("UPDATE public.worker_jobs SET status=%s, pipeline_run_id=%s, finished_at=now(), lease_token=NULL, "
                   "progress = jsonb_build_object('pct', 100, 'step', 'Hoàn tất', 'at', now()) WHERE id=%s"),
    "progress": ("UPDATE public.worker_jobs SET progress=%s WHERE id=%s AND lease_token=%s::uuid AND status='running'"),
    "insert_model_check": (
        "INSERT INTO public.model_checks (check_key, job_id, model_name, checkpoint_sha256, dataset_version, status, "
        "activated, report, started_at, finished_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s::timestamptz,%s::timestamptz) "
        "ON CONFLICT (check_key) DO NOTHING"),
    "insert_snippet": ("INSERT INTO public.finding_snippets (run_id, file_path, line_start, line_end, kind, unit_name, "
                       "code, code_sha256) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)"),
    "version_of_job": "SELECT id FROM public.project_versions WHERE job_id=%s ORDER BY id LIMIT 1",
    "insert_explain": ("INSERT INTO public.codebert_explanations (pipeline_run_id, unit_id, file_path, line_start, "
                       "line_end, model_name, checkpoint_sha256, explain) VALUES (%s,%s,%s,%s,%s,%s,%s,%s) "
                       "ON CONFLICT (pipeline_run_id, unit_id) DO NOTHING"),
    "insert_explain_run": ("INSERT INTO public.codebert_explain_runs (pipeline_run_id, version_id, status, units, note) "
                           "VALUES (%s,%s,%s,%s,%s) ON CONFLICT (pipeline_run_id) DO NOTHING"),
    "explain_incomplete": (
        "SELECT pv.id AS version_id, r.id AS run_id, r.report FROM public.project_versions pv "
        "JOIN public.worker_jobs j ON j.id = pv.job_id JOIN public.pipeline_runs r ON r.id = j.pipeline_run_id "
        "WHERE j.upload_id IS NOT NULL AND r.status = 'completed' AND r.created_at > now() - interval '60 days' "
        "AND NOT EXISTS (SELECT 1 FROM public.codebert_explain_runs e WHERE e.pipeline_run_id = r.id AND e.status = 'skipped') "
        "AND (NOT EXISTS (SELECT 1 FROM public.codebert_explain_runs e WHERE e.pipeline_run_id = r.id) "
        "  OR (SELECT count(*) FROM public.codebert_explanations x WHERE x.pipeline_run_id = r.id) < "
        "     (SELECT count(*) FROM jsonb_array_elements(coalesce(r.report->'gate'->'units', '[]'::jsonb)) u "
        "      WHERE jsonb_array_length(coalesce(u->'codebert_classes', '[]'::jsonb)) > 0)) "
        "ORDER BY r.id DESC LIMIT %s"),
    "explain_done_ids": "SELECT unit_id FROM public.codebert_explanations WHERE pipeline_run_id = %s",
    "explain_one": (
        "SELECT pv.id AS version_id, r.id AS run_id, r.report FROM public.pipeline_runs r "
        "LEFT JOIN public.worker_jobs j ON j.pipeline_run_id = r.id LEFT JOIN public.project_versions pv ON pv.job_id = j.id "
        "WHERE r.id = %s LIMIT 1"),
    "explain_snippets": ("SELECT file_path, line_start, line_end, code FROM public.finding_snippets "
                         "WHERE run_id = %s AND kind = 'function'"),
    "log": ("INSERT INTO public.events (source, category, level, host, job_id, message, context) "
            "VALUES ('pipeline',%s,%s,%s,%s,%s,%s)"),
}


def db(dsn=None):
    import psycopg
    from psycopg.rows import dict_row
    return psycopg.connect(dsn or DB_DSN, row_factory=dict_row, connect_timeout=10, application_name="whitesec-worker")


def clean_nul(v):
    if isinstance(v, str):
        return v.replace("\x00", "\\u0000") if "\x00" in v else v
    if isinstance(v, dict):
        return {clean_nul(k): clean_nul(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [clean_nul(x) for x in v]
    return v


def jsonb(value):
    from psycopg.types.json import Jsonb
    return Jsonb(value)


CURRENT_JOB = None


PROGRESS_LOCK = threading.Lock()


ENGINE_STATE = {}


def set_progress(pct, step, detail=None):
    job = CURRENT_JOB
    LAST_ACTIVITY[0] = time.time()
    if not job:
        return
    with PROGRESS_LOCK:
        pct = max(int(pct), job.get("_pct", 0))
        job["_pct"] = pct
        if ENGINE_STATE:
            note = " · ".join(f"{k}: {v}" for k, v in ENGINE_STATE.items())
            detail = f"{detail} · {note}" if detail else note
    try:
        with db() as c:
            c.execute(SQL["progress"], (jsonb({"pct": int(pct), "step": step, "detail": detail, "at": now()}),
                                        job["id"], job["lease_token"]))
    except Exception:
        pass


def log_event(level, message, category="worker", job_id=None, **context):
    try:
        with db(LOG_DSN) as c:
            c.execute(SQL["log"], (category, level, HOSTNAME, job_id, clean_nul(message[:4000]), jsonb(clean_nul(context))))
    except Exception as e:
        out(f"(khong ghi duoc log: {str(e)[:200]})")


class Heartbeat(threading.Thread):
    def __init__(self, job):
        super().__init__(daemon=True)
        self.job, self.stop = job, threading.Event()

    def run(self):
        while not self.stop.wait(60):
            idle = time.time() - LAST_ACTIVITY[0]
            if STALL_SECONDS > 0 and idle > STALL_SECONDS:
                msg = (f"Dung job: khong co tien do trong {int(idle // 60)} phut "
                       f"(WHITESEC_STALL_MINUTES={STALL_SECONDS // 60}) - nghi treo")
                out(msg)
                try:
                    log_event("ERROR", msg, "worker", self.job["id"])
                    fail_job(self.job, msg)
                except Exception:
                    pass
                os._exit(4)
            try:
                with db() as c:
                    c.execute(SQL["heartbeat"], (LEASE_SECONDS, self.job["id"], self.job["lease_token"]))
            except Exception:
                pass


def next_job():
    while True:
        files = sorted(INBOX.glob("job-*.json")) if INBOX.exists() else []
        if not files:
            return None
        f = files[0]
        try:
            job = json.loads(f.read_text())
        except (OSError, ValueError) as e:
            out(f"Bo qua {f.name}: {e}")
            f.unlink(missing_ok=True)
            continue
        f.unlink(missing_ok=True)
        with db() as c:
            alive = c.execute(SQL["heartbeat"], (LEASE_SECONDS, job["id"], job["lease_token"])).rowcount
        if alive:
            return job
        out(f"Job {job['id']}: lease khong con hieu luc - bo qua")
        try:
            zp = local_zip(job)
            if zp is not None:
                zp.unlink(missing_ok=True)
        except Exception:
            pass


def fail_job(job, message):
    with db() as c:
        c.execute(SQL["fail"], (message[:3500], job["id"], job["lease_token"]))


def rsync_data(remote, local, delete=True):
    key = HOME / ".ssh" / "id_ed25519_data_ro"
    ssh = (f"ssh -i {key} -o IdentitiesOnly=yes -o BatchMode=yes -o UserKnownHostsFile={HOME}/.ssh/whitesec_known_hosts "
           "-o StrictHostKeyChecking=yes")
    f = CONF / "dataset-ssh"
    target = f.read_text().strip() if f.exists() else "dataset@dataset"
    local.parent.mkdir(parents=True, exist_ok=True)
    cmd = ["rsync", "-rlt", "--chmod=D755,F644", "-e", ssh] + (["--delete"] if delete else []) + \
          [f"{target}:{remote}", str(local)]
    sh(cmd, timeout=1800)


def file_sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check_sums(d):
    n = 0
    for line in (d / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, _, rel = line.partition("  ")
        p = (d / rel.lstrip("*").strip()).resolve()
        if d.resolve() not in p.parents or not p.is_file() or file_sha(p) != digest.strip().lower():
            raise RuntimeError(f"Model {d.name}: {rel.strip()} khong khop SHA256SUMS")
        n += 1
    if not n:
        raise RuntimeError(f"Model {d.name}: SHA256SUMS rong")
    return n


def load_release(version):
    rsync_data(f"datasets/{version}/", DATASETS / version)
    d = DATASETS / version
    if not (d / "manifest.json").is_file():
        raise RuntimeError(f"Khong co dataset {version} tren Dataset")
    m = json.loads((d / "manifest.json").read_text())
    body = (d / "samples.jsonl").read_bytes()
    if hashlib.sha256(body).hexdigest() != m["sha256"]:
        raise RuntimeError(f"Dataset {version}: checksum khong khop manifest")
    return m, [json.loads(x) for x in body.decode("utf-8").splitlines() if x.strip()]


def active_model():
    try:
        a = json.loads(ACTIVE_FILE.read_text())
        return a if Path(a["path"]).is_dir() else None
    except (OSError, ValueError, KeyError):
        return None


def checkpoint():
    a = active_model()
    return Path(a["path"]) if a else None


def model_format(path=None):
    ck = Path(path) if path else checkpoint()
    if ck and (ck / "thresholds.json").is_file() and (ck / "checkpoint" / "config.json").is_file():
        return "multilabel_sigmoid"
    return "unsupported"


def checkpoint_ready():
    ck = checkpoint()
    if not ck or model_format(ck) != "multilabel_sigmoid":
        return False
    return all((ck / f).is_file() for f in ("SHA256SUMS", "thresholds.json", "checkpoint/config.json",
                                            "checkpoint/model.safetensors"))


def ai_request(method, path, payload=None, timeout=60, base=None):
    url = base or AI_ACTIVE["url"]
    if not url:
        raise RuntimeError("Chua dat WHITESEC_AI_GPU_URL - v2.9 CodeBERT chi chay tren dich vu GPU")
    tok = (CONF / "aiws-token").read_text().strip() if (CONF / "aiws-token").exists() else ""
    req = urllib.request.Request(url + path, method=method,
                                 data=None if payload is None else json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


GPU_APPROVAL = MODELS / "gpu-approved.json"


def gpu_status(model_dir, require_approval=True):
    if not AI_GPU_URL:
        return None, "chua dat WHITESEC_AI_GPU_URL"
    try:
        h = ai_request("GET", "/health", timeout=5, base=AI_GPU_URL)
    except Exception as e:
        return None, f"dich vu GPU {AI_GPU_URL} khong tra loi ({str(e)[:120]})"
    want = file_sha(Path(model_dir) / "SHA256SUMS") if (Path(model_dir) / "SHA256SUMS").is_file() else None
    why = (f"status={h.get('status')}" if h.get("status") != "ok" else
           f"device={h.get('device')} (khong phai cuda)" if not str(h.get("device", "")).startswith("cuda") else
           (f"dich vu GPU dang chay model khac (sha {str(h.get('checkpoint_sha256'))[:12]}, can {str(want)[:12]})"
            if not want or h.get("checkpoint_sha256") != want else None))
    if not why and require_approval:
        try:
            ap = json.loads(GPU_APPROVAL.read_text())
            if ap.get("checkpoint_sha256") != want or ap.get("gpu_url") != AI_GPU_URL:
                why = "chua gpu-check DAT cho model nay"
        except (OSError, ValueError):
            why = "chua gpu-check DAT (python3 whitesec_worker.py gpu-check)"
    return h, why


def use_gpu(model_dir, health):
    AI_ACTIVE.update(url=AI_GPU_URL, kind="gpu", model_dir=Path(model_dir), device=health.get("device"),
                     gpu_name=health.get("gpu_name"))


def prf(tp, fp, fn):
    pr = tp / (tp + fp) if tp + fp else 0.0
    rc = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * pr * rc / (pr + rc) if pr + rc else 0.0
    return {"precision": round(pr, 4), "recall": round(rc, 4), "f1": round(f1, 4), "tp": tp, "fp": fp, "fn": fn,
            "support": tp + fn}


def multilabel_metrics(rows, by_id, classes):
    def block(rs, subset=False):
        per = {}
        for c in classes:
            tp = sum(1 for r in rs if c in r["labels"] and c in by_id[r["sample_id"]]["flagged_classes"])
            fp = sum(1 for r in rs if c not in r["labels"] and c in by_id[r["sample_id"]]["flagged_classes"])
            fn = sum(1 for r in rs if c in r["labels"] and c not in by_id[r["sample_id"]]["flagged_classes"])
            per[c] = prf(tp, fp, fn)
        neg = [r for r in rs if not r["labels"]]
        fa = sum(1 for r in neg if by_id[r["sample_id"]]["flagged_classes"]) / len(neg) if neg else None
        if subset:
            per = {c: v for c, v in per.items() if v["support"] > 0}
        macro = round(sum(v["f1"] for v in per.values()) / len(per), 4) if per else None
        return {"per_group": per, "macro_f1": macro, "macro_over": "nhom co mau duong" if subset else "6 nhom",
                "false_alarm_on_negatives": None if fa is None else round(fa, 4), "n": len(rs), "negatives": len(neg)}
    out = block(rows)
    out["by_language"] = {lang: block([r for r in rows if r["language"] == lang], True)
                          for lang in sorted({r["language"] for r in rows})}
    out["by_unit"] = {u: block([r for r in rows if (r.get("metadata") or {}).get("unit", "function") == u], True)
                      for u in sorted({(r.get("metadata") or {}).get("unit", "function") for r in rows})}
    pairs = {}
    for r in rows:
        md = r.get("metadata") or {}
        if md.get("pair_id"):
            pairs.setdefault(md["pair_id"], {})[md.get("version")] = r
    ok = both = total = 0
    for d in pairs.values():
        b, a = d.get("before_fix"), d.get("after_fix")
        if not b or not a or not b["labels"]:
            continue
        c = b["labels"][0]
        total += 1
        pb, pa = by_id[b["sample_id"]], by_id[a["sample_id"]]
        ok += int(pb["probabilities"][c] > pa["probabilities"][c])
        both += int(c in pb["flagged_classes"] and c in pa["flagged_classes"])
    out["pairwise"] = {"pairs": total, "before_scored_higher": round(ok / total, 4) if total else None,
                       "both_flagged_rate": round(both / total, 4) if total else None}
    return out


def model_check_multilabel(model_dir, meta, job_id, work_dir):
    version = meta.get("dataset_version")
    if not version:
        raise RuntimeError("MODEL.json khong ghi dataset_version - khong kiem tra duoc model")
    manifest, samples = load_release(version)
    rows = [s for s in samples if s["split"] == "validation"]
    if not rows:
        raise RuntimeError(f"Dataset {version} khong co mau validation")
    if any("labels" not in r for r in rows):
        raise RuntimeError(f"Dataset {version} la dang 1 nhan (cu) - can phat hanh lai bang whitesec-dataset v2.6")
    vctx = model_val_contexts(model_dir) if model_needs_context(model_dir) else {}
    t0 = time.time()
    ai_rows, model, ai_timing = ai_predict(
        [{"id": r["sample_id"], "language": r["language"], "code": r["code"]}
         | ({"context": vctx[r["sample_id"]]} if r["sample_id"] in vctx else {}) for r in rows], job_id,
        lambda d, t: set_progress(15 + 10 * d / t, "Kiểm tra model mới trên tập validation", f"{d}/{t} mẫu"),
        long_mode="head")
    elapsed = round(time.time() - t0, 1)
    by_id = {a["id"]: a for a in ai_rows}
    metrics = multilabel_metrics(rows, by_id, list(CLASSES))
    got, exp = metrics["macro_f1"], round(float(meta["expected_val_macro_f1"]), 4)
    src_val = ((manifest.get("source") or {}).get("files_sha256") or {}).get("val.jsonl")
    same_data = bool(src_val) and src_val == (meta.get("train_data_sha256") or {}).get("val")
    repro = {"expected_val_macro_f1": exp, "infra_val_macro_f1": got, "abs_diff": round(abs(got - exp), 4),
             "tolerance": MODEL_CHECK_TOLERANCE, "same_validation_data": same_data,
             "expected_false_alarm": meta.get("expected_false_alarm"),
             "infra_false_alarm": metrics["false_alarm_on_negatives"],
             "reproduced": bool(same_data and abs(got - exp) <= MODEL_CHECK_TOLERANCE)}
    evaluation = {
        "dataset_version": version, "split": "validation", "final_test": False, "model_format": "multilabel_sigmoid",
        "samples": len(rows), "samples_by_language": dict(Counter(r["language"] for r in rows)),
        "dataset_sha256": manifest["sha256"], "dataset_source_sha256": (manifest.get("source") or {}).get("files_sha256"),
        "metrics": metrics, "thresholds": meta.get("thresholds"),
        "macro": {"CodeBERT_multilabel": {
            **{lang: {k: round(sum(v[k] for v in b["per_group"].values()) / len(b["per_group"]), 4)
                      for k in ("precision", "recall", "f1")}
               for lang, b in metrics["by_language"].items() if b["per_group"]},
            "ALL": {k: round(sum(v[k] for v in metrics["per_group"].values()) / len(metrics["per_group"]), 4)
                    for k in ("precision", "recall", "f1")}}},
        "codebert": {"model": model, "model_name": meta.get("name"), "timing_seconds": ai_timing,
                     "checkpoint_sha256": meta.get("checkpoint_sha256"),
                     "truncated": sum(1 for a in ai_rows if a.get("truncated")),
                     "flagged": sum(1 for a in ai_rows if a.get("flagged"))},
        "codebert_reproduction": repro, "long_input": None, "timing_seconds": {"codebert_s": elapsed,
                                                          "per_sample_s": round(elapsed / len(rows), 3)},
        "note": ("Kiem tra khi nap model nhieu nhan: chay tren tap validation, nguong tung nhom tu thresholds.json, "
                 "so macro-F1 voi metrics_val.json (sai lech <= 0.01). Model chi duoc dung khi 'reproduced' = true. "
                 "Tap test khong dung."),
    }
    if AI_LONG_MODE == "chunk" and (model or {}).get("inference") != "window":
        try:
            evaluation["long_input"] = long_input_compare(rows, by_id, job_id, "Kiểm tra model")
        except Exception as e:
            evaluation["long_input"] = {"error": f"{type(e).__name__}: {e}"[:500]}
    return repro["reproduced"], evaluation


def record_model_check(job_id, meta, passed, activated, evaluation, error, started):
    report = {"evaluation": evaluation, "error": error}
    try:
        with db() as c:
            c.execute(SQL["insert_model_check"], (uuid.uuid4().hex, job_id, meta.get("name") or "?",
                                                 meta.get("checkpoint_sha256") or "0" * 64, meta.get("dataset_version"),
                                                 "passed" if passed else "failed", activated, jsonb(report), started, now()))
    except Exception as e:
        out(f"Khong ghi duoc model_check: {e}")


def load_model(job_id, work_dir):
    a = active_model()
    try:
        rsync_data("models/LATEST", MODELS / "LATEST.remote", delete=False)
        name = (MODELS / "LATEST.remote").read_text().strip()
        if not name:
            raise RuntimeError("Model Artifact Storage chua co model nao (whitesec-model publish)")
        rsync_data(f"models/{name}/", MODEL_STORE / name)
        cand = MODEL_STORE / name
        meta = json.loads((cand / "MODEL.json").read_text())
        n = check_sums(cand)
        sha = file_sha(cand / "SHA256SUMS")
        if sha != meta.get("checkpoint_sha256"):
            raise RuntimeError(f"Model {name}: SHA256SUMS khac MODEL.json")
    except Exception as e:
        if not a:
            raise RuntimeError(f"Khong lay duoc model hop le tu Dataset va chua co model nao: {e}")
        log_event("WARNING", f"Khong dong bo duoc model, dung tiep {a['name']}: {e}", "model", job_id)
        ensure_codebert(Path(a["path"]))
        return {**a, "changed": False, "warning": str(e)[:300]}
    if a and a["checkpoint_sha256"] == sha:
        ensure_codebert(cand)
        return {**a, "changed": False, "files_checked": n}

    try:
        rej = json.loads(REJECTED_FILE.read_text())
    except (OSError, ValueError):
        rej = {}
    if rej.get("checkpoint_sha256") == sha:
        msg = f"Model moi {name} da KHONG dat kiem tra luc {rej.get('at')} - khong kiem lai: {rej.get('reason')}"
        if not a:
            raise RuntimeError(msg)
        log_event("WARNING", msg + f" - dung tiep {a['name']}", "model", job_id)
        ensure_codebert(Path(a["path"]))
        return {**a, "changed": False, "rejected_candidate": name, "rejected_reason": rej.get("reason")}
    if model_format(cand) != "multilabel_sigmoid":
        passed, evaluation, error, started = False, None, (
            f"Model {name} khong phai dang nhieu nhan (thieu thresholds.json / checkpoint/config.json) - "
            "v2.9 chi ho tro multilabel_sigmoid"), now()
    else:
        h, why = gpu_status(cand, require_approval=False)
        if why:
            msg = f"Model moi {name} ({sha[:12]}) chua kiem tra duoc tren GPU: {why}"
            if not a:
                raise RuntimeError(msg + " - cai model nay len dich vu GPU roi quet lai")
            log_event("WARNING", msg + f" - dung tiep {a['name']} (cai {name} len dich vu GPU de chuyen sang)",
                      "model", job_id)
            ensure_codebert(Path(a["path"]))
            return {**a, "changed": False, "pending_candidate": name, "pending_reason": why}
        started = now()
        log_event("INFO", f"Model moi {name} ({sha[:12]}) - kiem tra tren tap validation qua GPU "
                          f"{h.get('gpu_name') or h.get('device')}", "model", job_id)
        set_progress(15, "Kiểm tra model mới trên tập validation (GPU)", name)
        passed, evaluation, error = False, None, None
        try:
            use_gpu(cand, h)
            passed, evaluation = model_check_multilabel(cand, meta, job_id, work_dir)
            if not passed:
                r = evaluation["codebert_reproduction"]
                error = (f"Khong tai tao duoc ket qua huan luyen: val macro-F1 {r['infra_val_macro_f1']} vs "
                         f"{r['expected_val_macro_f1']} (cung du lieu: {r['same_validation_data']})")
        except Exception as e:
            error = f"Kiem tra model loi: {e}"[:2000]
            if isinstance(e, RuntimeError) and "Dich vu GPU loi" in str(e):
                log_event("ERROR", f"Model moi {name}: {error}", "model", job_id)
                if not a:
                    raise RuntimeError(error) from e
                ensure_codebert(Path(a["path"]))
                return {**a, "changed": False, "pending_candidate": name, "pending_reason": error}
    if passed:
        info = {"name": name, "checkpoint_sha256": sha, "path": str(cand.resolve()), "activated_at": now(),
                "dataset_version": meta.get("dataset_version"), "format": model_format(cand)}
        tmp = ACTIVE_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(info, indent=2))
        os.replace(tmp, ACTIVE_FILE)
        r = evaluation["codebert_reproduction"]
        tmp = GPU_APPROVAL.with_suffix(".tmp")
        tmp.write_text(json.dumps({"checkpoint_sha256": sha, "model": name, "gpu_url": AI_GPU_URL,
                                   "gpu": AI_ACTIVE.get("gpu_name"), "val_macro_f1": r["infra_val_macro_f1"],
                                   "expected": r["expected_val_macro_f1"], "approved_at": now(),
                                   "report": f"model_checks (job {job_id})"}, indent=2))
        os.replace(tmp, GPU_APPROVAL)
        REJECTED_FILE.unlink(missing_ok=True)
        record_model_check(job_id, meta, True, True, evaluation, None, started)
        log_event("INFO", f"Model {name} dat kiem tra tren GPU -> dang dung", "model", job_id, reproduction=r)
        return {**info, "changed": True, "files_checked": n}
    record_model_check(job_id, meta, False, False, evaluation, error, started)
    log_event("ERROR", f"Model {name} KHONG dat kiem tra: {error}", "model", job_id)
    tmp = REJECTED_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps({"checkpoint_sha256": sha, "model": name, "reason": error, "at": now()}, indent=2))
    os.replace(tmp, REJECTED_FILE)
    if a:
        ensure_codebert(Path(a["path"]))
        return {**a, "changed": False, "rejected_candidate": name, "rejected_reason": error}
    raise RuntimeError(f"Model {name} khong dat kiem tra va chua co model nao khac: {error}")


def git_env():
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    key = HOME / ".ssh" / "id_ed25519_gitlab_ro"
    if key.exists():
        env["GIT_SSH_COMMAND"] = (f"ssh -i {key} -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes "
                                  f"-o UserKnownHostsFile={HOME}/.ssh/whitesec_known_hosts")
    return env


def fetch_intake(intake, run_dir):
    repo, branch, commit = intake["repo"], intake["branch"], intake["commit"]
    if not re.fullmatch(r"git@gitlab\.com:[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)+\.git", repo) or \
            not re.fullmatch(r"(scan|zip)/\d{1,12}", branch) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise RuntimeError("Thong tin whitesec-intake khong hop le")
    bare = run_dir / "intake.git"
    env = git_env()
    sh(["git", "init", "--bare", "--quiet", str(bare)], timeout=60)
    sh(["git", "--git-dir", str(bare), "fetch", "--quiet", "--no-tags", "--depth", "1", repo,
        f"refs/heads/{branch}:refs/whitesec/source"], timeout=900, env=env)
    got = sh(["git", "--git-dir", str(bare), "rev-parse", "refs/whitesec/source^{commit}"], timeout=60).stdout.strip()
    if got != commit:
        raise RuntimeError(f"Nhanh {branch} tren GitLab dang o {got[:12]}, khac commit da day {commit[:12]} - dung quet")
    src = run_dir / "source"
    src.mkdir()
    tar_path = run_dir / "source.tar"
    sh(["git", "--git-dir", str(bare), "archive", "--format=tar", "-o", str(tar_path), commit], timeout=600)
    with tarfile.open(tar_path) as tar:
        tar.extractall(src, filter="data")
    tar_path.unlink()
    shutil.rmtree(bare, ignore_errors=True)
    return make_readonly(src)


def make_readonly(src):
    for p in [src, *src.rglob("*")]:
        if p.is_dir() and not p.is_symlink():
            p.chmod(0o555)
        elif p.is_file() and not p.is_symlink():
            p.chmod(0o444)
    return src


UPLOAD_MAX_FILES, UPLOAD_MAX_FILE, UPLOAD_MAX_TOTAL = 50000, 200 * 1024 * 1024, 2 * 1024 * 1024 * 1024


def local_zip(job):
    name = (job.get("upload") or {}).get("local_zip")
    if not name:
        return None
    if not LOCAL_ZIP_RE.fullmatch(name) or name != f"job-{job['id']:08d}.zip":
        raise RuntimeError(f"Ten ZIP kem job khong hop le: {name!r}")
    return INBOX / name


def fetch_upload(job, run_dir):
    up = job["upload"]
    zp = local_zip(job)
    if zp is None:
        raise RuntimeError("Job tai len khong kem ZIP (ma nguon khong con luu trong database) - tai lai tren Dashboard")
    if not zp.is_file():
        raise RuntimeError(f"Khong thay ZIP kem job: {zp.name}")
    data = zp.read_bytes()
    if hashlib.sha256(data).hexdigest() != up["sha256"]:
        raise RuntimeError("ZIP kem job khong khop SHA-256 cua job")
    src = run_dir / "source"
    src.mkdir()
    root = src.resolve()
    files = total = 0
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        for info in zf.infolist():
            name = info.filename.replace("\\", "/")
            parts = [x for x in name.split("/") if x not in ("", ".")]
            if name.startswith("/") or re.match(r"^[A-Za-z]:", name) or ".." in parts or "\x00" in name:
                raise RuntimeError(f"ZIP co duong dan khong an toan: {name[:100]}")
            if info.flag_bits & 0x1 or stat.S_ISLNK(info.external_attr >> 16):
                raise RuntimeError(f"ZIP co file ma hoa hoac symlink: {name[:100]}")
            if info.is_dir() or not parts:
                continue
            target = root.joinpath(*parts)
            if root not in target.parents:
                raise RuntimeError(f"ZIP co duong dan ra ngoai thu muc: {name[:100]}")
            files += 1
            if files > UPLOAD_MAX_FILES:
                raise RuntimeError("ZIP co qua nhieu file")
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as fsrc, open(target, "xb") as fdst:
                size = 0
                while chunk := fsrc.read(1 << 20):
                    size += len(chunk)
                    total += len(chunk)
                    if size > UPLOAD_MAX_FILE or total > UPLOAD_MAX_TOTAL:
                        raise RuntimeError("ZIP giai nen vuot gioi han dung luong (chong zip bomb)")
                    fdst.write(chunk)
    return make_readonly(src)


def _triage_rules():
    if not TRIAGE_POLICY.is_file():
        return None, None, []
    raw = TRIAGE_POLICY.read_bytes()
    pol = json.loads(raw)
    return pol, hashlib.sha256(raw).hexdigest(), [r for r in pol.get("rules", []) if r.get("enabled")]


def _triage_reason(rel, path, rules, max_check):
    parts = rel.split("/")
    dirs, name, low = parts[:-1], parts[-1], parts[-1].lower()
    for r in rules:
        k = r.get("kind")
        if k == "dir" and any(d in r["patterns"] for d in dirs):
            return r["id"], r["reason"]
        if k == "glob" and any(fnmatch.fnmatch(low, g.lower()) for g in r["patterns"]):
            return r["id"], r["reason"]
        if k == "test" and (any(d in r.get("dirs", []) for d in dirs) or
                            any(fnmatch.fnmatch(name, g) for g in r.get("globs", []))):
            return r["id"], r["reason"]
    size = path.stat().st_size
    for r in rules:
        k = r.get("kind")
        if k == "generated" and size:
            try:
                with path.open("rb") as f:
                    head = f.read(1500).decode("utf-8", "replace").lower()
            except OSError:
                continue
            head = "\n".join(head.splitlines()[:6])
            if any(m in head for m in r["patterns"]):
                return r["id"], r["reason"]
        if k == "minified" and Path(name).suffix.lower() in r["extensions"] and r["min_bytes"] <= size <= max_check:
            try:
                data = path.read_bytes()
            except OSError:
                continue
            lines = data.count(b"\n") + 1
            if len(data) / lines > r["max_avg_line"]:
                return r["id"], r["reason"]
    return None


def triage_source(source, run_dir):
    pol, pol_sha, rules = _triage_rules()
    if not rules:
        return source, {"policy": None, "note": "khong co triage-policy.json hoac khong luat nao bat - quet toan bo"}
    t0 = time.time()
    src, view = Path(source), run_dir / "scan_view"
    view.mkdir()
    kept = 0
    skipped, by_rule = [], Counter()
    max_check = int(pol.get("max_minified_check_bytes", 2_000_000))
    for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
        rel_dir = Path(dirpath).relative_to(src)
        for fn in filenames:
            p = Path(dirpath) / fn
            if p.is_symlink() or not p.is_file():
                continue
            rel = (rel_dir / fn).as_posix()
            hit = _triage_reason(rel, p, rules, max_check)
            if hit:
                by_rule[hit[0]] += 1
                if len(skipped) < 1000:
                    skipped.append({"file": rel, "rule": hit[0], "reason": hit[1]})
                continue
            dst = view / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            try:
                os.link(p, dst)
            except OSError:
                shutil.copy2(p, dst)
            kept += 1
    make_readonly(view)
    summary = {"policy": pol.get("version"), "policy_sha256": pol_sha, "enabled_rules": [r["id"] for r in rules],
               "files_kept": kept, "files_skipped": sum(by_rule.values()), "skipped_by_rule": dict(by_rule),
               "skipped": skipped, "skipped_list_truncated": max(0, sum(by_rule.values()) - len(skipped)),
               "seconds": round(time.time() - t0, 2)}
    out(f"Loc file ({pol.get('version')}): giu {kept}, bo {summary['files_skipped']} {dict(by_rule)}")
    return view, summary


def remove_tree(path):
    if not path.exists():
        return
    for p in [path, *path.rglob("*")]:
        if p.is_dir() and not p.is_symlink():
            p.chmod(0o755)
    shutil.rmtree(path, ignore_errors=True)


def docker_base(name, source):
    return ["docker", "run", "--rm", "--name", name, "--user", f"{os.getuid()}:{os.getgid()}",
            "-e", "HOME=/tmp", "-e", "XDG_CACHE_HOME=/tmp/.cache", "--network", "none", "--read-only",
            "--tmpfs", "/tmp", "--cpus", "1", "--memory", "1536m", "--pids-limit", "512", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "-v", f"{source}:/src:ro", "-w", "/src"]


def image_info(image):
    try:
        r = sh(["docker", "image", "inspect", image, "--format", "{{.Id}}"], check=False)
    except OSError:
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def run_tool(name, cmd, out_dir, expected_codes):
    entry = {"tool_name": name, "status": "failed", "started_at": now(), "exit_code": None,
             "error_message": None, "raw_report": {}}
    raw_path, log_path = out_dir / f"{name}.json", out_dir / f"{name}.log"
    try:
        with raw_path.open("w") as so, log_path.open("w") as se:
            r = subprocess.run(cmd, stdout=so, stderr=se, timeout=TOOL_TIMEOUT)
        entry["exit_code"] = r.returncode
        raw = json.loads(raw_path.read_text() or "null")
        if not isinstance(raw, dict) or not isinstance(raw.get("results"), list) or not isinstance(raw.get("errors"), list):
            raise ValueError("Bao cao JSON khong co results/errors")
        entry["raw_report"] = raw
        if r.returncode not in expected_codes:
            raise ValueError(f"Exit code {r.returncode} ngoai du kien; log: {log_path.read_text()[-800:]}")
        entry["status"] = "completed"
    except subprocess.TimeoutExpired:
        entry["error_message"] = f"Qua {TOOL_TIMEOUT}s"
    except Exception as e:
        entry["error_message"] = str(e)[:2000]
    finally:
        try:
            subprocess.run(["docker", "rm", "-f", cmd[cmd.index("--name") + 1]], capture_output=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            pass
    entry["finished_at"] = now()
    return entry


def _timed(fn, *args):
    t0 = time.time()
    res = fn(*args)
    return res, round(time.time() - t0, 1)


def _engine_failed(name, err):
    return {"tool_name": name, "status": "failed", "started_at": now(), "finished_at": now(), "exit_code": None,
            "error_message": f"Loi khong mong doi khi chay {name}: {err}"[:2000], "raw_report": {}}


def run_engines(job, run_id, run_dir, source, ruleset, model):
    mode = "parallel" if PARALLEL_ENGINES else "sequential"
    t0 = time.time()
    if not PARALLEL_ENGINES:
        set_progress(30, "Semgrep đang quét")
        sg, sg_s = _timed(run_semgrep, run_id, run_dir, source, ruleset)
        (cb, ai_results), cb_s = _timed(run_codebert, job, source, model)
    else:
        ENGINE_STATE.clear()
        ENGINE_STATE["Semgrep"] = "đang quét"
        set_progress(30, "Semgrep + CodeBERT chạy song song")

        def semgrep_task():
            try:
                r = _timed(run_semgrep, run_id, run_dir, source, ruleset)
            except Exception as e:
                r = (_engine_failed("semgrep", e), 0.0)
            ENGINE_STATE["Semgrep"] = f"xong ({r[0]['status']}, {r[1]:.0f}s)"
            return r

        def codebert_task():
            try:
                return _timed(run_codebert, job, source, model)
            except Exception as e:
                return (_engine_failed("codebert", e), []), 0.0

        try:
            with ThreadPoolExecutor(max_workers=2, thread_name_prefix="engine") as ex:
                f_sg, f_cb = ex.submit(semgrep_task), ex.submit(codebert_task)
                sg, sg_s = f_sg.result()
                (cb, ai_results), cb_s = f_cb.result()
        finally:
            ENGINE_STATE.clear()
    wall = round(time.time() - t0, 1)
    timing = {"mode": mode, "semgrep_s": sg_s, "codebert_s": cb_s, "wall_s": wall,
              "saved_s": round(max(0.0, sg_s + cb_s - wall), 1)}
    log_event("INFO", f"Engines ({mode}): Semgrep {sg_s}s, CodeBERT {cb_s}s, tong {wall}s", "processing",
              job["id"], **timing)
    return sg, cb, ai_results, timing


def ensure_codebert(model_dir):
    h, why = gpu_status(model_dir)
    if why:
        out(f"CodeBERT GPU khong dung duoc: {why}")
        raise RuntimeError(f"CodeBERT GPU khong dung duoc: {why}")
    use_gpu(model_dir, h)
    return h


def collect_units_lizard(source):
    cmd = ["docker", "run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp", "--memory", "2g",
           "--cpus", "2", "--pids-limit", "128", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
           "-v", f"{Path(source).resolve()}:/src:ro", "--entrypoint", "python", CODEBERT_IMAGE, "aiws_infer.py",
           "units", "--root", "/src", "--max-file-bytes", str(AI_MAX_FILE_BYTES)] + \
          (["--context"] if model_needs_context() else []) + \
          sum((["--exclude", e] for e in EXCLUDES if "/" not in e), [])
    r = sh(cmd, timeout=TOOL_TIMEOUT)
    data = json.loads(r.stdout)
    skipped = dict(data.get("skipped") or {})
    skipped["not_scored"] = data.get("not_scored") or []
    return data["units"], skipped


def collect_units(source):
    if model_format() != "multilabel_sigmoid":
        raise RuntimeError("Model dang dung khong phai dang nhieu nhan (multilabel_sigmoid) - v2.9 khong ho tro")
    return collect_units_lizard(source)


_UNIT_KEYS = ("id", "file", "function", "start", "end", "language", "unit", "code", "context")


def model_needs_context(model_dir=None):
    d = Path(model_dir) if model_dir else checkpoint()
    return bool(d) and (d / "context" / "ctx_val.jsonl").is_file()


def model_val_contexts(model_dir):
    out = {}
    p = Path(model_dir) / "context" / "ctx_val.jsonl"
    for line in p.read_text(encoding="utf-8").splitlines():
        if line.strip():
            d = json.loads(line)
            cs = [c["snippet"] for c in ((d.get("payload") or {}).get("callees") or [])]
            if cs:
                out[d["id"]] = cs
    return out


def cache_fingerprint(model, info, long_mode):
    src = CODEBERT_DIR / "aiws_infer.py"
    parts = {"cache": 1, "model": (model or {}).get("checkpoint_sha256"),
             "aiws_infer": file_sha(src) if src.is_file() else None,
             "format": info.get("format"), "inference": info.get("inference"), "window": info.get("window"),
             "max_len": info.get("max_len"), "thresholds": info.get("thresholds"),
             "context_mode": info.get("context_mode"), "verify": (info.get("verify") or {}).get("version"),
             "long_mode": long_mode, "long_input": info.get("long_input")}
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode()).hexdigest(), parts


def _cache_db(fp):
    d = CACHE_DIR / fp[:16]
    d.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(d / "results.sqlite", timeout=30)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("CREATE TABLE IF NOT EXISTS r (k TEXT PRIMARY KEY, v TEXT NOT NULL, hits INTEGER DEFAULT 0, "
                "created TEXT, last_hit TEXT)")
    meta = d / "FINGERPRINT.json"
    if not meta.exists():
        meta.write_text(json.dumps({"fingerprint": fp, "created_at": now()}, indent=2))
    return con


_CACHE_FILES = ("results.sqlite", "results.sqlite-wal", "results.sqlite-shm", "FINGERPRINT.json")


_AGE = "julianday(COALESCE(last_hit, created))"


def _cache_dir_mb():
    if not CACHE_DIR.exists():
        return 0.0
    return sum(f.stat().st_size for f in CACHE_DIR.rglob("*") if f.is_file()) / 1e6


def _cache_compact(con):
    con.commit()
    con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    con.isolation_level = None
    con.execute("VACUUM")
    con.isolation_level = ""


def cache_purge(current_fp=None, dry=False):
    st = {"ttl_hours": AI_CACHE_TTL_HOURS, "max_mb": AI_CACHE_MAX_MB, "expired": 0, "evicted": 0,
          "dirs_removed": [], "mb_before": round(_cache_dir_mb(), 1), "dry_run": dry}
    if not CACHE_DIR.exists():
        st["mb_after"] = 0.0
        return st
    cur = (current_fp or "")[:16]
    dbs = [d for d in sorted(CACHE_DIR.iterdir()) if (d / "results.sqlite").is_file()]
    for d in dbs:
        con = sqlite3.connect(d / "results.sqlite", timeout=30)
        try:
            n_old = 0
            if AI_CACHE_TTL_HOURS > 0:
                cond = f"{_AGE} < julianday('now', ?)"
                arg = (f"-{AI_CACHE_TTL_HOURS} hours",)
                n_old = con.execute(f"SELECT COUNT(*) FROM r WHERE {cond}", arg).fetchone()[0]
                if n_old and not dry:
                    with con:
                        con.execute(f"DELETE FROM r WHERE {cond}", arg)
            st["expired"] += n_old
            left = con.execute("SELECT COUNT(*) FROM r").fetchone()[0] - (n_old if dry else 0)
            if left <= 0 and d.name != cur:
                if not dry:
                    con.close()
                    con = None
                    for fn in _CACHE_FILES:
                        (d / fn).unlink(missing_ok=True)
                    try:
                        d.rmdir()
                    except OSError:
                        pass
                st["dirs_removed"].append(d.name)
            elif n_old and not dry:
                _cache_compact(con)
        finally:
            if con is not None:
                con.close()
    for _ in range(50):
        if AI_CACHE_MAX_MB <= 0 or dry or _cache_dir_mb() <= AI_CACHE_MAX_MB:
            break
        oldest = None
        for d in sorted(CACHE_DIR.iterdir()):
            f = d / "results.sqlite"
            if not f.is_file():
                continue
            con = sqlite3.connect(f, timeout=30)
            row = con.execute(f"SELECT MIN({_AGE}), COUNT(*) FROM r").fetchone()
            con.close()
            if row[1] and (oldest is None or row[0] < oldest[1]):
                oldest = (f, row[0], row[1])
        if oldest is None:
            break
        f, _age, n = oldest
        k = max(500, n // 10)
        con = sqlite3.connect(f, timeout=30)
        try:
            with con:
                con.execute(f"DELETE FROM r WHERE k IN (SELECT k FROM r ORDER BY {_AGE} LIMIT ?)", (k,))
            st["evicted"] += min(k, n)
            _cache_compact(con)
        finally:
            con.close()
        if _cache_dir_mb() <= AI_CACHE_MAX_MB * 0.9:
            break
    if AI_CACHE_MAX_MB > 0 and dry:
        st["over_cap"] = _cache_dir_mb() > AI_CACHE_MAX_MB
    st["mb_after"] = round(_cache_dir_mb(), 1)
    return st


def _unit_key(u):
    ctx = u.get("context")
    tail = ("\x00ctx\x00" + json.dumps(ctx, ensure_ascii=False)) if ctx else ""
    return hashlib.sha256(f"{u.get('language', '')}\x00{u.get('code', '')}{tail}".encode("utf-8", "surrogatepass")).hexdigest()


def ai_predict(units, job_id, on_batch=None, long_mode=None):
    results, timing = [], {"classifier_s": 0.0, "verifier_s": 0.0, "units": 0, "windows": 0}
    info = {}
    order = list(units)
    units = sorted(units, key=lambda u: len(u.get("code") or ""))
    for i in range(0, len(units), AI_BATCH):
        body = {"job_id": str(job_id), "units": units[i:i + AI_BATCH]}
        if long_mode:
            body["long_mode"] = long_mode
        try:
            r = ai_request("POST", "/v1/predict", body, AI_GPU_TIMEOUT)
        except (urllib.error.URLError, OSError) as e:
            log_event("ERROR", f"Dich vu GPU {AI_ACTIVE['url']} loi o lo {i}/{len(units)} ham: {str(e)[:200]}",
                      "model", job_id)
            raise RuntimeError(f"Dich vu GPU loi o lo {i}/{len(units)} ham: {str(e)[:300]}") from e
        results += r["results"]
        LAST_ACTIVITY[0] = time.time()
        if on_batch:
            on_batch(len(results), len(units))
        info = r.get("model") or info
        for k in ("classifier_s", "verifier_s", "units", "windows"):
            timing[k] = round(timing[k] + (r.get("timing_seconds") or {}).get(k, 0), 3)
    pos = {u.get("id"): n for n, u in enumerate(order)}
    results.sort(key=lambda x: pos.get(x.get("id"), len(pos)))
    return results, info, timing


def cached_predict(units, job_id, model, info, on_batch=None, long_mode=None):
    fp, parts = cache_fingerprint(model, info, long_mode)
    stats = {"enabled": AI_CACHE, "fingerprint": fp[:16], "hits": 0, "misses": len(units)}
    if not AI_CACHE or not units:
        r, i, t = ai_predict(units, job_id, on_batch, long_mode=long_mode)
        return r, i, t, stats
    try:
        ps = cache_purge(fp)
        stats["purge"] = ps
        if ps["expired"] or ps["evicted"] or ps["dirs_removed"]:
            out(f"Cache CodeBERT: xoa {ps['expired']} ket qua het han (> {AI_CACHE_TTL_HOURS:g} gio), "
                f"{ps['evicted']} vi vuot tran {AI_CACHE_MAX_MB:g} MB, {len(ps['dirs_removed'])} thu muc cu")
    except Exception as e:
        log_event("WARNING", f"Don cache CodeBERT loi: {e}"[:500], "model", job_id)
    con = _cache_db(fp)
    keys = [_unit_key(u) for u in units]
    found = {}
    fresh, farg = "", ()
    if AI_CACHE_TTL_HOURS > 0:
        fresh, farg = f" AND {_AGE} >= julianday('now', ?)", (f"-{AI_CACHE_TTL_HOURS} hours",)
    for i in range(0, len(keys), 500):
        chunk = keys[i:i + 500]
        q = con.execute(f"SELECT k, v FROM r WHERE k IN ({','.join('?' * len(chunk))}){fresh}", (*chunk, *farg))
        found.update({k: json.loads(v) for k, v in q})
    miss_idx = [i for i, k in enumerate(keys) if k not in found]
    stats.update(hits=len(units) - len(miss_idx), misses=len(miss_idx))
    out(f"Cache CodeBERT {fp[:12]}: dung lai {stats['hits']}/{len(units)} ham, cham moi {len(miss_idx)}")
    if on_batch and stats["hits"]:
        on_batch(0, max(1, len(miss_idx)))
    miss_idx.sort(key=lambda i: len(units[i].get("code") or ""))
    by_id, i_info = {}, info
    timing = {"classifier_s": 0.0, "verifier_s": 0.0, "units": 0, "windows": 0}
    done_n, total_n = 0, len(miss_idx)
    for b in range(0, total_n, AI_BATCH):
        part = miss_idx[b:b + AI_BATCH]
        new, inf, tm = ai_predict([units[i] for i in part], job_id, None, long_mode=long_mode)
        i_info = inf or i_info
        for k in ("classifier_s", "verifier_s", "units", "windows"):
            timing[k] = round(timing.get(k, 0) + (tm or {}).get(k, 0), 3)
        ts, rows = now(), []
        for r in new:
            by_id[r.get("id")] = r
        for i in part:
            r = by_id.get(units[i]["id"])
            if r is None:
                continue
            v = {k: x for k, x in r.items() if k not in _UNIT_KEYS}
            start = int(units[i].get("start") or 1)
            if isinstance(v.get("chunk_lines"), dict):
                v["chunk_lines"] = {c: [a - start, b2 - start] for c, (a, b2) in v["chunk_lines"].items()}
            if isinstance(v.get("suspect_lines"), dict):
                v["suspect_lines"] = {c: ([{**d, "line": d["line"] - start} for d in x if isinstance(d, dict)]
                                          if isinstance(x, list) else x) for c, x in v["suspect_lines"].items()}
            rows.append((keys[i], json.dumps(v), ts))
        with con:
            con.executemany("INSERT OR REPLACE INTO r (k, v, created) VALUES (?,?,?)", rows)
        done_n += len(part)
        if on_batch:
            on_batch(done_n, total_n)
    ts = now()
    hit_rows = []
    results = []
    for i, u in enumerate(units):
        if keys[i] in found:
            v = dict(found[keys[i]])
            start = int(u.get("start") or 1)
            if isinstance(v.get("chunk_lines"), dict):
                v["chunk_lines"] = {c: [a + start, b + start] for c, (a, b) in v["chunk_lines"].items()}
            if isinstance(v.get("suspect_lines"), dict):
                v["suspect_lines"] = {c: ([{**d, "line": d["line"] + start} for d in x if isinstance(d, dict)]
                                          if isinstance(x, list) else x) for c, x in v["suspect_lines"].items()}
            results.append({**{k: x for k, x in u.items() if k != "code"}, **v, "cached": True})
            hit_rows.append((ts, keys[i]))
        elif u["id"] in by_id:
            results.append(by_id[u["id"]])
    with con:
        con.executemany("UPDATE r SET hits = hits + 1, last_hit = ? WHERE k = ?", hit_rows)
    con.close()
    try:
        if AI_CACHE_MAX_MB > 0 and _cache_dir_mb() > AI_CACHE_MAX_MB:
            stats["purge_after"] = cache_purge(fp)
    except Exception as e:
        log_event("WARNING", f"Don cache CodeBERT (sau job) loi: {e}"[:500], "model", job_id)
    timing = dict(timing or {})
    timing.update(cache_hits=stats["hits"], cache_misses=stats["misses"])
    return results, i_info or info, timing, stats


def long_mode_effective(results, info, requested):
    if info.get("inference") == "window":
        w = info.get("window") or {}
        return f"model window (stride {w.get('stride')}, K {w.get('max_windows')}, pool {w.get('pool')})"
    if requested != "chunk":
        return "head"
    if any(r.get("long_mode") == "chunk" for r in results):
        return "chunk"
    if not (info.get("long_input") or {}).get("supported"):
        return "head (dich vu CodeBERT GPU chua ho tro cua so truot)"
    return "chunk"


def long_input_compare(rows, head_by_id, job_id, label):
    long_rows = [r for r in rows if head_by_id[r["sample_id"]].get("truncated")]
    res = {"mode": "chunk", "aggregation": "max", "samples": len(rows), "long_samples": len(long_rows),
           "long_share": round(len(long_rows) / len(rows), 4) if rows else None}
    if not long_rows:
        res["note"] = "Khong co mau nao > 512 token - hai che do cho ket qua nhu nhau"
        return res
    t0 = time.time()
    got, info, timing = ai_predict(
        [{"id": r["sample_id"], "language": r["language"], "code": r["code"]} for r in long_rows], job_id,
        lambda d, t: set_progress(25, f"{label}: đọc trọn hàm dài (cửa sổ trượt)", f"{d}/{t} mẫu"), long_mode="chunk")
    if not any(a.get("long_mode") == "chunk" for a in got):
        res["error"] = "Dich vu CodeBERT GPU chua ho tro cua so truot (aiws_infer.py cu)"
        return res
    chunk_by_id = {**head_by_id, **{a["id"]: a for a in got}}

    def pick(m):
        return {"macro_f1": m["macro_f1"], "false_alarm_on_negatives": m["false_alarm_on_negatives"],
                "per_group_f1": {c: v["f1"] for c, v in m["per_group"].items()},
                "per_group_recall": {c: v["recall"] for c, v in m["per_group"].items()}}
    cls = list(CLASSES)
    all_h, all_c = multilabel_metrics(rows, head_by_id, cls), multilabel_metrics(rows, chunk_by_id, cls)
    lh, lc = multilabel_metrics(long_rows, head_by_id, cls), multilabel_metrics(long_rows, chunk_by_id, cls)
    res.update({
        "all_samples": {"head": pick(all_h), "chunk": pick(all_c),
                        "delta_macro_f1": round((all_c["macro_f1"] or 0) - (all_h["macro_f1"] or 0), 4)},
        "long_samples_only": {"head": pick(lh), "chunk": pick(lc),
                              "delta_macro_f1": round((lc["macro_f1"] or 0) - (lh["macro_f1"] or 0), 4)},
        "windows": timing.get("windows"), "chunk_seconds": round(time.time() - t0, 1),
        "window_config": info.get("long_input"),
        "note": ("Nguong tung nhom duoc chon o che do head (luc train). Gop MAX nhieu cua so co the tang bao nham; "
                 "neu delta am, can chon lai nguong cho che do chunk tren tap validation."),
    })
    return res


def long_note(r, c):
    if (r.get("chunks") or 1) > 1:
        lines = (r.get("chunk_lines") or {}).get(c)
        txt = f" - ham dai {r.get('tokens')} token, doc {r['chunks']} doan"
        txt += f", doan nghi nhat dong {lines[0]}-{lines[1]}" if lines else ""
        return txt + (f", con {round((1 - r.get('coverage', 1)) * 100)}% chua doc" if r.get("truncated") else "")
    return " (bi cat sau 512 token)" if r.get("truncated") else ""


def run_codebert(job, source, model):
    entry = {"tool_name": "codebert", "status": "failed", "started_at": now(), "exit_code": None,
             "error_message": None, "tool_version": None, "raw_report": {},
             "config": {"service": AI_ACTIVE["url"], "backend": AI_ACTIVE["kind"], "device": AI_ACTIVE["device"],
                        "gpu_name": AI_ACTIVE["gpu_name"], "max_units": AI_MAX_UNITS, "model": model}}
    if not model or model.get("error") or not checkpoint_ready():
        entry.update(status="skipped", error_message=(model or {}).get("error") or "Chua co model CodeBERT dat kiem tra",
                     finished_at=now())
        return entry, []
    try:
        health = ai_request("GET", "/health", timeout=10)
        units, skipped = collect_units(source)
        sent = units[:AI_MAX_UNITS]
        not_scored = list(skipped.pop("not_scored", []) if isinstance(skipped, dict) else [])
        not_scored += [{k: u.get(k) for k in ("id", "file", "function", "start", "end", "language", "unit")}
                       | {"reason": "max_units"} for u in units[AI_MAX_UNITS:]]
        set_progress(50, "CodeBERT đang phân tích", f"0/{len(sent)} hàm")
        results, info, timing, cstats = cached_predict(
            sent, job["id"], model, health,
            lambda d, t: set_progress(50 + 35 * d / t, "CodeBERT đang phân tích", f"{d}/{t} hàm mới"),
            long_mode=AI_LONG_MODE) if sent else ([], health, {}, {"enabled": AI_CACHE, "hits": 0, "misses": 0})
        entry["config"]["cache"] = cstats
        m = info or health
        if m.get("format") != "multilabel_sigmoid":
            raise RuntimeError(f"Dich vu GPU tra ve format={m.get('format')!r} - v2.9 chi ho tro multilabel_sigmoid")
        entry["tool_version"] = f"codebert {model.get('name')} (nhieu nhan, nguong tung nhom, GPU)"
        eff = long_mode_effective(results, m, AI_LONG_MODE)
        entry["config"].update(backend_final=AI_ACTIVE["kind"], service_final=AI_ACTIVE["url"])
        if AI_LONG_MODE == "chunk" and eff != "chunk" and results:
            log_event("WARNING", f"CodeBERT: yeu cau cua so truot nhung dich vu chay {eff}", "model", job["id"])
        entry["config"].update(long_mode_requested=AI_LONG_MODE, long_mode=eff, long_input=m.get("long_input"))
        entry["config"].update(checkpoint_sha256=model.get("checkpoint_sha256"), model_format=m.get("format"),
                               thresholds=m.get("thresholds"),
                               model_val_macro_f1=m.get("model_val_macro_f1"), device=m.get("device"),
                               units_by_type=dict(Counter(u.get("unit", "function") for u in sent)))
        entry["raw_report"] = {"schema": m.get("schema", "aiws.codebert.v1"), "model": m, "timing_seconds": timing,
                               "units_total": len(units), "units_sent": len(sent), "files_skipped": skipped,
                               "not_scored": not_scored[:5000], "not_scored_total": len(not_scored),
                               "truncated_units": sum(1 for r in results if r.get("truncated")),
                               "long_input": {"mode": eff,
                                              "long_units": sum(1 for r in results if (r.get("tokens") or 0) > 512),
                                              "chunked_units": sum(1 for r in results if (r.get("chunks") or 1) > 1),
                                              "not_fully_read_units": sum(1 for r in results if r.get("truncated")),
                                              "windows": timing.get("windows")},
                               "flagged": sum(1 for r in results if r.get("flagged")),
                               "results": [r for r in results if r.get("flagged")]}
        th = m.get("thresholds") or {}
        entry["normalized_findings"] = [{
            "rule_id": f"codebert.{model.get('name')}", "cwes": [], "classes": [c], "confidence": "audit",
            "severity": SEVERITY.get(c, ""), "file": r.get("file"),
            "line": ((r.get("chunk_lines") or {}).get(c) or [r.get("start")])[0],
            "end_line": ((r.get("chunk_lines") or {}).get(c) or [None, r.get("end")])[1],
            "message": f"CodeBERT: {c} (p={r['probabilities'][c]:.2f} >= nguong {th.get(c)}) - "
                       f"{'doan module' if r.get('unit') == 'module_snippet' else 'ham'} {r.get('function')}"
                       f" (dong {r.get('start')}-{r.get('end')})" + long_note(r, c)}
            for r in results for c in r.get("flagged_classes") or []]
        entry["status"] = "completed"
        if len(units) > len(sent):
            entry["error_message"] = f"Chi gui {len(sent)}/{len(units)} ham (gioi han WHITESEC_AI_MAX_UNITS)"
        entry["_explain"], entry["config"]["explain"] = codebert_explain(sent, results, model)
        entry["finished_at"] = now()
        return entry, results
    except Exception as e:
        entry["error_message"] = f"Dich vu CodeBERT GPU loi: {e}"[:2000]
        entry["finished_at"] = now()
        return entry, []


def explain_units_of(report, codes):
    gate = report.get("gate") if isinstance(report.get("gate"), dict) else {}
    units, missing = [], 0
    for u in gate.get("units") or []:
        if not isinstance(u, dict) or not u.get("codebert_classes"):
            continue
        code = codes.get((u.get("file"), u.get("start"), u.get("end")))
        if code is None:
            missing += 1
            continue
        units.append({"id": str(u.get("id")), "file": u.get("file"), "start": u.get("start"), "end": u.get("end"),
                      "classes": list(u["codebert_classes"]), "code": code})
    return units, missing


def _gpu_env(path):
    keep = [ln.strip() for ln in EXPLAIN_ENV.read_text(encoding="utf-8").splitlines()
            if re.match(r"\s*AIWS_GPU_(URL|TOKEN)=.", ln)]
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write("\n".join(keep) + "\n")
    return len(keep) == 2


def run_explain(units, model, work_dir, timeout, worker_lock=False):
    def na(reason):
        return {"status": "unavailable", "units": 0, "explanations": {}, "reason": reason}
    if not units:
        return {"status": "done", "units": 0, "explanations": {}, "reason": "khong co ham CodeBERT gan co"}
    if not EXPLAIN_ON:
        return na("da tat (WHITESEC_EXPLAIN=0)")
    if not EXPLAIN_ENV.is_file() or not EXPLAIN_SCRIPT.is_file():
        return na(f"thieu {EXPLAIN_ENV if not EXPLAIN_ENV.is_file() else EXPLAIN_SCRIPT}")
    io_dir = Path(work_dir) / f"explain-{uuid.uuid4().hex[:8]}"
    io_dir.mkdir(mode=0o700, parents=True)
    name = f"whitesec-explain-{io_dir.name[8:]}-{os.getpid()}"
    try:
        if not _gpu_env(io_dir / "gpu.env"):
            return na("explain.env chua co AIWS_GPU_URL / AIWS_GPU_TOKEN")
        (io_dir / "in.json").write_text(json.dumps({
            "model": (model or {}).get("name"), "checkpoint_sha256": (model or {}).get("checkpoint_sha256"),
            "units": units, "max_blocks": EXPLAIN_MAX_BLOCKS, "batch": 8, "deadline": max(30, timeout - 20)}))
        cmd = ["docker", "run", "--rm", "--name", name, "--user", f"{os.getuid()}:{os.getgid()}",
               "--env-file", str(io_dir / "gpu.env"), "-e", "HOME=/tmp", "--cpus", "1",
               "-v", f"{io_dir}:/io", "-v", f"{EXPLAIN_SCRIPT}:/app/aiws_explain_run.py:ro",
               "-v", f"{EXPLAIN_MODELS}:/models:ro", "-v", f"{MODEL_STORE}:/worker_models:ro"]
        if worker_lock and (WORK / ".worker.lock").is_file():
            cmd += ["-v", f"{WORK / '.worker.lock'}:/worker.lock:ro"]
        cmd += [EXPLAIN_IMAGE, "python", "/app/aiws_explain_run.py"]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=60)
            return na(f"qua {timeout} s")
        (io_dir / "gpu.env").unlink(missing_ok=True)
        try:
            res = json.loads((io_dir / "out.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return na(f"container exit {r.returncode}: {(r.stderr or r.stdout)[-300:]}")
        if res.get("status") not in ("done", "skipped", "unavailable", "partial"):
            return na(f"ket qua la: {str(res.get('status'))[:50]}")
        return res
    finally:
        remove_tree(io_dir)


def explain_payload(units, missing, res, model):
    by_id = {u["id"]: u for u in units}
    rows = [{"unit_id": uid, "file": by_id[uid]["file"], "start": by_id[uid]["start"], "end": by_id[uid]["end"],
             "explain": ex} for uid, ex in (res.get("explanations") or {}).items() if uid in by_id]
    st = res.get("status")
    note = (res.get("reason") or "") + (f" | {missing} ham khong co doan code" if missing and st == "done" else "")
    if st == "done":
        mark = {"status": "done", "units": len(rows), "note": note.strip(" |")}
    elif st == "skipped":
        mark = {"status": "skipped", "units": 0, "note": note.strip(" |")}
    else:
        mark, rows = None, (rows if st == "partial" else [])
    return {"model_name": (model or {}).get("name"), "checkpoint_sha256": (model or {}).get("checkpoint_sha256"),
            "rows": rows, "mark": mark}


def codebert_explain(units, results, model):
    try:
        code = {u.get("id"): u.get("code") for u in units}
        todo, missing = [], 0
        for r in results:
            lv = r.get("levels") if isinstance(r.get("levels"), dict) else {}
            cls = sorted({*(r.get("flagged_classes") or []), *(k for k, v in lv.items() if v in ("strong", "weak"))})
            if not cls:
                continue
            c = code.get(r.get("id"))
            if not isinstance(c, str):
                missing += 1
                continue
            strong = any(lv.get(k) == "strong" for k in cls) or bool(r.get("flagged_classes"))
            pmax = max([(r.get("probabilities") or {}).get(k) or 0 for k in cls] or [0])
            todo.append({"id": str(r.get("id")), "file": r.get("file"), "start": r.get("start"), "end": r.get("end"),
                         "classes": cls, "code": c, "_rank": (0 if strong else 1, -pmax)})
        todo.sort(key=lambda t: t["_rank"])
        for t in todo:
            t.pop("_rank", None)
        if todo:
            set_progress(86, "CodeBERT: giải thích (aiws-explain, GPU)", f"{len(todo)} hàm")
        res = run_explain(todo, model, WORK / "explain-tmp", EXPLAIN_SECONDS)
    except Exception as e:
        todo, missing, res = [], 0, {"status": "unavailable", "reason": f"{type(e).__name__}: {e}"[:300]}
    payload = explain_payload(todo, missing, res, model)
    summary = {"status": res.get("status"), "units": len(payload["rows"]), "flagged": len(todo), "device": res.get("device"),
               "seconds": res.get("seconds"), "reason": res.get("reason"), "pending": payload["mark"] is None}
    return payload, summary


def cwe_numbers(value):
    vals = value if isinstance(value, list) else [value]
    return sorted({m.group(1).lstrip("0") or "0" for v in vals for m in re.finditer(r"CWE-?0*(\d+)", str(v), re.I)})


TOOL_LEVELS = ["Critical", "High", "Medium", "Low"]
_TOOL_IMPACT = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}


def tool_level(impact, confidence):
    base = _TOOL_IMPACT.get(str(impact or "").strip().lower(), "Medium")
    if str(confidence or "").strip().lower() == "high":
        return base
    return "Medium" if base in ("Critical", "High") else "Low"


def normalize_semgrep(raw):
    rows, fatal = [], [e for e in raw.get("errors", []) if e.get("level") != "warn"]
    for item in raw.get("results", []):
        extra = item.get("extra", {})
        md = extra.get("metadata", {}) or {}
        cwes = cwe_numbers(md.get("cwe"))
        classes = {CWE_TO_CLASS[c] for c in cwes if c in CWE_TO_CLASS}
        if md.get("vuln_class") in CLASSES:
            classes.add(md["vuln_class"])
        rows.append({"rule_id": item.get("check_id", ""), "cwes": cwes, "classes": sorted(classes),
                     "confidence": "high" if str(md.get("confidence", "")).lower() == "high" else "audit",
                     "impact_severity": str(md.get("severity") or "").lower() or None,
                     "tool_level": min((sem_level5(c, md.get("confidence"), md.get("severity"))
                                        for c in (sorted(classes) or [None])), key=TOOL_LEVELS.index),
                     "severity": extra.get("severity", ""), "file": str(item.get("path", "")).removeprefix("/src/"),
                     "line": item.get("start", {}).get("line"), "end_line": item.get("end", {}).get("line"),
                     "message": extra.get("message", "")})
    return rows, fatal


def ruleset_check():
    m = json.loads((RULESET / "ruleset-manifest.json").read_text())
    digest = hashlib.sha256((RULESET / "semgrep.yml").read_bytes()).hexdigest()
    if digest != m["ruleset_sha256"]:
        raise RuntimeError("semgrep.yml khong khop ruleset_sha256 trong manifest")
    if not m.get("regression_passed"):
        raise RuntimeError("Ruleset chua dat regression test")
    return {"ruleset_version": m["ruleset_version"], "ruleset_sha256": digest,
            "semgrep_version_pinned": m["semgrep_version_pinned"]}


def run_semgrep(run_id, run_dir, source, ruleset):
    sg = run_tool("semgrep", docker_base(f"ws-semgrep-{run_id[:12]}", source) + [
        "-v", f"{RULESET}:/rules:ro", SEMGREP_IMAGE, "semgrep", "scan", "--config", "/rules/semgrep.yml",
        "--metrics", "off", "--disable-version-check", "--jobs", "1", "--timeout", "30",
        "--max-target-bytes", "2000000", "--json", *sum((["--exclude", e] for e in EXCLUDES), []), "/src"],
        run_dir, {0, 1})
    sg.update(tool_version=f"semgrep {ruleset['semgrep_version_pinned']}", image_id=image_info(SEMGREP_IMAGE),
              config={"ruleset_version": ruleset["ruleset_version"], "ruleset_sha256": ruleset["ruleset_sha256"],
                      "excludes": EXCLUDES})
    if sg["raw_report"]:
        rows, fatal = normalize_semgrep(sg["raw_report"])
        sg["normalized_findings"] = rows
        if fatal and sg["status"] == "completed":
            sg["status"], sg["error_message"] = "failed", f"{len(fatal)} loi quet: {json.dumps(fatal)[:1500]}"
    return sg


SEV_5X5 = {"FAIL": 0, "BLOCK": 1, "REVIEW": 2, "INFO": 3, "PASS": 4}


def _assign_5x5(tools, ai_results, not_scored):
    units = {}
    for r in ai_results:
        units[r["id"]] = {"unit": r, "findings": [], "scored": True}
    for r in not_scored:
        if r.get("id") and r["id"] not in units:
            units[r["id"]] = {"unit": r, "findings": [], "scored": False}
    spans = {}
    for k, u in units.items():
        spans.setdefault(u["unit"].get("file"), []).append(k)
    for t in tools:
        if t["tool_name"] == "semgrep" and t.get("status") == "completed":
            for f in t.get("normalized_findings", []):
                line = f.get("line") if isinstance(f.get("line"), int) else None
                cand = []
                for k in spans.get(f.get("file"), []):
                    s_, e_ = units[k]["unit"].get("start"), units[k]["unit"].get("end")
                    e_ = e_ if isinstance(e_, int) else 10 ** 9
                    if line and isinstance(s_, int) and s_ <= line <= e_:
                        cand.append((e_ - s_, 0 if units[k]["scored"] else 1, k))
                if cand:
                    key = min(cand)[2]
                else:
                    key = f"{f.get('file')}::<module>"
                    units.setdefault(key, {"unit": {"id": key, "file": f.get("file"), "function": "<module>"},
                                           "findings": [], "scored": False})
                    units[key]["unit"].setdefault("reason", "no_unit")
                units[key]["findings"].append({**f, "tool": t["tool_name"]})
    return units


LV5 = ["Critical", "High", "Medium", "Low", "None"]


def _model_level5(cls, conf, mcfg):
    base = (mcfg.get("severity_by_class") or {}).get(cls, "Medium")
    if conf == "strong":
        return base, base
    if conf == "weak":
        return (LV5[min(LV5.index(base) + 1, LV5.index("Low"))] if base != "None" else "None"), base
    return "None", base


_GATE5_CACHE = {}


def _gate5_cfg():
    try:
        st = GATE_5X5.stat().st_mtime
    except OSError:
        return {}
    if _GATE5_CACHE.get("m") != st:
        _GATE5_CACHE.update(m=st, cfg=json.loads(GATE_5X5.read_text(encoding="utf-8")))
    return _GATE5_CACHE["cfg"]


def sem_level5(cls, confidence, impact=None, cfg=None):
    cfg = cfg if cfg is not None else _gate5_cfg()
    sl = cfg.get("semgrep_levels") or {}
    if sl.get("rule") != "class_cvss":
        return tool_level(impact or SEVERITY.get(cls), confidence)
    base = ((cfg.get("model_levels") or {}).get("severity_by_class") or {}).get(cls, sl.get("default", "Medium"))
    if base not in LV5[:4]:
        base = "Medium"
    if str(confidence or "").strip().lower() == "high":
        return base
    return LV5[min(LV5.index(base) + 1, LV5.index("Low"))]


def _decision_of(sem, conf, mcfg, mx, ov_cell, mode, ts, other):
    mdl = {c: _model_level5(c, v, mcfg) for c, v in conf.items() if v != "none"}
    ds = []
    for c in sorted(set(sem) | set(mdl)):
        t_lv = sem.get(c, "None")
        m_lv = mdl.get(c, ("None", None))[0] if c != other else "None"
        d = (ov_cell.get(c) or {}).get(f"{t_lv}/{m_lv}", mx[t_lv][m_lv])
        if mode != "parallel" and d == "BLOCK":
            d = ts.get("degraded_cap", "REVIEW")
        ds.append(d)
    return min(ds, key=lambda d: SEV_5X5[d], default="PASS")


def security_gate_5x5(tools, ai_results):
    cfg = json.loads(GATE_5X5.read_text(encoding="utf-8"))
    mx, ts = cfg["matrix"], cfg.get("tool_status") or {}
    other = cfg.get("other_class", "OTHER")
    sl = cfg.get("semgrep_levels") or {}
    sorder = sl.get("order") or ["Critical", "High", "Medium", "Low"]
    sdef = sl.get("default", "Medium")
    mcfg = cfg.get("model_levels") or {}
    ov = cfg.get("team_overrides") or {}
    ov_on = bool(ov.get("enabled"))
    ov_min = (ov.get("class_strong_min_p") or {}) if ov_on else {}
    ov_cell = (ov.get("class_cell_overrides") or {}) if ov_on else {}
    ov_path = (ov.get("path_max_decision") or {}) if ov_on else {}
    by_name = {t["tool_name"]: t for t in tools}
    sast_ok = by_name.get("semgrep", {}).get("status") == "completed"
    ai_ok = by_name.get("codebert", {}).get("status") == "completed"
    mode = "parallel" if sast_ok and ai_ok else "degraded_sast_only" if sast_ok else \
        "degraded_codebert_only" if ai_ok else None
    base = {"policy_version": cfg.get("version"), "policy": mx, "policy_note": cfg.get("note"),
            "model_format": "multilabel_sigmoid", "gate_kind": "5x5", "pipeline_action": cfg.get("pipeline"),
            "model_severity": mcfg.get("severity_by_class"),
            "semgrep_rule": sl.get("rule") or "metadata_severity",
            "gate_config_sha256": hashlib.sha256(GATE_5X5.read_bytes()).hexdigest()}
    if mode is None:
        return {**base, "status": "error", "decision": ts.get("both_failed", "FAIL"), "mode": None,
                "reason": "Ca Semgrep va CodeBERT deu khong chay duoc - khong co can cu ket luan"}
    not_scored = (by_name.get("codebert", {}).get("raw_report") or {}).get("not_scored") or []
    units = _assign_5x5(tools, ai_results, not_scored)
    states, decisions, cells_n, flagged_units = {}, {}, {}, []
    vstat, vver = Counter(), None
    for key, u in units.items():
        r = u["unit"]
        sem, rule_of = {}, {}
        for f in u["findings"]:
            for c in ([c for c in f.get("classes", []) if c in CLASSES] or [other]):
                lv = sem_level5(c, f.get("confidence"), f.get("impact_severity"), cfg)
                lv = lv if lv in sorder else sdef
                if c not in sem or sorder.index(lv) < sorder.index(sem[c]):
                    sem[c], rule_of[c] = lv, f.get("rule_id", "")
        conf = {}
        if u["scored"] and ai_ok:
            lv = r.get("levels")
            if isinstance(lv, dict):
                conf = {c: (lv.get(c) if lv.get(c) in ("strong", "weak") else "none") for c in CLASSES}
            else:
                conf = {c: ("strong" if c in (r.get("flagged_classes") or []) else "none") for c in CLASSES}
            for c, t in ov_min.items():
                p_ = (r.get("probabilities") or {}).get(c)
                if t is not None and conf.get(c) == "strong" and isinstance(p_, (int, float)) and p_ < t:
                    conf[c] = "weak"
        conf0, vcase = dict(conf), {}
        vf = r.get("verify") if (u["scored"] and ai_ok) else None
        if isinstance(vf, dict) and vf.get("status") == "ok":
            vver = vf.get("version")
            for c, x in (vf.get("per_class") or {}).items():
                vcase[c] = x.get("case")
                if x.get("case") == "TH1":
                    conf[c] = "none"
                elif x.get("case") in ("TH2", "NGHI_BAO_NHAM") and conf.get(c) == "strong":
                    conf[c] = "weak"
        mdl = {c: _model_level5(c, v, mcfg) for c, v in conf.items() if v != "none"}
        cells = []
        for c in sorted(set(sem) | set(mdl)):
            t_lv = sem.get(c, "None")
            m_lv, m_base = mdl.get(c, ("None", (mcfg.get("severity_by_class") or {}).get(c))) if c != other \
                else ("None", None)
            d = mx[t_lv][m_lv]
            d = (ov_cell.get(c) or {}).get(f"{t_lv}/{m_lv}", d)
            if mode != "parallel" and d == "BLOCK":
                d = ts.get("degraded_cap", "REVIEW")
            cells.append({"class": c, "tool": t_lv, "model": m_lv, "model_base": m_base,
                          "model_confidence": conf.get(c, "none") if c != other else "none",
                          "tool_rule": rule_of.get(c), "semgrep": t_lv, "codebert": m_lv, "decision": d,
                          "p": (r.get("probabilities") or {}).get(c)})
            cells_n[f"{t_lv}/{m_lv}"] = cells_n.get(f"{t_lv}/{m_lv}", 0) + 1
        decision = min((x["decision"] for x in cells), key=lambda d: SEV_5X5[d], default="PASS")
        decision0 = _decision_of(sem, conf0, mcfg, mx, ov_cell, mode, ts, other) if vcase else decision
        if "TH2" in vcase.values() and SEV_5X5[decision] > SEV_5X5["REVIEW"]:
            decision = "REVIEW"
        if "NGHI_BAO_NHAM" in vcase.values():
            fl = max((decision0, "REVIEW"), key=lambda d: SEV_5X5[d])
            if SEV_5X5[decision] > SEV_5X5[fl]:
                decision = fl
        vworst = max(vcase.values(), key=lambda k: {"TH1": 3, "TH2": 2, "TH3": 1, "NGHI_BAO_NHAM": 3, "NGUOI_DUYET": 2,
                                                    "XAC_NHAN": 1}.get(k, 0)) if vcase else None
        if vworst:
            vstat[vworst] += 1
        _exc = set(ov_path.get("except_levels") or [])
        if ov_path and any(re.search(x, r.get("file") or "") for x in ov_path.get("patterns", [])) \
                and SEV_5X5[decision] < SEV_5X5[ov_path.get("max", "INFO")] \
                and not any(x["tool"] in _exc or x["model"] in _exc for x in cells):
            decision = ov_path.get("max", "INFO")
        sast = sorted(sem)
        cb = sorted(mdl)
        state = ("agree" if set(sast) & set(cb) else "conflict") if sast and cb else \
            "sast_only" if sast else "codebert_only" if cb else "pass"
        states[state] = states.get(state, 0) + 1
        decisions[decision] = decisions.get(decision, 0) + 1
        if decision != "PASS" or decision0 != "PASS":
            worst = min(cells, key=lambda x: SEV_5X5[x["decision"]]) if cells else None
            flagged_units.append({"id": key, "file": r.get("file"), "function": r.get("function"),
                                  "unit": r.get("unit", "function"), "start": r.get("start"), "end": r.get("end"),
                                  "state": state, "decision": decision, "vuln_class": worst["class"] if worst else next(iter(vcase), None),
                                  "related_classes": sorted(set(sast) | set(cb)), "sast_classes": sast,
                                  "codebert_classes": cb, "cells": cells,
                                  "codebert_scored": u["scored"], "not_scored_reason": None if u["scored"] else r.get("reason"),
                                  "suspect_lines": r.get("suspect_lines") if u["scored"] else None,
                                  "sast_rules": sorted({f.get("rule_id", "") for f in u["findings"]}),
                                  "codebert": {c: (r.get("probabilities") or {}).get(c) for c in cb},
                                  "decision_before_verify": decision0,
                                  "codebert_classes_before_verify": sorted(c for c, v in conf0.items() if v != "none"),
                                  "verify": ({"case": vworst, **{k: vf.get(k) for k in ("version", "label", "per_class",
                                              "knn_votes", "neighbors")}} if vworst else None)})
    flagged_units.sort(key=lambda x: (SEV_5X5[x["decision"]], x["file"] or "", x["start"] or 0))
    verdict = min(decisions, key=lambda d: SEV_5X5[d], default="PASS")
    if mode != "parallel" and SEV_5X5[verdict] > SEV_5X5[ts.get("one_failed", "REVIEW")]:
        verdict = ts.get("one_failed", "REVIEW")
    return {**base, "status": "configured", "decision": verdict, "mode": mode,
            "units_evaluated": len(units), "states": states, "decisions": decisions, "cells": cells_n,
            "not_scored_units": len(not_scored),
            "units": flagged_units[:2000], "units_truncated": max(0, len(flagged_units) - 2000),
            "verify": {"version": vver, "units_by_case": dict(vstat)}}


def security_gate(tools, ai_results):
    sg_ok = any(t["tool_name"] == "semgrep" and t.get("status") == "completed" for t in tools)
    if model_format() == "multilabel_sigmoid":
        if GATE_5X5.is_file():
            return security_gate_5x5(tools, ai_results)
        return {"status": "error", "decision": "REVIEW", "mode": None,
                "reason": f"Thieu {GATE_5X5} - khong co bang Gate de ket luan (khong PASS)"}
    return {"status": "not_configured", "decision": "REVIEW" if sg_ok else None,
            "mode": "degraded_sast_only" if sg_ok else None,
            "reason": "Model khong phai multilabel_sigmoid - v2.9 chi ho tro model nhieu nhan"}


def collect_snippets(source, report):
    root = Path(source).resolve()
    cache, snippets, seen, stats = {}, [], set(), {"function": 0, "window": 0, "skipped": 0, "bytes": 0}

    def lines_of(rel):
        if rel not in cache:
            p = (root / rel).resolve()
            ok = isinstance(rel, str) and rel and root in p.parents and p.is_file() and \
                p.stat().st_size <= 4 * 1024 * 1024
            cache[rel] = p.read_bytes().decode("utf-8", errors="replace").splitlines() if ok else None
        return cache[rel]

    def add(rel, start, end, kind, name=None):
        key = (rel, start, end)
        if key in seen:
            return True
        lines = lines_of(rel)
        if lines is None or start < 1 or end < start or start > len(lines):
            return False
        code = "\n".join(lines[start - 1:end])
        b = len(code.encode("utf-8"))
        if b > SNIP_MAX_BYTES:
            return False
        if len(snippets) >= SNIP_MAX_COUNT or stats["bytes"] + b > SNIP_MAX_TOTAL:
            stats["skipped"] += 1
            return True
        seen.add(key)
        snippets.append({"file_path": rel[:1000], "line_start": start, "line_end": end, "kind": kind,
                         "unit_name": (str(name)[:500] if name else None), "code": code,
                         "code_sha256": hashlib.sha256(code.encode("utf-8")).hexdigest()})
        stats[kind] += 1
        stats["bytes"] += b
        return True

    funcs = {}
    gate = report.get("gate") if isinstance(report.get("gate"), dict) else {}
    for u in (gate.get("units") or []):
        if not isinstance(u, dict):
            continue
        s_, e_, rel = u.get("start"), u.get("end"), u.get("file")
        limit = None if u.get("codebert_classes") else SNIP_MAX_FUNC_LINES
        if isinstance(s_, int) and isinstance(e_, int) and e_ >= s_ and (limit is None or e_ - s_ + 1 <= limit):
            if add(rel, s_, e_, "function", u.get("function")):
                funcs.setdefault(rel, []).append((s_, e_))
    for t in report.get("tools") or []:
        for f in (t.get("normalized_findings") or []) if isinstance(t, dict) else []:
            if not isinstance(f, dict):
                continue
            rel, line = f.get("file"), f.get("line")
            if not isinstance(line, int):
                continue
            end = f.get("end_line") if isinstance(f.get("end_line"), int) else line
            if any(a <= line and end <= b for a, b in funcs.get(rel, [])):
                continue
            add(rel, max(1, line - SNIP_CONTEXT), end + SNIP_CONTEXT, "window")
    return snippets, stats


def finding_rows(tool):
    rows = []
    for f in tool.get("normalized_findings") or []:
        classes = [c for c in f.get("classes", []) if c in CLASSES]
        rows.append((str(f.get("rule_id") or "unknown")[:300], classes[0] if len(classes) == 1 else None,
                     [str(c)[:20] for c in f.get("cwes", [])][:10], "high" if f.get("confidence") == "high" else "audit",
                     str(f.get("severity") or "")[:20] or None, str(f.get("file") or "")[:1000] or None,
                     f.get("line") if isinstance(f.get("line"), int) else None,
                     f.get("end_line") if isinstance(f.get("end_line"), int) else None,
                     str(f.get("message") or "")[:4000] or None))
    return rows


def persist_explanations(conn, run_id, version_id, ex):
    if not ex:
        return
    if ex.get("rows"):
        with conn.cursor() as cur:
            cur.executemany(SQL["insert_explain"], [
                (run_id, str(r["unit_id"])[:1000], str(r["file"] or "")[:1000], r["start"], r["end"],
                 ex.get("model_name"), ex.get("checkpoint_sha256"), jsonb(r["explain"])) for r in ex["rows"]])
    m = ex.get("mark")
    if m:
        conn.execute(SQL["insert_explain_run"], (run_id, version_id, m["status"], int(m.get("units") or 0),
                                                 (m.get("note") or "")[:500]))


def persist(path):
    sub = clean_nul(json.loads(path.read_text()))
    job_id, lease, report = sub["job_id"], sub["lease_token"], sub["report"]
    snippets = sub.pop("snippets", None) or []
    explain = sub.pop("explain", None)

    def done(suffix):
        if snippets or explain:
            path.write_text(json.dumps(sub))
        path.rename(path.with_suffix(suffix))

    with db() as conn, conn.transaction():
        existing = conn.execute(SQL["run_exists"], (report["run_id"],)).fetchone()
        if existing:
            done(".sent")
            return existing["id"]
        job = conn.execute(SQL["lock_job"], (job_id, lease)).fetchone()
        if job is None:
            done(".rejected")
            out(f"Ket qua {path.name} bi tu choi: lease het han hoac job da ket thuc")
            return None
        status = report["status"]
        run = conn.execute(SQL["insert_run"], (job["project_id"], report["run_id"], job["job_type"], job["worker_id"],
                                               job["branch"], job["requested_commit"], status, jsonb(report),
                                               report.get("started_at"), report.get("finished_at"))).fetchone()
        for tool in report.get("tools") or []:
            tr = conn.execute(SQL["insert_tool"], (
                run["id"], tool["tool_name"], str(tool.get("tool_version") or "")[:500] or None,
                tool.get("status") if tool.get("status") in ("completed", "failed", "skipped") else "failed",
                tool.get("exit_code") if isinstance(tool.get("exit_code"), int) else None,
                str(tool.get("error_message") or "")[:4000] or None, jsonb(tool.get("config") or {}),
                jsonb(tool.get("raw_report") or {}), tool.get("started_at"), tool.get("finished_at"))).fetchone()
            rows = finding_rows(tool)
            if rows:
                with conn.cursor() as cur:
                    cur.executemany(SQL["insert_finding"], [(tr["id"], *r) for r in rows])
        if snippets:
            with conn.cursor() as cur:
                cur.executemany(SQL["insert_snippet"], [
                    (run["id"], sn["file_path"], sn["line_start"], sn["line_end"], sn["kind"], sn["unit_name"],
                     sn["code"], sn["code_sha256"]) for sn in snippets])
        if explain:
            v = conn.execute(SQL["version_of_job"], (job_id,)).fetchone()
            persist_explanations(conn, run["id"], v["id"] if v else None, explain)
        conn.execute(SQL["finish_job"], (status, run["id"], job_id))
    done(".sent")
    return run["id"]


def run_security(job, run_id, run_dir, source):
    ruleset = ruleset_check()
    set_progress(12, "Nạp model (Load Model Artifacts)")
    try:
        model = load_model(job["id"], run_dir)
    except Exception as e:
        model = {"error": str(e)[:1000]}
        log_event("ERROR", f"Load Model Artifacts: {model['error']}", "model", job["id"])
    sg, cb, ai_results, engine_timing = run_engines(job, run_id, run_dir, source, ruleset, model)
    set_progress(90, "Normalize & Merge + Security Gate")
    tools = [sg, cb]
    if checkpoint_ready() and not model.get("error"):
        gate = security_gate(tools, ai_results)
    else:
        gate = {"status": "not_configured", "decision": "REVIEW" if sg["status"] == "completed" else
                ("FAIL" if GATE_5X5.is_file() else None),
                "mode": "degraded_sast_only" if sg["status"] == "completed" else None, "reason": cb["error_message"]}
    explain = cb.pop("_explain", None)
    if explain is None:
        explain = {"rows": [], "model_name": (model or {}).get("name"),
                   "checkpoint_sha256": (model or {}).get("checkpoint_sha256"),
                   "mark": {"status": "skipped", "units": 0, "note": "CodeBERT khong chay trong luot nay"}}
    ex_sum = (cb.get("config") or {}).get("explain") or {}
    log_event("INFO" if ex_sum.get("status") in ("done", None) else "WARNING",
              f"Explain: {ex_sum.get('status') or 'khong chay'} - {ex_sum.get('units', 0)}/{ex_sum.get('flagged', 0)} ham"
              f"{' (khong co giai thich: ' + str(ex_sum.get('reason')) + ')' if ex_sum.get('pending') else ''}",
              "processing", job["id"], device=ex_sum.get("device"), seconds=ex_sum.get("seconds"))
    log_event("INFO", f"Merge: Gate {gate.get('decision')} ({gate.get('mode')}), "
                      f"{len(sg.get('normalized_findings', []))} Semgrep, {len(cb.get('normalized_findings', []))} CodeBERT",
              "processing", job["id"], states=gate.get("states"), decisions=gate.get("decisions"))
    high = sum(1 for f in sg.get("normalized_findings", []) if f["confidence"] == "high")
    return {"tools": tools, "ruleset": ruleset, "model": model, "engine_timing": engine_timing,
            "status": "failed" if sg["status"] == "failed" else "completed",
            "analysis_status": "sast_and_codebert" if gate.get("mode") == "parallel" else
            (gate.get("mode") or "scanners_only"),
            "codebert_status": {"completed": "completed", "skipped": "not_run"}.get(cb["status"], "failed"),
            "security_gate": gate.get("decision") or "not_configured", "gate": gate, "_explain": explain,
            "summary": {"high_findings": high, "audit_findings": len(sg.get("normalized_findings", [])) - high,
                        "codebert_flagged": len(cb.get("normalized_findings", [])),
                        "gate_decision": gate.get("decision"),
                        "gate_info_units": (gate.get("decisions") or {}).get("INFO", 0)}}


def stage(name, fn, optional=False):
    s = {"name": name, "started_at": now(), "optional": optional}
    try:
        s["detail"] = fn()
        s["status"] = "passed"
    except Exception as e:
        s["status"] = "skipped" if optional else "failed"
        s["detail"] = str(e)[:1000]
    s["finished_at"] = now()
    return s


def run_readiness(job, run_id, run_dir, source):
    def docker_ok():
        sh(["docker", "info", "--format", "{{.ServerVersion}}"])
        missing = [i for i in (SEMGREP_IMAGE, CODEBERT_IMAGE) if not image_info(i)]
        if missing:
            raise RuntimeError(f"Thieu image: {missing}")
        return {"images": {i: image_info(i) for i in (SEMGREP_IMAGE, CODEBERT_IMAGE)}}

    def database():
        with db() as c:
            v = c.execute("SHOW server_version").fetchone()
            ssl = c.execute("SELECT ssl, version FROM pg_stat_ssl WHERE pid = pg_backend_pid()").fetchone()
        return {"server_version": v["server_version"], "tls": ssl}

    def model():
        m = load_model(job["id"], run_dir)
        h = ai_request("GET", "/health", timeout=10)
        if h.get("format") != "multilabel_sigmoid":
            raise RuntimeError(f"Dich vu GPU tra ve format={h.get('format')!r} - can multilabel_sigmoid")
        return {**m, "format": h.get("format"), "thresholds": h.get("thresholds"), "backend": "gpu",
                "gpu_url": AI_ACTIVE["url"], "gpu_name": h.get("gpu_name"),
                "model_val_macro_f1": h.get("model_val_macro_f1"), "device": h.get("device")}

    set_progress(30, "Kiểm tra Docker, rule, database")
    stages = [
        stage("source", lambda: {"files": sum(1 for _ in source.rglob("*") if _.is_file())}),
        stage("docker", docker_ok),
        stage("ruleset", ruleset_check),
        stage("database", database),
        stage("model", (lambda: (set_progress(60, "Nạp model (Load Model Artifacts)"), model())[1])),
    ]
    failed = any(s["status"] == "failed" for s in stages)
    return {"stages": stages, "status": "failed" if failed else "completed",
            "ready_for_analysis": not failed, "analysis_status": "not_run"}


def process(job):
    global CURRENT_JOB
    CURRENT_JOB = job
    jid, jtype = job["id"], job["job_type"]
    run_id = uuid.uuid4().hex
    run_dir = WORK / "runs" / run_id
    run_dir.mkdir(parents=True)
    upload = job.get("source_type") == "upload"
    out(f"Job {jid} ({jtype}) {'ZIP ' + job['upload']['sha256'][:12] if upload else 'commit ' + job['requested_commit'][:12]}"
        f" - run {run_id}")
    log_event("INFO", f"Job {jid} {jtype} bat dau tren {WORKER_ID}", "worker", jid, run_id=run_id)
    LAST_ACTIVITY[0] = time.time()
    hb = Heartbeat(job)
    hb.start()
    set_progress(5, "Job Receiver đã nhận job")
    try:
        url = job["project"]["repository_url"]
        report = {"schema_version": 3, "report_type": jtype, "run_id": run_id, "job_id": jid,
                  "worker_id": WORKER_ID, "hostname": HOSTNAME, "target_repository_url": url,
                  "target_commit": job["requested_commit"], "branch": job["branch"],
                  "source_type": job.get("source_type", "git"), "created_at": now(), "started_at": now()}
        intake = job.get("intake")
        set_progress(8, "Lấy mã từ GitLab (whitesec-intake)" if intake else "Giải nén file ZIP")
        if intake:
            report["intake"] = {"branch": intake["branch"], "commit": intake["commit"],
                                "pipeline_url": intake.get("pipeline_url")}
            if upload:
                report["upload_sha256"] = job["upload"]["sha256"]
                report["upload_filename"] = (job.get("config") or {}).get("filename")
            source = fetch_intake(intake, run_dir)
        elif upload:
            report["upload_sha256"] = job["upload"]["sha256"]
            report["upload_filename"] = (job.get("config") or {}).get("filename")
            source = fetch_upload(job, run_dir)
        else:
            raise RuntimeError("Pipeline chi nhan ma nguon tu Server (ZIP) hoac GitLab whitesec-intake (CI) - "
                               "da go lay ma theo link repo o v2.9")
        runner = run_security if jtype == "security_scan" else run_readiness
        set_progress(10, "Lọc file theo chính sách (triage)")
        try:
            source, report["triage"] = triage_source(source, run_dir)
        except Exception as e:
            report["triage"] = {"error": f"{type(e).__name__}: {e}"[:500], "note": "quet toan bo snapshot"}
            log_event("WARNING", f"Loc file loi, quet toan bo: {e}", "processing", jid)
        report.update(runner(job, run_id, run_dir, source))
        snippets, explain = [], report.pop("_explain", None)
        if jtype == "security_scan":
            try:
                snippets, report["snippets"] = collect_snippets(source, report)
            except Exception as e:
                report["snippets"] = {"error": f"{type(e).__name__}: {e}"[:300]}
                log_event("WARNING", f"Khong cat duoc doan code: {e}", "processing", jid)
        report["finished_at"] = now()
        set_progress(96, "Ghi kết quả (Persist Results)")
        state = WORK / "state" / f"job-{jid}-{run_id}.json"
        state.parent.mkdir(parents=True, exist_ok=True)
        state.write_text(json.dumps({"job_id": jid, "lease_token": job["lease_token"], "report": report,
                                     "snippets": snippets, "explain": explain}))
        state.chmod(0o600)
        rid = persist(state)
        out(f"Job {jid}: {report['status']} -> pipeline_run {rid}")
        log_event("INFO" if report["status"] == "completed" else "ERROR",
                  f"Job {jid} {report['status']} -> run {rid}", "scan", jid,
                  gate=report.get("security_gate"), summary=report.get("summary"))
    except Exception as e:
        out(f"Job {jid} LOI: {e}")
        traceback.print_exc()
        log_event("ERROR", f"Job {jid} loi: {e}", "worker", jid)
        try:
            fail_job(job, str(e))
        except Exception as e2:
            out(f"Khong ghi duoc trang thai loi vao DB: {e2}")
    finally:
        hb.stop.set()
        CURRENT_JOB = None
        remove_tree(run_dir / "source")
        remove_tree(run_dir / "scan_view")
        try:
            zp = local_zip(job)
            if zp is not None:
                zp.unlink(missing_ok=True)
        except Exception as e:
            out(f"Khong xoa duoc ZIP kem job: {e}")


def main():
    WORK.mkdir(parents=True, exist_ok=True)
    MODELS.mkdir(parents=True, exist_ok=True)
    lock = open(WORK / ".worker.lock", "w")
    for attempt in range(10):
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            if attempt == 9:
                out("Worker khac dang chay - thoat")
                return
            time.sleep(0.3)
    for z in INBOX.glob("job-*.zip") if INBOX.exists() else []:
        if not z.with_suffix(".json").exists() and time.time() - z.stat().st_mtime > 600:
            z.unlink(missing_ok=True)
            out(f"Xoa ZIP mo coi {z.name}")
    for pending in sorted((WORK / "state").glob("*.json")) if (WORK / "state").exists() else []:
        try:
            out(f"Ghi lai ket qua con do: {pending.name} -> {persist(pending)}")
        except Exception as e:
            out(f"Chua ghi lai duoc {pending.name}: {e}")
    while True:
        try:
            job = next_job()
        except Exception as e:
            out(f"Khong xac nhan duoc job voi PostgreSQL: {e}")
            return
        if not job:
            out("Inbox trong - het job")
            return
        process(job)


def _worker_busy():
    p = WORK / ".worker.lock"
    if not p.is_file():
        return False
    with p.open("rb") as fh:
        try:
            fcntl.flock(fh, fcntl.LOCK_SH | fcntl.LOCK_NB)
            fcntl.flock(fh, fcntl.LOCK_UN)
            return False
        except BlockingIOError:
            return True


def explain_backfill_cli():
    args = sys.argv[2:]
    limit = int(args[args.index("--limit") + 1]) if "--limit" in args else 3
    one = int(args[args.index("--run") + 1]) if "--run" in args else None
    dry = "--dry-run" in args
    own = open(WORK / ".explain.lock", "w")
    try:
        fcntl.flock(own, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("aiws-explain: luot lam bu khac dang chay - bo qua")
        return 0
    if _worker_busy():
        print("aiws-explain: worker dang quet - bo qua (lan sau lam)")
        return 0
    tries_f = WORK / "explain-tries.json"
    try:
        tries = json.loads(tries_f.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        tries = {}
    with db() as conn:
        todo = conn.execute(SQL["explain_one"], (one,)).fetchall() if one else \
            [t for t in conn.execute(SQL["explain_incomplete"], (limit * 5,)).fetchall()
             if (tries.get(str(t["run_id"])) or {}).get("n", 0) < 3][:limit]
    if not todo:
        print("aiws-explain: khong co luot can giai thich")
        return 0
    work = WORK / "explain-bu"
    work.mkdir(mode=0o700, parents=True, exist_ok=True)
    for t in todo:
        rep_ = t["report"] or {}
        model = rep_.get("model") if isinstance(rep_.get("model"), dict) else {}
        with db() as conn:
            codes = {(r["file_path"], r["line_start"], r["line_end"]): r["code"]
                     for r in conn.execute(SQL["explain_snippets"], (t["run_id"],)).fetchall()}
        units, missing = explain_units_of(rep_, codes)
        with db() as conn:
            have = {r["unit_id"] for r in conn.execute(SQL["explain_done_ids"], (t["run_id"],)).fetchall()}
        rank = {str(g.get("id")): (SEV_5X5.get(g.get("decision"), 9),
                                   0 if set(g.get("sast_classes") or []) & set(g.get("codebert_classes") or []) else 1)
                for g in ((rep_.get("gate") or {}).get("units") or []) if isinstance(g, dict)}
        units = sorted((u for u in units if u["id"] not in have), key=lambda u: rank.get(u["id"], (9, 1)))
        if not units and not missing:
            res = {"status": "done", "units": 0, "reason": f"da du giai thich ({len(have)} ham)"}
        elif not units and missing:
            res = {"status": "skipped", "reason": f"khong co doan code cua {missing} ham CodeBERT gan co"}
        else:
            print(f"aiws-explain: run #{t['run_id']} (version {t['version_id']}), {len(units)} ham CodeBERT gan co"
                  f"{f', {missing} ham khong co doan code' if missing else ''}", flush=True)
            res = run_explain(units, model, work, EXPLAIN_BACKFILL_SECONDS, worker_lock=True)
        payload = explain_payload(units, missing, res, model)
        dev, secs, why = res.get("device"), res.get("seconds"), res.get("reason")
        print(f"aiws-explain: run #{t['run_id']}: {res.get('status')} - {len(payload['rows'])} ham"
              f"{' tren ' + str(dev) if dev else ''}{' trong ' + str(secs) + ' s' if secs is not None else ''}"
              f"{' - ' + str(why) if why else ''}", flush=True)
        if dry:
            print(f"aiws-explain: --dry-run - KHONG ghi DB ({len(payload['rows'])} giai thich, mark={payload['mark']})")
            continue
        if payload["rows"] or payload["mark"]:
            with db() as conn, conn.transaction():
                persist_explanations(conn, t["run_id"], t["version_id"], payload)
        k = str(t["run_id"])
        tries[k] = {"n": 0 if payload["rows"] else (tries.get(k) or {}).get("n", 0) + (1 if units else 3)}
        try:
            tries_f.write_text(json.dumps(tries), encoding="utf-8")
        except OSError:
            pass
        if payload["mark"] is None and not payload["rows"]:
            return 0
        log_event("INFO", f"aiws-explain lam bu run #{t['run_id']}: {payload['mark']['status']}, "
                          f"{len(payload['rows'])} ham", "processing", device=res.get("device"),
                  seconds=res.get("seconds"))
    return 0


def eval_long_cli():
    lock = open(WORK / ".worker.lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("Worker dang chay job - doi job xong roi chay lai")
        return 1
    a = active_model()
    if not a:
        print("Chua co model dang dung (active.json)")
        return 1
    meta = json.loads((Path(a["path"]) / "MODEL.json").read_text())
    try:
        ensure_codebert(Path(a["path"]))
    except RuntimeError as e:
        print(e)
        return 1
    if ai_request("GET", "/health", timeout=10).get("inference") == "window":
        print(f"Model {a['name']} da doc theo cua so truot cua chinh no (scripts/infer_window.py) - khong can eval-long")
        return 0
    _, samples = load_release(meta["dataset_version"])
    rows = [s for s in samples if s["split"] == "validation"]
    print(f"Model {a['name']} | dataset {meta['dataset_version']} | {len(rows)} mau validation - chay che do head ...")
    t0 = time.time()
    head, _, _ = ai_predict([{"id": r["sample_id"], "language": r["language"], "code": r["code"]} for r in rows],
                            "eval-long", lambda d, t: print(f"  head {d}/{t}", end="\r", flush=True), long_mode="head")
    print(f"\n  head xong ({round(time.time() - t0)} s) - do lai cac mau dai bang cua so truot ...")
    res = long_input_compare(rows, {x["id"]: x for x in head}, "eval-long", "eval-long")
    res.update(model=a["name"], dataset_version=meta["dataset_version"], split="validation", created_at=now())
    d = WORK / "evals"
    d.mkdir(parents=True, exist_ok=True)
    f = d / f"long-input-{a['name']}-{time.strftime('%Y%m%d-%H%M%S')}.json"
    f.write_text(json.dumps(res, indent=2, ensure_ascii=False))
    print(f"Mau dai (> 512 token): {res['long_samples']}/{res['samples']} (ty le {res['long_share']})")
    if res.get("error"):
        print("LOI:", res["error"])
        return 1
    for scope in ("all_samples", "long_samples_only"):
        if scope in res:
            h, c = res[scope]["head"], res[scope]["chunk"]
            print(f"{scope:18} macro-F1 head {h['macro_f1']} -> chunk {c['macro_f1']} (delta {res[scope]['delta_macro_f1']})"
                  f" | bao nham head {h['false_alarm_on_negatives']} -> chunk {c['false_alarm_on_negatives']}")
    print("Ket qua day du:", f)
    return 0


def gpu_check_cli():
    lock = open(WORK / ".worker.lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("Worker dang chay job - doi job xong roi chay lai")
        return 1
    if not AI_GPU_URL:
        print("Chua dat WHITESEC_AI_GPU_URL (vd: WHITESEC_AI_GPU_URL=http://192.168.12.1:8090 python3 ... gpu-check)")
        return 1
    a = active_model()
    if not a:
        print("Chua co model dang dung (active.json)")
        return 1
    h, why = gpu_status(a["path"], require_approval=False)
    if why:
        print(f"Dich vu GPU khong dung duoc: {why} - kiem tra dich vu GPU (laptop: run-gpu.ps1; VPS: container GPU)")
        return 1
    use_gpu(a["path"], h)
    meta = json.loads((Path(a["path"]) / "MODEL.json").read_text())
    print(f"Model {a['name']} tren {h.get('gpu_name') or h.get('device')} ({AI_GPU_URL}) - chay tap validation ...")
    d = WORK / "evals"
    d.mkdir(parents=True, exist_ok=True)
    ok, ev = model_check_multilabel(Path(a["path"]), meta, "gpu-check", d)
    r = ev["codebert_reproduction"]
    f = d / f"gpu-check-{a['name']}-{time.strftime('%Y%m%d-%H%M%S')}.json"
    f.write_text(json.dumps({**ev, "gpu_url": AI_GPU_URL, "gpu": h.get("gpu_name"), "created_at": now()},
                            indent=2, ensure_ascii=False))
    print(f"val macro-F1 GPU {r['infra_val_macro_f1']} | luc train {r['expected_val_macro_f1']} | lech {r['abs_diff']} "
          f"(cho phep {r['tolerance']}) | bao nham {r['infra_false_alarm']}")
    print(f"Thoi gian: {ev['timing_seconds']['codebert_s']} s cho {ev['samples']} mau "
          f"({ev['timing_seconds']['per_sample_s']} s/mau)")
    if ok:
        tmp = GPU_APPROVAL.with_suffix(".tmp")
        tmp.write_text(json.dumps({"checkpoint_sha256": a["checkpoint_sha256"], "model": a["name"], "gpu_url": AI_GPU_URL,
                                   "gpu": h.get("gpu_name"), "val_macro_f1": r["infra_val_macro_f1"],
                                   "expected": r["expected_val_macro_f1"], "approved_at": now(), "report": str(f)}, indent=2))
        os.replace(tmp, GPU_APPROVAL)
    else:
        if GPU_APPROVAL.exists():
            GPU_APPROVAL.rename(GPU_APPROVAL.with_name(f"gpu-approved.revoked-{time.strftime('%Y%m%d-%H%M%S')}.json"))
    print("KET LUAN:", "DAT - GPU duoc phep dung cho quet that" if ok else
          "KHONG DAT - quet that se KHONG chay CodeBERT (v2.9 khong co CPU du phong), Gate toi thieu REVIEW")
    print("Ket qua day du:", f)
    return 0 if ok else 2


def cache_stats_cli():
    if not CACHE_DIR.exists():
        print("Chua co cache:", CACHE_DIR)
        return 0
    print(f"Bo nho dem: {'BAT' if AI_CACHE else 'TAT'} | het han sau {AI_CACHE_TTL_HOURS:g} gio khong dung | "
          f"tran {AI_CACHE_MAX_MB:g} MB | hien {round(_cache_dir_mb(), 1)} MB | {CACHE_DIR}")
    for d in sorted(CACHE_DIR.iterdir()):
        f = d / "results.sqlite"
        if not f.is_file():
            continue
        con = sqlite3.connect(f)
        n, h = con.execute("SELECT COUNT(*), COALESCE(SUM(hits),0) FROM r").fetchone()
        old = con.execute(f"SELECT COUNT(*) FROM r WHERE {_AGE} < julianday('now', ?)",
                          (f"-{AI_CACHE_TTL_HOURS} hours",)).fetchone()[0] if AI_CACHE_TTL_HOURS > 0 else 0
        con.close()
        print(f"{d.name}: {n} ham da luu ({old} da qua han), {h} lan dung lai, {round(f.stat().st_size / 1e6, 1)} MB")
    return 0


def cache_purge_cli():
    dry = "--dry-run" in sys.argv
    if not CACHE_DIR.exists():
        print("Chua co cache:", CACHE_DIR)
        return 0
    print(json.dumps(cache_purge(None, dry=dry), indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "giai-thich-bu":
        sys.exit(explain_backfill_cli())
    if len(sys.argv) > 1 and sys.argv[1] == "cache-stats":
        sys.exit(cache_stats_cli())
    if len(sys.argv) > 1 and sys.argv[1] == "cache-purge":
        sys.exit(cache_purge_cli())
    if len(sys.argv) > 1 and sys.argv[1] == "eval-long":
        sys.exit(eval_long_cli())
    if len(sys.argv) > 1 and sys.argv[1] == "gpu-check":
        sys.exit(gpu_check_cli())
    main()
