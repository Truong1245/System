#!/usr/bin/env python3
"""WhiteSec Scan Job Orchestrator (vong lap) - Server (192.168.12.200).

- Moi 5 giay : job het lease -> xep hang lai; neu Pipeline ranh va co job 'queued' -> Dispatch scan job:
               chon job, giu lease trong PostgreSQL roi GUI THANG noi dung job (JSON qua stdin) sang
               Job Receiver tren Pipeline:  ssh whitesec-pipeline run-job  < job.json
               Gui that bai -> tra job ve hang doi.
- Moi 60 giay: ssh health Pipeline va Dataset
- Moi 5 phut : ssh whitesec-dataset storage-status (phien ban dataset + model dang phat hanh)
SSH dung khoa rieng; may con chi cho phep cac lenh trong agent (command=). Ten lenh la hang so.
Orchestrator CHI ghi vao PostgreSQL (bang worker_jobs: dispatched_at, status, error_message); khong ghi Log Storage.
Log Storage nhan log tu Backend API (application + audit) va Pipeline (Job Receiver + worker).
Trang thai: ~/whitesec-orchestrator/status.json (API doc qua GET /api/infrastructure).

v2.13 - ZIP gui KEM job: job upload (khong intake) co file ~/whitesec-uploads/<sha256>.zip -> stdin =
"WSJOB1 <so byte JSON> <so byte ZIP>\n" + JSON + ZIP (Job Receiver v2.10 kiem kich thuoc + SHA-256). Khong co file ->
gui kieu cu (chi JSON, worker lay ZIP tu PostgreSQL). ZIP tam bi xoa khi khong con job queued/running dung no
(va da cu hon 10 phut).

v2.14 - dung so do Backend API -> Scan Job Orchestrator -> PostgreSQL: Backend API (tai khoan CHI DOC) khong ghi database
nua; moi thao tac ghi (gui ZIP, duyet, xac minh, API admin) den qua phieu yeu cau ~/whitesec-uploads/spool/req, luong
"spool" o day ghi bang whitesec_app (ghi_du_lieu.py) va tra phieu ket qua. Orchestrator la noi DUY NHAT tren Server
con quyen ghi database.

v2.4 - WHITESEC_SOURCE_MODE=gitlab: them 1 luong "Bo nhap ma" (intake.py) chay song song: day ma cua job moi
len GitLab whitesec-intake (nhanh scan/<job> | zip/<job>). Job chi duoc Dispatch sau khi GitLab Runner bao
/api/ci/jobs/<job>/start (config.intake.state = ci_started). Che do direct: luong nay khong chay (giong v2.3).
"""
import json
import os
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import orchestration as orch  # noqa: E402
import intake  # noqa: E402
import spool  # noqa: E402  v2.14
import ghi_du_lieu  # noqa: E402  v2.14

POLL, HEALTH_EVERY, STORAGE_EVERY = 5, 60, 300
LEASE_SECONDS = 900          # worker gia han moi 60 giay khi dang chay
WORKER_ID = "pipeline"
STATE = Path.home() / "whitesec-orchestrator" / "status.json"
UPLOAD_DIR = Path(os.environ.get("WHITESEC_UPLOAD_DIR", str(Path.home() / "whitesec-uploads")))
ZIP_GRACE = 600              # giay - ZIP moi ghi chua co job (API dang tao) thi chua xoa


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def log(event, **kw):
    print(json.dumps({"ts": now(), "event": event, **kw}, ensure_ascii=False, default=str), flush=True)


def ssh(host, action, timeout=60, stdin=None):
    try:
        r = subprocess.run(["ssh", host, action], input=stdin, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout.strip(), r.stderr.strip()[-500:]
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"


def ssh_job(job, zip_path, host="whitesec-pipeline"):
    """v2.13: gui job KEM ZIP qua run-job, doc ZIP tung khuc 1 MB (khong nap ca file vao RAM)."""
    body = json.dumps(job).encode()
    size = zip_path.stat().st_size
    timeout = 120 + size // (2 * 1024 * 1024)                  # >= 2 MB/giay qua LAN
    p = subprocess.Popen(["ssh", host, "run-job"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE)
    pipe, p.stdin = p.stdin, None          # tu ghi stdin trong luong rieng; communicate() chi doc stdout/stderr
    err_box = []

    def feed():
        try:
            pipe.write(f"WSJOB1 {len(body)} {size}\n".encode() + body)
            with open(zip_path, "rb") as f:
                while chunk := f.read(1 << 20):
                    pipe.write(chunk)
        except (BrokenPipeError, OSError) as e:                # ben kia tu choi som -> doc loi o duoi
            err_box.append(str(e))
        finally:
            try:
                pipe.close()
            except OSError:
                pass

    t = threading.Thread(target=feed, daemon=True)
    t.start()
    try:
        out, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        p.communicate()
        return 124, "", "timeout"
    t.join(timeout=5)
    return p.returncode, out.decode(errors="replace").strip(), \
        (err.decode(errors="replace").strip() or "; ".join(err_box))[-500:]


def zip_for(job):
    """ZIP tam cua job upload (khong qua GitLab intake) neu con tren o dia Server."""
    up = job.get("upload") or {}
    sha = up.get("sha256") or ""
    if job.get("source_type") != "upload" or (job.get("config") or {}).get("intake") or len(sha) != 64:
        return None
    p = UPLOAD_DIR / f"{sha}.zip"
    return p if p.is_file() else None


def cleanup_uploads():
    """Xoa ZIP tam khong con job queued/running nao dung (cu hon ZIP_GRACE giay)."""
    if not UPLOAD_DIR.is_dir():
        return
    cands = [p for p in UPLOAD_DIR.glob("*.zip") if len(p.stem) == 64 and time.time() - p.stat().st_mtime > ZIP_GRACE]
    for p in UPLOAD_DIR.glob(".*.tmp"):
        if time.time() - p.stat().st_mtime > ZIP_GRACE:
            p.unlink(missing_ok=True)
    if not cands:
        return
    with orch.db("whitesec-orchestrator") as conn:
        busy = {r["sha256"] for r in conn.execute(
            "SELECT DISTINCT su.sha256 FROM public.worker_jobs j JOIN public.source_uploads su ON su.id = j.upload_id "
            "WHERE j.status IN ('queued','running') AND su.sha256 = ANY(%s)", ([p.stem for p in cands],)).fetchall()}
    for p in cands:
        if p.stem not in busy:
            p.unlink(missing_ok=True)
            log("upload_zip_removed", sha256=p.stem[:12])


def kv(text):
    return dict(line.split("=", 1) for line in text.splitlines() if "=" in line)


def save(state):
    STATE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2, default=str) + "\n")
    os.replace(tmp, STATE)


def dispatch(state):
    with orch.db("whitesec-orchestrator") as conn:
        for j in orch.expire_leases(conn):
            log("lease_expired", job_id=j["id"], new_status=j["status"])
        if not intake.enabled():
            for j in orch.drop_intake(conn):
                log("intake_dropped", job_id=j["id"], reason="WHITESEC_SOURCE_MODE=direct")
        queued = orch.queued_count(conn)
        job = orch.lease_next_job(conn, WORKER_ID, LEASE_SECONDS) if queued else None
    state["queue"] = {"queued": queued, "checked_at": now(), "error": None}
    if not job:
        return
    zp = zip_for(job)
    if zp is not None:        # v2.13: gui kem ZIP
        code, out, err = ssh_job(job, zp)
    else:
        code, out, err = ssh("whitesec-pipeline", "run-job", stdin=json.dumps(job))
    state["last_dispatch"] = {"at": now(), "job_id": job["id"], "job_type": job["job_type"], "zip_with_job": zp is not None,
                              "exit_code": code, "output": out, "error": err or None}
    log("dispatch_scan_job", job_id=job["id"], job_type=job["job_type"], zip_with_job=zp is not None,
        exit_code=code, output=out, error=err or None)
    if code == 0:
        pass              # Job Receiver nhan job -> Pipeline tu ghi log vao Log Storage
    elif code == 3:   # Job Receiver tu choi noi dung job -> khong gui lai
        with orch.db("whitesec-orchestrator") as conn:
            orch.fail_job(conn, job["id"], job["lease_token"], f"Job Receiver tu choi: {err}")
    else:             # mat ket noi / Pipeline tat -> tra job ve hang doi, thu lai sau
        with orch.db("whitesec-orchestrator") as conn:
            orch.release_job(conn, job["id"], job["lease_token"], f"Dispatch that bai (exit {code}): {err}")
        time.sleep(30)


def intake_loop(state):
    """Luong rieng: clone/push co the mat vai phut, khong duoc chan Dispatch va health check."""
    log("intake_started", repo=intake.INTAKE_REPO, ci_wait_minutes=intake.CI_WAIT_MINUTES)
    while True:
        try:
            done = intake.process_one(orch, log=lambda d: log(d.pop("event"), **d))
            state["intake"] = {"mode": "gitlab", "checked_at": now(), "error": None,
                               "last_job": done or (state.get("intake") or {}).get("last_job")}
        except Exception as e:  # noqa: BLE001
            done = None
            state["intake"] = {"mode": "gitlab", "checked_at": now(), "error": str(e)[:500]}
            log("intake_loop_failed", error=str(e)[:500])
            time.sleep(POLL * 2)
        if not done:
            time.sleep(POLL)


_KHO_LAN_CUOI = [0.0]


def _don_kho_ma():
    """29/11d: moi gio don kho ban goc (kho_ma.don). Loi KHONG lam dung Orchestrator."""
    if time.monotonic() - _KHO_LAN_CUOI[0] < 3600:
        return
    _KHO_LAN_CUOI[0] = time.monotonic()
    try:
        import kho_ma
        r = kho_ma.don()
        if r.get("xoa_idx") or r.get("xoa_goc"):
            log("source_store_cleaned", **r)
    except Exception as e:  # noqa: BLE001
        log("source_store_clean_failed", error=str(e)[:300])


def main():
    state = {"started_at": now(), "machines": {}, "queue": {}, "last_dispatch": None, "storage": {},
             "source_mode": intake.MODE if intake.enabled() else "direct"}
    last_health = last_storage = -1e9
    log("orchestrator_started", source_mode=state["source_mode"])
    threading.Thread(target=spool.serve_forever, args=(ghi_du_lieu.HANDLERS, log), daemon=True, name="spool").start()
    if intake.enabled():
        threading.Thread(target=intake_loop, args=(state,), daemon=True, name="intake").start()
    while True:
        t = time.monotonic()
        try:
            dispatch(state)
        except Exception as e:  # noqa: BLE001
            state["queue"] = {"queued": None, "checked_at": now(), "error": str(e)[:500]}
            log("dispatch_failed", error=str(e))
            time.sleep(POLL * 2)
        try:
            cleanup_uploads()
        except Exception as e:  # noqa: BLE001
            log("upload_cleanup_failed", error=str(e)[:300])
        _don_kho_ma()                           # 29/11d

        if t - last_health >= HEALTH_EVERY:
            last_health = t
            for name, host in (("pipeline", "whitesec-pipeline"), ("dataset", "whitesec-dataset")):
                code, out, err = ssh(host, "health")
                state["machines"][name] = {"at": now(), "reachable": code == 0, "values": kv(out), "error": err or None}
                if code:
                    log("health_failed", machine=name, exit_code=code, error=err)

        if t - last_storage >= STORAGE_EVERY:
            last_storage = t
            code, out, err = ssh("whitesec-dataset", "storage-status")
            try:
                state["storage"] = {"at": now(), **(json.loads(out) if code == 0 else {"error": err or f"exit {code}"})}
            except ValueError as e:
                state["storage"] = {"at": now(), "error": str(e)}
        save(state)
        time.sleep(POLL)


if __name__ == "__main__":
    main()
