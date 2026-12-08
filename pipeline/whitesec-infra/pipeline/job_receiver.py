#!/usr/bin/env python3
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import socket
import uuid
from pathlib import Path

INBOX = Path.home() / "whitesec-work" / "inbox"
MAX_BYTES = 64 * 1024
MAX_ZIP = 500 * 1024 * 1024
HEADER_RE = re.compile(rb"WSJOB1 ([0-9]{1,6}) ([0-9]{1,10})\n")
JOB_TYPES = {"infrastructure_readiness", "security_scan"}
REPO_RE = re.compile(r"^https://(github\.com|gitlab\.com)/[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)+?(\.git)?/?$")
INTAKE_REPO_RE = re.compile(r"^git@gitlab\.com:[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)+\.git$")
INTAKE_BRANCH_RE = re.compile(r"^(scan|zip)/(\d{1,12})$")
BRANCH_RE = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")
NAME_RE = re.compile(r"^[\w .()\-]{1,200}$")
UPLOAD_URL_RE = re.compile(r"^(upload://[0-9a-f]{64}|project://[\w .()\-]{1,80})$")
CA = Path.home() / ".config" / "whitesec" / "db-ca.pem"
LOG_DSN = os.environ.get("WHITESEC_LOG_DSN",
                         f"host=dataset port=5432 dbname=whitesec_logs user=whitesec_worker sslmode=verify-full sslrootcert={CA}")
JOB_ID = None


def log_event(level, message, **context):
    try:
        import psycopg
        from psycopg.types.json import Jsonb
        with psycopg.connect(LOG_DSN, connect_timeout=5, application_name="whitesec-job-receiver") as c:
            c.execute("INSERT INTO public.events (source, category, level, host, job_id, message, context) "
                      "VALUES ('pipeline','worker',%s,%s,%s,%s,%s)",
                      (level, socket.gethostname(), JOB_ID, message[:4000], Jsonb(context)))
    except Exception as e:
        print(f"(khong ghi duoc log: {str(e)[:200]})", file=sys.stderr)


def fail(msg):
    log_event("ERROR", f"Job Receiver tu choi job {JOB_ID if JOB_ID is not None else '?'}: {msg}")
    print(f"REJECTED: {msg}", file=sys.stderr)
    sys.exit(3)


def validate(raw: bytes):
    if len(raw) > MAX_BYTES:
        fail("job qua lon")
    try:
        j = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        fail("job khong phai JSON")
    if not isinstance(j, dict):
        fail("job phai la object")
    global JOB_ID
    JOB_ID = j["id"] if isinstance(j.get("id"), int) and j["id"] > 0 else None
    p = j.get("project") or {}
    source = j.get("source_type", "git")
    up = j.get("upload") or {}
    checks = [
        (isinstance(j.get("id"), int) and j["id"] > 0, "id"),
        (j.get("job_type") in JOB_TYPES, "job_type"),
        (source in ("git", "upload"), "source_type"),
        (isinstance(j.get("branch"), str) and BRANCH_RE.fullmatch(j["branch"]), "branch"),
        (isinstance(p.get("name"), str) and NAME_RE.fullmatch(p["name"]), "project name"),
        (isinstance(j.get("project_id"), int), "project_id"),
        (isinstance(j.get("config", {}), dict), "config"),
    ]
    if source == "git":
        checks += [
            (isinstance(j.get("requested_commit"), str) and re.fullmatch(r"[0-9a-f]{40}", j["requested_commit"]), "commit"),
            (isinstance(p.get("repository_url"), str) and REPO_RE.fullmatch(p["repository_url"]), "repository_url"),
        ]
    else:
        sha = up.get("sha256")
        checks += [
            (j.get("requested_commit") is None, "commit (ZIP khong co commit)"),
            (isinstance(up.get("id"), int) and up["id"] > 0, "upload id"),
            (isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{64}", sha), "upload sha256"),
            (isinstance(p.get("repository_url"), str) and UPLOAD_URL_RE.fullmatch(p["repository_url"]), "repository_url"),
        ]
    it = (j.get("config") or {}).get("intake") if isinstance(j.get("config"), dict) else None
    if it is not None:
        m = INTAKE_BRANCH_RE.fullmatch(str(it.get("branch", ""))) if isinstance(it, dict) else None
        checks += [
            (isinstance(it, dict) and it.get("state") == "ci_started", "intake state"),
            (isinstance(it, dict) and isinstance(it.get("repo"), str) and INTAKE_REPO_RE.fullmatch(it["repo"]), "intake repo"),
            (bool(m) and m.group(1) == ("zip" if source == "upload" else "scan") and int(m.group(2)) == j.get("id"),
             "intake branch"),
            (isinstance(it, dict) and isinstance(it.get("commit"), str) and re.fullmatch(r"[0-9a-f]{40}", it["commit"]),
             "intake commit"),
            (source != "git" or (isinstance(it, dict) and it.get("commit") == j.get("requested_commit")),
             "intake commit (khac commit yeu cau)"),
        ]
    for ok, field in checks:
        if not ok:
            fail(f"truong {field} khong hop le")
    if source == "git" and it is None:
        fail("v2.9: Pipeline chi nhan ma nguon tu Server (ZIP) hoac GitLab whitesec-intake - khong lay ma theo link repo")
    try:
        uuid.UUID(str(j.get("lease_token")))
    except ValueError:
        fail("lease_token khong hop le")
    out = {k: j[k] for k in ("id", "job_type", "project_id", "project", "branch", "requested_commit", "lease_token")}
    out |= {"config": j.get("config") or {}, "attempt": j.get("attempt"), "source_type": source}
    if source == "upload":
        out["upload"] = {"id": up["id"], "sha256": up["sha256"]}
    if it is not None:
        out["intake"] = {"repo": it["repo"], "branch": it["branch"], "commit": it["commit"],
                         "pipeline_url": it.get("pipeline_url")}
    return out


def receive_zip(job, size, stream):
    if job.get("source_type") != "upload" or "intake" in job:
        fail("ZIP gui kem chi danh cho job source_type=upload (khong intake)")
    if not 0 < size <= MAX_ZIP:
        fail(f"kich thuoc ZIP {size} khong hop le (toi da {MAX_ZIP})")
    INBOX.mkdir(parents=True, exist_ok=True)
    if shutil.disk_usage(INBOX).free < size + 1024 ** 3:
        fail("khong du cho trong tren Pipeline de nhan ZIP")
    tmp, h, got = INBOX / f".zip-{job['id']}.tmp", hashlib.sha256(), 0
    try:
        with open(tmp, "wb") as f:
            while got < size:
                chunk = stream.read(min(1 << 20, size - got))
                if not chunk:
                    break
                f.write(chunk)
                h.update(chunk)
                got += len(chunk)
        if got != size:
            fail(f"ZIP nhan duoc {got} byte, khai bao {size} byte (bi cat ngan)")
        if stream.read(1):
            fail(f"Con du lieu thua sau {size} byte ZIP da khai bao")
        if h.hexdigest() != job["upload"]["sha256"]:
            fail("SHA-256 cua ZIP nhan duoc khac upload.sha256 trong job")
        os.chmod(tmp, 0o600)
        dst = INBOX / f"job-{job['id']:08d}.zip"
        os.replace(tmp, dst)
        return dst
    finally:
        tmp.unlink(missing_ok=True)


def main():
    stream = sys.stdin.buffer
    head = stream.peek(7)[:7] if hasattr(stream, "peek") else b""
    zip_path = None
    if head == b"WSJOB1 ":
        m = HEADER_RE.fullmatch(stream.readline(64))
        if not m or int(m.group(1)) > MAX_BYTES:
            fail("header WSJOB1 khong hop le")
        raw = stream.read(int(m.group(1)))
        if len(raw) != int(m.group(1)):
            fail("JSON job bi cat ngan")
        job = validate(raw)
        zip_path = receive_zip(job, int(m.group(2)), stream)
        job["upload"]["local_zip"] = zip_path.name
    else:
        job = validate(stream.read(MAX_BYTES + 1))
        intake = job.get("intake") or (job.get("config") or {}).get("intake")
        if job["source_type"] == "upload" and not intake:
            fail("job tai len khong kem ZIP (ma nguon khong con luu trong database) - tai lai thu muc ma nguon tren Dashboard")
    INBOX.mkdir(parents=True, exist_ok=True)
    tmp = INBOX / f".job-{job['id']}.tmp"
    tmp.write_text(json.dumps(job))
    os.replace(tmp, INBOX / f"job-{job['id']:08d}.json")
    r = subprocess.run(["sudo", "-n", "/usr/bin/systemctl", "start", "--no-block", "whitesec-worker.service"],
                       capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        log_event("ERROR", f"Job Receiver nhan job {job['id']} nhung khong bat duoc Security Worker",
                  error=r.stderr.strip()[-300:])
        print(f"FAILED: khong bat duoc worker: {r.stderr.strip()[-300:]}", file=sys.stderr)
        sys.exit(1)
    src = (f"ZIP {job['upload']['sha256'][:12]}" if job["source_type"] == "upload"
           else f"{job['branch']} @ {job['requested_commit'][:12]}")
    log_event("INFO", f"Job Receiver nhan job {job['id']} ({job['job_type']}) tu Orchestrator: {src}",
              attempt=job.get("attempt"), source_type=job["source_type"])
    print(f"job_{job['id']}_received")


if __name__ == "__main__":
    main()