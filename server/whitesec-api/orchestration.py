"""Scan Job Orchestrator - Server (192.168.12.200).

Dung chung cho 2 tien trinh:
  - API (main.py)                  : Backend API goi create_project / create_job (Create job -> PostgreSQL)
  - whitesec_orchestrator.py       : vong lap Dispatch scan job -> giao THANG noi dung job cho Job Receiver (Pipeline)
Ket noi PostgreSQL (Dataset) bang tai khoan whitesec_app. Log ghi vao Centralized Log Storage (whitesec_logs).
"""
import json
import os
import socket
import uuid
from contextlib import contextmanager
from typing import Any

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

DATABASE_URL = os.environ["WHITESEC_DATABASE_URL"]
LOG_DATABASE_URL = os.environ["WHITESEC_LOG_DATABASE_URL"]
JOB_TYPES = ("infrastructure_readiness", "security_scan")
MAX_ATTEMPTS = 3
HOST = socket.gethostname()


@contextmanager
def db(app="whitesec-api"):
    with psycopg.connect(DATABASE_URL, row_factory=dict_row, connect_timeout=5, application_name=app) as conn:
        yield conn


def log_event(level: str, message: str, category: str = "application", job_id=None, context=None):
    """Application & audit logs -> whitesec_logs. Loi ghi log khong duoc lam hong request."""
    try:
        with psycopg.connect(LOG_DATABASE_URL, connect_timeout=3, application_name="whitesec-server-log") as c:
            c.execute("INSERT INTO public.events (source, category, level, host, job_id, message, context) "
                      "VALUES ('server',%s,%s,%s,%s,%s,%s)",
                      (category, level, HOST, job_id, message[:4000], Jsonb(context or {})))
    except psycopg.Error as e:
        print(json.dumps({"event": "log_write_failed", "error": str(e)[:300], "message": message[:200]}), flush=True)


class Conflict(Exception):
    pass


class NotFound(Exception):
    pass


def create_project(conn, name: str, repository_url: str):
    row = conn.execute(
        "INSERT INTO public.projects (name, repository_url) VALUES (%s,%s) "
        "ON CONFLICT DO NOTHING RETURNING id, name, repository_url, created_at",
        (name, repository_url)).fetchone()
    if row is not None:
        return row, True
    row = conn.execute("SELECT id, name, repository_url, created_at FROM public.projects "
                       "WHERE name=%s OR repository_url=%s ORDER BY (name=%s) DESC LIMIT 1",
                       (name, repository_url, name)).fetchone()
    if row["name"] != name or row["repository_url"] != repository_url:
        raise Conflict("Project name or repository_url already used by another project")
    return row, False


def create_job(conn, request_key, project_id: int, job_type: str, branch: str, commit: str | None,
               config: dict[str, Any] | None = None, source_type: str = "git", upload_id: int | None = None,
               requested_by: int | None = None):
    if job_type not in JOB_TYPES:
        raise Conflict(f"job_type must be one of {JOB_TYPES}")
    if not conn.execute("SELECT 1 FROM public.projects WHERE id=%s", (project_id,)).fetchone():
        raise NotFound("Project not found")
    row = conn.execute(
        "INSERT INTO public.worker_jobs (request_key, project_id, job_type, branch, requested_commit, config, "
        "source_type, upload_id, requested_by) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) "
        "ON CONFLICT (request_key) DO NOTHING RETURNING *",
        (request_key, project_id, job_type, branch, commit, Jsonb(config or {}), source_type, upload_id,
         requested_by)).fetchone()
    if row is not None:
        return row, True
    row = conn.execute("SELECT * FROM public.worker_jobs WHERE request_key=%s", (request_key,)).fetchone()
    if (row["project_id"], row["job_type"], row["branch"], row["requested_commit"], row["upload_id"]) != \
            (project_id, job_type, branch, commit, upload_id):
        raise Conflict("request_key reused with a different job")
    return row, False


def expire_leases(conn):
    """Job 'running' het lease (worker tat giua chung) -> xep hang lai, toi da MAX_ATTEMPTS lan."""
    return conn.execute(
        "UPDATE public.worker_jobs SET "
        "  status = CASE WHEN attempt >= %s THEN 'failed' ELSE 'queued' END, "
        "  error_message = CASE WHEN attempt >= %s THEN 'Lease expired too many times' "
        "    ELSE 'Lease het han luc ' || to_char(now() AT TIME ZONE 'Asia/Ho_Chi_Minh', 'HH24:MI DD/MM') || ' - giao lai' END, "
        "  finished_at = CASE WHEN attempt >= %s THEN now() ELSE finished_at END, lease_token = NULL "
        "WHERE status = 'running' AND lease_expires_at < now() RETURNING id, status",
        (MAX_ATTEMPTS, MAX_ATTEMPTS, MAX_ATTEMPTS)).fetchall()


# ------------------------------------------------------------------ v2.4: che do GitLab (whitesec-intake)
# Job tao khi WHITESEC_SOURCE_MODE=gitlab mang config.intake.state:
#   pending -> importing (Bo nhap ma day len GitLab) -> pushed (cho GitLab CI goi runner) -> ci_started (runner da bao)
# Chi job "ci_started" (hoac job khong co intake = che do direct) moi duoc giao cho Pipeline.
INTAKE_READY = "(NOT (config ? 'intake') OR config->'intake'->>'state' = 'ci_started')"


def pick_intake_job(conn):
    """Lay 1 job dang cho day len GitLab, danh dau 'importing' (khoa SKIP LOCKED de khong lam trung)."""
    return conn.execute(
        "UPDATE public.worker_jobs SET "
        "  config = jsonb_set(config, '{intake}', (config->'intake') || jsonb_build_object('state','importing','import_started_at', now())), "
        "  progress = jsonb_build_object('pct', 1, 'step', 'Đưa mã lên GitLab (whitesec-intake)', 'at', now()) "
        "WHERE id = (SELECT id FROM public.worker_jobs WHERE status='queued' AND config->'intake'->>'state' = 'pending' "
        "            ORDER BY created_at, id FOR UPDATE SKIP LOCKED LIMIT 1) "
        "RETURNING id, project_id, requested_commit, source_type, upload_id, branch, config").fetchone()


def intake_pushed(conn, job_id: int, info: dict):
    conn.execute(
        "UPDATE public.worker_jobs SET "
        "  config = jsonb_set(config, '{intake}', (config->'intake') || %s || jsonb_build_object('state','pushed','pushed_at', now())), "
        "  progress = jsonb_build_object('pct', 2, 'step', 'Chờ GitLab CI gọi runner', 'detail', %s::text, 'at', now()) "
        "WHERE id=%s AND status='queued' AND config->'intake'->>'state'='importing'",
        (Jsonb(info), info.get("branch"), job_id))


def intake_failed(conn, job_id: int, error: str):
    conn.execute("UPDATE public.worker_jobs SET status='failed', finished_at=now(), error_message=%s, "
                 "config = jsonb_set(config, '{intake,state}', '\"failed\"') "
                 "WHERE id=%s AND status='queued'", (error[:1000], job_id))


def expire_intake(conn, ci_wait_minutes: int):
    """Job ket o 'importing' > 30 phut (Orchestrator chet giua chung) hoac 'pushed' qua lau ma runner khong goi
    -> failed (khong bao gio coi la PASS)."""
    return conn.execute(
        "UPDATE public.worker_jobs SET status='failed', finished_at=now(), "
        "  error_message = CASE config->'intake'->>'state' WHEN 'importing' THEN 'Dua ma len GitLab bi gian doan' "
        "    ELSE 'GitLab CI khong goi runner trong ' || %s::text || ' phut (kiem tra runner / pipeline tren GitLab)' END, "
        "  config = jsonb_set(config, '{intake,state}', '\"failed\"') "
        "WHERE status='queued' AND ("
        "  (config->'intake'->>'state'='importing' AND (config->'intake'->>'import_started_at')::timestamptz < now() - interval '30 minutes') OR "
        "  (config->'intake'->>'state'='pushed' AND (config->'intake'->>'pushed_at')::timestamptz < now() - %s * interval '1 minute')) "
        "RETURNING id", (str(ci_wait_minutes), ci_wait_minutes)).fetchall()


def ci_start(conn, job_id: int, branch: str, commit: str, ci: dict):
    """GitLab Runner bao pipeline da chay cho nhanh scan|zip/<job> -> job duoc phep giao cho Pipeline.
    Kiem tra nhanh + commit trung voi luc day len (khong cho chay nham commit khac). Goi lai -> tra ve trang thai cu."""
    row = conn.execute(
        "UPDATE public.worker_jobs SET "
        "  config = jsonb_set(config, '{intake}', (config->'intake') || %s || jsonb_build_object('state','ci_started','ci_started_at', now())), "
        "  progress = jsonb_build_object('pct', 3, 'step', 'GitLab CI đã chạy — chờ Pipeline nhận job', 'detail', %s::text, 'at', now()) "
        "WHERE id=%s AND status='queued' AND config->'intake'->>'state'='pushed' "
        "  AND config->'intake'->>'branch'=%s AND config->'intake'->>'commit'=%s RETURNING id, status",
        (Jsonb(ci), branch, job_id, branch, commit)).fetchone()
    if row is not None:
        return "started"
    cur = conn.execute("SELECT status, config->'intake' AS intake FROM public.worker_jobs WHERE id=%s", (job_id,)).fetchone()
    if cur is None or not cur["intake"]:
        raise NotFound("Job not found")
    it = cur["intake"]
    if it.get("branch") != branch or it.get("commit") != commit:
        raise Conflict("Branch/commit khong khop voi job")
    if it.get("state") in ("ci_started",) or cur["status"] in ("running", "completed", "failed"):
        return "already"
    raise Conflict(f"Job chua san sang (intake state={it.get('state')})")


def ci_job_status(conn, job_id: int):
    """Trang thai job cho GitLab Runner: status, %, quyet dinh Gate (neu da xong)."""
    return conn.execute(
        "SELECT j.id, j.status, j.progress, j.error_message, j.config->'intake' AS intake, "
        "       r.id AS run_id, r.status AS run_status, r.report->>'security_gate' AS gate, r.report->'summary' AS summary "
        "FROM public.worker_jobs j LEFT JOIN public.pipeline_runs r ON r.id = j.pipeline_run_id "
        "WHERE j.id=%s", (job_id,)).fetchone()


def drop_intake(conn):
    """Da chuyen ve che do direct: job con cho GitLab (pending/importing/pushed) -> bo intake, quet truc tiep nhu v2.3."""
    return conn.execute(
        "UPDATE public.worker_jobs SET config = (config - 'intake') || jsonb_build_object('intake_dropped', config->'intake'), "
        "  progress = jsonb_build_object('pct', 0, 'step', 'Chuyển về chế độ direct', 'at', now()) "
        "WHERE status='queued' AND config->'intake'->>'state' IN ('pending','importing','pushed') RETURNING id").fetchall()


def queued_count(conn):
    return conn.execute("SELECT count(*) AS n FROM public.worker_jobs WHERE status='queued' AND " + INTAKE_READY).fetchone()["n"]


def lease_next_job(conn, worker_id: str, lease_seconds: int):
    """Dispatch scan job: Orchestrator CHON job va giao thang cho Job Receiver.
    Security Worker chay mot job mot luc -> chi giao khi khong con job 'running'.
    Tra ve noi dung job (kem lease_token + repo) de gui qua SSH, hoac None."""
    if conn.execute("SELECT 1 FROM public.worker_jobs WHERE status='running' LIMIT 1").fetchone():
        return None
    job = conn.execute(
        "UPDATE public.worker_jobs SET status='running', worker_id=%s, attempt=attempt+1, lease_token=%s, "
        "lease_expires_at=now() + %s * interval '1 second', heartbeat_at=now(), dispatched_at=now(), "
        "started_at=COALESCE(started_at, now()) "
        "WHERE id = (SELECT id FROM public.worker_jobs WHERE status='queued' AND job_type = ANY(%s) "
        "            AND " + INTAKE_READY + " ORDER BY created_at, id FOR UPDATE SKIP LOCKED LIMIT 1) RETURNING *",
        (worker_id, uuid.uuid4(), lease_seconds, list(JOB_TYPES))).fetchone()
    if job is None:
        return None
    p = conn.execute("SELECT name, repository_url FROM public.projects WHERE id=%s", (job["project_id"],)).fetchone()
    out = {"id": job["id"], "job_type": job["job_type"], "project_id": job["project_id"],
           "project": {"name": p["name"], "repository_url": p["repository_url"]},
           "branch": job["branch"], "requested_commit": job["requested_commit"], "source_type": job["source_type"],
           "config": job["config"] or {}, "attempt": job["attempt"], "lease_token": str(job["lease_token"])}
    if job["source_type"] == "upload":   # ZIP: chi gui id + SHA-256; worker tu lay noi dung tu PostgreSQL
        u = conn.execute("SELECT id, sha256 FROM public.source_uploads WHERE id=%s", (job["upload_id"],)).fetchone()
        out["upload"] = {"id": u["id"], "sha256": u["sha256"]}
    return out


def release_job(conn, job_id: int, lease_token: str, error: str):
    """Gui sang Job Receiver that bai -> tra job ve hang doi (khong tinh lan thu)."""
    conn.execute("UPDATE public.worker_jobs SET status='queued', lease_token=NULL, attempt=GREATEST(attempt-1, 0), "
                 "error_message=%s WHERE id=%s AND lease_token=%s::uuid AND status='running'",
                 (error[:1000], job_id, lease_token))


def fail_job(conn, job_id: int, lease_token: str, error: str):
    """Job Receiver tu choi noi dung job (khong hop le) -> danh dau failed, khong gui lai."""
    conn.execute("UPDATE public.worker_jobs SET status='failed', lease_token=NULL, finished_at=now(), error_message=%s "
                 "WHERE id=%s AND lease_token=%s::uuid AND status='running'", (error[:1000], job_id, lease_token))
