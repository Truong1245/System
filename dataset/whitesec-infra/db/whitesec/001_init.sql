-- WhiteSec v2 - database "whitesec" tren Dataset (Data Server, 192.168.12.202).
-- Chi luu ket qua: project, job, lan chay, cong cu, finding, ket qua kiem tra model.
-- Dataset va model KHONG nam trong DB (nam o kho file tren cung may, co checksum).
-- Hai tai khoan:
--   whitesec_app    : API + Scan Job Orchestrator tren Server (.200) - doc/ghi binh thuong
--   whitesec_worker : Security Worker tren Pipeline (.201) - chi nhan job va ghi ket qua (Persist Results)
-- Khong tai khoan nao duoc DELETE/TRUNCATE.
BEGIN;
SET LOCAL lock_timeout = '5s';
CREATE TABLE IF NOT EXISTS public.schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now());

CREATE TABLE public.projects (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  name text NOT NULL UNIQUE, repository_url text NOT NULL UNIQUE,
  created_at timestamptz NOT NULL DEFAULT now());

CREATE TABLE public.pipeline_runs (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  project_id bigint NOT NULL REFERENCES public.projects(id),
  run_key text NOT NULL UNIQUE,
  run_type text NOT NULL CHECK (run_type IN ('infrastructure_readiness','security_scan')),
  executor text NOT NULL DEFAULT 'python_worker' CHECK (executor IN ('python_worker')),
  worker_id text, branch text,
  commit_sha text CHECK (commit_sha IS NULL OR commit_sha ~ '^[0-9a-f]{40}$'),
  status text NOT NULL CHECK (status IN ('completed','failed')),
  report jsonb NOT NULL DEFAULT '{}'::jsonb,
  started_at timestamptz, finished_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX pipeline_runs_project_created ON public.pipeline_runs (project_id, created_at DESC);

CREATE TABLE public.worker_jobs (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  request_key uuid NOT NULL UNIQUE,
  project_id bigint NOT NULL REFERENCES public.projects(id),
  job_type text NOT NULL CHECK (job_type IN ('infrastructure_readiness','security_scan')),
  branch text NOT NULL,
  requested_commit text NOT NULL CHECK (requested_commit ~ '^[0-9a-f]{40}$'),
  config jsonb NOT NULL DEFAULT '{}'::jsonb,
  status text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','completed','failed','cancelled')),
  worker_id text, attempt integer NOT NULL DEFAULT 0,
  lease_token uuid, lease_expires_at timestamptz, heartbeat_at timestamptz,
  pipeline_run_id bigint UNIQUE REFERENCES public.pipeline_runs(id),
  error_message text,
  created_at timestamptz NOT NULL DEFAULT now(), started_at timestamptz, finished_at timestamptz,
  dispatched_at timestamptz);
CREATE INDEX worker_jobs_queue ON public.worker_jobs (status, created_at);

CREATE TABLE public.tool_runs (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  pipeline_run_id bigint NOT NULL REFERENCES public.pipeline_runs(id),
  tool_name text NOT NULL CHECK (tool_name IN ('semgrep','codebert')),
  tool_version text,
  status text NOT NULL CHECK (status IN ('completed','failed','skipped')),
  exit_code integer, error_message text,
  config jsonb NOT NULL DEFAULT '{}'::jsonb, raw_report jsonb NOT NULL DEFAULT '{}'::jsonb,
  started_at timestamptz, finished_at timestamptz,
  UNIQUE (pipeline_run_id, tool_name));

CREATE TABLE public.findings (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tool_run_id bigint NOT NULL REFERENCES public.tool_runs(id),
  rule_id text NOT NULL,
  vuln_class text CHECK (vuln_class IS NULL OR vuln_class IN ('SQL_INJECTION','XSS','OS_COMMAND_INJECTION','PATH_TRAVERSAL','AUTHENTICATION_WEAKNESS','HARDCODED_CREDENTIALS')),
  cwes text[] NOT NULL DEFAULT '{}',
  confidence text NOT NULL CHECK (confidence IN ('high','audit')),
  severity text, file_path text, line_start integer, line_end integer, message text);
CREATE INDEX findings_tool_run ON public.findings (tool_run_id);

-- Load Model Artifacts: moi lan worker nap mot model moi, no chay model tren tap validation cua dataset
-- (Training / evaluation data) va so voi run_info.json. Chi model 'passed' moi duoc dung de quet.
CREATE TABLE public.model_checks (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  check_key text NOT NULL UNIQUE,
  job_id bigint REFERENCES public.worker_jobs(id),
  model_name text NOT NULL,
  checkpoint_sha256 char(64) NOT NULL,
  dataset_version text,
  status text NOT NULL CHECK (status IN ('passed','failed')),
  activated boolean NOT NULL DEFAULT false,
  report jsonb NOT NULL DEFAULT '{}'::jsonb,
  started_at timestamptz, finished_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX model_checks_created ON public.model_checks (created_at DESC);

-- ---------------------------------------------------------------- quyen
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE whitesec TO whitesec_app, whitesec_worker;
GRANT USAGE ON SCHEMA public TO whitesec_app, whitesec_worker;

-- API + Orchestrator (Server)
GRANT SELECT, INSERT, UPDATE ON public.projects, public.worker_jobs, public.pipeline_runs,
      public.tool_runs, public.findings, public.model_checks TO whitesec_app;
GRANT SELECT ON public.schema_migrations TO whitesec_app;

-- Security Worker (Pipeline): doc project + job, cap nhat trang thai job, them ket qua. Khong sua/xoa ket qua cu.
GRANT SELECT ON public.projects TO whitesec_worker;
GRANT SELECT ON public.worker_jobs TO whitesec_worker;
GRANT UPDATE (status, worker_id, attempt, lease_token, lease_expires_at, heartbeat_at, started_at,
              finished_at, pipeline_run_id, error_message) ON public.worker_jobs TO whitesec_worker;
GRANT SELECT, INSERT ON public.pipeline_runs, public.tool_runs, public.findings, public.model_checks TO whitesec_worker;

INSERT INTO public.schema_migrations (version) VALUES ('001_init');
COMMIT;
