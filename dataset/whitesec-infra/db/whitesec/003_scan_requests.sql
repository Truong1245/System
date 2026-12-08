-- 003: Nguoi dung gui yeu cau quet tu Web Dashboard (link GitHub/GitLab hoac file ZIP).
--   dashboard_users / dashboard_sessions : dang nhap dashboard (mat khau bam scrypt, phien luu SHA-256 cua token)
--   source_uploads                       : file ZIP ma nguon (<= 50 MB), dinh danh bang SHA-256
--   worker_jobs.source_type              : 'git' (repo + commit) | 'upload' (ZIP, khong co commit)
BEGIN;
SET LOCAL lock_timeout = '5s';

CREATE TABLE public.dashboard_users (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  username text NOT NULL UNIQUE CHECK (username ~ '^[a-z0-9._-]{3,40}$'),
  password_hash text NOT NULL,
  disabled boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_login_at timestamptz);

CREATE TABLE public.dashboard_sessions (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  token_sha256 char(64) NOT NULL UNIQUE,
  user_id bigint NOT NULL REFERENCES public.dashboard_users(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz);

CREATE TABLE public.source_uploads (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  sha256 char(64) NOT NULL UNIQUE,
  filename text NOT NULL,
  size_bytes integer NOT NULL CHECK (size_bytes > 0 AND size_bytes <= 52428800),
  file_count integer NOT NULL CHECK (file_count >= 0),
  content bytea NOT NULL,
  uploaded_by bigint REFERENCES public.dashboard_users(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (size_bytes = octet_length(content)));

ALTER TABLE public.worker_jobs
  ADD COLUMN source_type text NOT NULL DEFAULT 'git' CHECK (source_type IN ('git','upload')),
  ADD COLUMN upload_id bigint REFERENCES public.source_uploads(id),
  ADD COLUMN requested_by bigint REFERENCES public.dashboard_users(id);
ALTER TABLE public.worker_jobs ALTER COLUMN requested_commit DROP NOT NULL;
ALTER TABLE public.worker_jobs DROP CONSTRAINT worker_jobs_requested_commit_check;
ALTER TABLE public.worker_jobs ADD CONSTRAINT worker_jobs_source_check CHECK (
  (source_type = 'git' AND requested_commit IS NOT NULL AND requested_commit ~ '^[0-9a-f]{40}$' AND upload_id IS NULL) OR
  (source_type = 'upload' AND requested_commit IS NULL AND upload_id IS NOT NULL));

REVOKE ALL ON public.dashboard_users, public.dashboard_sessions, public.source_uploads FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON public.dashboard_users, public.dashboard_sessions TO whitesec_app;
GRANT SELECT, INSERT ON public.source_uploads TO whitesec_app;
-- Worker chi doc dung noi dung ZIP cua job (khong doc ten nguoi tai, khong doc tai khoan)
GRANT SELECT (id, sha256, content) ON public.source_uploads TO whitesec_worker;

INSERT INTO public.schema_migrations (version) VALUES ('003_scan_requests');
COMMIT;
