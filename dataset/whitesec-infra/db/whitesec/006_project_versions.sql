-- 006 (v2.7): Du an + version tu tang.
--   Moi lan gui ma nguon vao mot du an = 1 version moi (v1, v2, v3...). Version do DATABASE cap (khoa dong du an),
--   khong do trinh duyet hay nguoi dung dat; moi du an dem rieng. Version da cap khong sua, khong xoa.
--   Du an dat ten tu dashboard: repository_url = 'project://<ten viet thuong>' (ten so sanh khong phan biet hoa thuong).
--   Cac lan quet da co (truoc v2.7) duoc danh so lai theo thu tu thoi gian trong tung du an cu.
BEGIN;
SET LOCAL lock_timeout = '5s';
CREATE TABLE public.project_versions (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  project_id bigint NOT NULL REFERENCES public.projects(id),
  version integer NOT NULL CHECK (version >= 1),
  job_id bigint NOT NULL UNIQUE REFERENCES public.worker_jobs(id),
  source_sha256 char(64),
  root_folder text,
  file_count integer,
  backfilled boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (project_id, version));
CREATE INDEX project_versions_project ON public.project_versions (project_id, version DESC);

INSERT INTO public.project_versions (project_id, version, job_id, source_sha256, root_folder, file_count, backfilled, created_at)
SELECT j.project_id,
       row_number() OVER (PARTITION BY j.project_id ORDER BY j.created_at, j.id),
       j.id, su.sha256, NULL, su.file_count, true, j.created_at
FROM public.worker_jobs j
LEFT JOIN public.source_uploads su ON su.id = j.upload_id
WHERE j.job_type = 'security_scan';

REVOKE ALL ON public.project_versions FROM PUBLIC;
GRANT SELECT, INSERT ON public.project_versions TO whitesec_app;
INSERT INTO public.schema_migrations (version) VALUES ('006_project_versions');
COMMIT;
