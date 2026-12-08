-- 002: Orchestrator giao thang noi dung job (repo, commit, lease) cho Job Receiver
-- -> worker khong can doc bang projects nua (quyen toi thieu).
BEGIN;
SET LOCAL lock_timeout = '5s';
REVOKE SELECT ON public.projects FROM whitesec_worker;
INSERT INTO public.schema_migrations (version) VALUES ('002_direct_dispatch');
COMMIT;
