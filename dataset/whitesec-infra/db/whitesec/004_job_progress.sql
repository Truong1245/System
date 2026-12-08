-- 004: Tien do job theo thoi gian thuc (dashboard Giam sat CI/CD hien % khi dang quet).
-- Worker ghi {pct, step, detail, at} vao worker_jobs.progress o moi buoc; chi duoc sua dung cot nay.
BEGIN;
SET LOCAL lock_timeout = '5s';
ALTER TABLE public.worker_jobs ADD COLUMN progress jsonb NOT NULL DEFAULT '{}'::jsonb;
GRANT UPDATE (progress) ON public.worker_jobs TO whitesec_worker;
INSERT INTO public.schema_migrations (version) VALUES ('004_job_progress');
COMMIT;
