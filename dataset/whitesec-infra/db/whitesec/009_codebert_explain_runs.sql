-- Danh dau luot tai len DA giai thich CodeBERT (de che do tu dong khong lam lai). Chay 1 lan tren Server 2:
--   sudo -u postgres psql -d whitesec < ~/codebert_explain_runs.sql
BEGIN;
CREATE TABLE IF NOT EXISTS public.codebert_explain_runs (
    pipeline_run_id bigint      PRIMARY KEY,
    version_id      bigint      NULL,
    status          text        NOT NULL CHECK (status IN ('done', 'skipped')),
    units           integer     NOT NULL DEFAULT 0,
    note            text        NULL,
    created_at      timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT, INSERT ON public.codebert_explain_runs TO whitesec_ci;
-- Version 5 (Terarium) da chay tay hom 30/10 -> danh dau de khong chay lai
INSERT INTO public.codebert_explain_runs (pipeline_run_id, version_id, status, units, note)
SELECT DISTINCT e.pipeline_run_id, pv.id, 'done', count(*) OVER (PARTITION BY e.pipeline_run_id), 'chay tay 30/10'
FROM public.codebert_explanations e
JOIN public.worker_jobs j ON j.pipeline_run_id = e.pipeline_run_id
JOIN public.project_versions pv ON pv.job_id = j.id
ON CONFLICT DO NOTHING;
INSERT INTO public.schema_migrations (version) VALUES ('009_codebert_explain_runs');
COMMIT;
SELECT * FROM public.codebert_explain_runs;
