-- Giai thich CodeBERT (occlusion) chay bu cho luot tai len. Chay 1 lan tren Server 2:
--   sudo -u postgres psql -d whitesec < ~/codebert_explanations.sql
-- whitesec_ci (Server 3) doc ma da quet + bao cao va GHI giai thich; WhiteSec API (Server 1) chi DOC.
BEGIN;
CREATE TABLE IF NOT EXISTS public.codebert_explanations (
    pipeline_run_id   bigint      NOT NULL,
    unit_id           text        NOT NULL,
    file_path         text        NOT NULL,
    line_start        integer     NOT NULL,
    line_end          integer     NOT NULL,
    model_name        text        NULL,
    checkpoint_sha256 text        NULL,
    explain           jsonb       NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (pipeline_run_id, unit_id)
);
GRANT SELECT ON public.project_versions, public.worker_jobs, public.source_uploads, public.pipeline_runs TO whitesec_ci;
GRANT SELECT, INSERT, UPDATE ON public.codebert_explanations TO whitesec_ci;
DO $$
DECLARE r text;
BEGIN
  FOR r IN SELECT DISTINCT grantee FROM information_schema.role_table_grants
           WHERE table_schema = 'public' AND table_name = 'project_versions' AND privilege_type = 'INSERT'
             AND grantee NOT IN ('postgres', 'PUBLIC', 'whitesec_ci')
  LOOP
    EXECUTE format('GRANT SELECT ON public.codebert_explanations TO %I', r);
    RAISE NOTICE 'API doc duoc codebert_explanations: %', r;
  END LOOP;
END $$;
INSERT INTO public.schema_migrations (version) VALUES ('008_codebert_explanations');
COMMIT;
\dp public.codebert_explanations
