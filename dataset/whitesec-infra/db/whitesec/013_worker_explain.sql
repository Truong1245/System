-- 013: worker v2.12 - 5b aiws-explain tra ket qua cho Persist Results; whitesec_worker la noi ghi giai thich CodeBERT
-- (truoc day: container aiws-explain tu ghi bang whitesec_ci). Chi them quyen, khong doi bang.
--   codebert_explanations, codebert_explain_runs : SELECT, INSERT (ON CONFLICT DO NOTHING - khong UPDATE / DELETE)
--   project_versions (id, job_id)                : tim version cua job (codebert_explain_runs.version_id)
--   finding_snippets (doc code ham)              : lenh giai-thich-bu lay code ham da luu luc quet
-- Ap:  sudo -u postgres psql -X -v ON_ERROR_STOP=1 -d whitesec < 013_worker_explain.sql
BEGIN;
GRANT SELECT, INSERT ON public.codebert_explanations, public.codebert_explain_runs TO whitesec_worker;
GRANT SELECT (id, job_id) ON public.project_versions TO whitesec_worker;
GRANT SELECT (run_id, file_path, line_start, line_end, kind, code) ON public.finding_snippets TO whitesec_worker;
INSERT INTO public.schema_migrations (version) VALUES ('013_worker_explain') ON CONFLICT DO NOTHING;
COMMIT;
