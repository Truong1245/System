-- Xac minh tung canh bao (dashboard: Canh bao bao mat -> nut "Xac minh canh bao"). Chay 1 lan tren Server 2:
--   sudo -u postgres psql -d whitesec -f finding_verifications.sql
-- Chi THEM bang moi. Ghi them (append-only): moi lan xac minh la 1 dong; trang thai hien tai = dong moi nhat cua canh bao.
-- Khong doi ket qua Security Gate.
BEGIN;
CREATE TABLE IF NOT EXISTS public.finding_verifications (
    id           bigserial PRIMARY KEY,
    finding_key  text        NOT NULL CHECK (length(finding_key) BETWEEN 1 AND 200),  -- id canh bao tren dashboard: F<id> (luot tai len) / CI14::S3, CI14::AI::... (luot CI)
    run_ref      text        NULL CHECK (run_ref IS NULL OR length(run_ref) <= 60),   -- V4, CI14 ...
    tool         text        NULL CHECK (tool IS NULL OR length(tool) <= 20),
    file_path    text        NULL CHECK (file_path IS NULL OR length(file_path) <= 500),
    line         integer     NULL,
    vuln_class   text        NULL CHECK (vuln_class IS NULL OR length(vuln_class) <= 60),
    rule_id      text        NULL CHECK (rule_id IS NULL OR length(rule_id) <= 200),
    decision     text        NOT NULL CHECK (decision IN ('confirmed', 'false_positive', 'needs_info')),
    note         text        NULL CHECK (note IS NULL OR length(note) <= 1000),
    verifier     text        NOT NULL CHECK (length(verifier) <= 120),
    verifier_ip  text        NULL,
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS finding_verifications_key_idx ON public.finding_verifications (finding_key, id DESC);

-- Cap quyen cho tai khoan WhiteSec API (giong scan_reviews.sql: role dang co INSERT tren project_versions)
DO $$
DECLARE r text;
BEGIN
  FOR r IN SELECT DISTINCT grantee FROM information_schema.role_table_grants
           WHERE table_schema = 'public' AND table_name = 'project_versions' AND privilege_type = 'INSERT'
             AND grantee NOT IN ('postgres', 'PUBLIC')
  LOOP
    EXECUTE format('GRANT SELECT, INSERT ON public.finding_verifications TO %I', r);
    EXECUTE format('GRANT USAGE ON SEQUENCE public.finding_verifications_id_seq TO %I', r);
    RAISE NOTICE 'da cap quyen finding_verifications cho %', r;
  END LOOP;
END $$;
INSERT INTO public.schema_migrations (version) VALUES ('011_finding_verifications') ON CONFLICT DO NOTHING;
COMMIT;
