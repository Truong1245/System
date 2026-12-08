-- Buoc DUYET ket qua quet (dashboard: Du an & phien ban). Chay 1 lan tren Server 2 bang tai khoan quan tri:
--   sudo -u postgres psql -d whitesec -f scan_reviews.sql
-- Chi THEM bang moi, khong sua bang cu. Ghi them (append-only): moi lan bam Duyet/Can sua/Tu choi la 1 dong;
-- trang thai hien tai = dong moi nhat cua doi tuong do.
BEGIN;
CREATE TABLE IF NOT EXISTS public.scan_reviews (
    id            bigserial PRIMARY KEY,
    target_type   text        NOT NULL CHECK (target_type IN ('version', 'pipeline_run')),
    target_id     bigint      NOT NULL CHECK (target_id > 0),
    compare_to_id bigint      NULL,                -- version / luot dung de so sanh luc duyet (co the khong co)
    decision      text        NOT NULL CHECK (decision IN ('approved', 'changes_requested', 'rejected')),
    gate          text        NULL,                -- quyet dinh Security Gate tai thoi diem duyet (de doi chieu)
    note          text        NULL CHECK (note IS NULL OR length(note) <= 1000),
    reviewer      text        NOT NULL CHECK (length(reviewer) <= 120),
    reviewer_ip   text        NULL,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS scan_reviews_target_idx ON public.scan_reviews (target_type, target_id, id DESC);

-- Cap quyen cho tai khoan WhiteSec API: moi role dang co quyen INSERT tren project_versions (chinh la API)
DO $$
DECLARE r text;
BEGIN
  FOR r IN SELECT DISTINCT grantee FROM information_schema.role_table_grants
           WHERE table_schema = 'public' AND table_name = 'project_versions' AND privilege_type = 'INSERT'
             AND grantee NOT IN ('postgres', 'PUBLIC')
  LOOP
    EXECUTE format('GRANT SELECT, INSERT ON public.scan_reviews TO %I', r);
    EXECUTE format('GRANT USAGE ON SEQUENCE public.scan_reviews_id_seq TO %I', r);
    RAISE NOTICE 'da cap quyen scan_reviews cho %', r;
  END LOOP;
END $$;
INSERT INTO public.schema_migrations (version) VALUES ('007_scan_reviews');
COMMIT;
\dp public.scan_reviews
