-- 012 (tach Backend API / Status & Results API): role CHI DOC cho Status & Results API (whitesec-status, Server .200).
--   whitesec_status duoc SELECT dung cac bang ma whitesec_app dang doc duoc (GET cua dashboard), TRU dashboard_users
--   chi duoc doc cot id, username, disabled (khong doc password_hash). KHONG co INSERT / UPDATE / DELETE nao.
--   Role tao o trang thai NOLOGIN; mat khau (dang SCRAM verifier) dat rieng bang split-2-dataset.sh.
--   Chay lai an toan.
BEGIN;
SET LOCAL lock_timeout = '5s';
DO $$
DECLARE t text;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'whitesec_status') THEN
    CREATE ROLE whitesec_status NOLOGIN NOINHERIT;
  END IF;
  EXECUTE 'GRANT CONNECT ON DATABASE whitesec TO whitesec_status';
  GRANT USAGE ON SCHEMA public TO whitesec_status;
  FOR t IN SELECT DISTINCT table_name FROM information_schema.role_table_grants
           WHERE grantee = 'whitesec_app' AND table_schema = 'public' AND privilege_type = 'SELECT'
             AND table_name <> 'dashboard_users' LOOP
    EXECUTE format('GRANT SELECT ON public.%I TO whitesec_status', t);
  END LOOP;
  IF to_regclass('public.dashboard_users') IS NOT NULL THEN
    GRANT SELECT (id, username, disabled) ON public.dashboard_users TO whitesec_status;
  END IF;
END $$;
INSERT INTO public.schema_migrations (version) VALUES ('012_status_readonly_role') ON CONFLICT DO NOTHING;
COMMIT;
