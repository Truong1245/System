-- 015 (25/11/2026): quyen toi thieu de tai khoan CSDL cua WhiteSec API DANG NHAP duoc (dashboard v2.26).
--   sudo -u postgres psql -d whitesec -v ON_ERROR_STOP=1 -v api_role=whitesec_status < 015_dashboard_auth.sql
-- Chi cham 2 bang dang nhap; chay lai duoc. Tai khoan API van khong co quyen ghi tren bang du lieu quet.
\if :{?api_role}
\else
  \set api_role whitesec_status
\endif
SELECT to_regclass('public.dashboard_users') IS NOT NULL AND to_regclass('public.dashboard_sessions') IS NOT NULL AS co_bang \gset
\if :co_bang
\else
  \echo 'THIEU bang dashboard_users / dashboard_sessions - chua cai migration dang nhap goc (v2.x). Dung lai.'
  \quit
\endif
GRANT SELECT ON public.dashboard_users TO :"api_role";
GRANT UPDATE (last_login_at) ON public.dashboard_users TO :"api_role";
GRANT SELECT, INSERT ON public.dashboard_sessions TO :"api_role";
GRANT UPDATE (revoked_at) ON public.dashboard_sessions TO :"api_role";
SELECT set_config('ws.api_role', :'api_role', false) AS r \gset
DO $$ DECLARE s text; BEGIN
  IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='dashboard_sessions' AND column_name='id') THEN
    s := pg_get_serial_sequence('public.dashboard_sessions', 'id');
    IF s IS NOT NULL THEN EXECUTE format('GRANT USAGE ON SEQUENCE %s TO %I', s, current_setting('ws.api_role')); END IF;
  END IF;
END $$;
\echo 'Da cap quyen dang nhap cho' :api_role
