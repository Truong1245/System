-- logs/003 (Backend API khong ghi database whitesec - v2.14): Backend API va Status API dung role whitesec_status.
-- Backend van GHI LOG (dung so do: Backend API -> Centralized Log Storage) -> cho whitesec_status CHI INSERT vao events,
-- giong het quyen log cua whitesec_app (khong doc, khong sua, khong xoa log). Chay lai an toan.
BEGIN;
DO $$
DECLARE s text;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'whitesec_status') THEN
    RAISE EXCEPTION 'Chua co role whitesec_status (migration whitesec/012)';
  END IF;
  EXECUTE 'GRANT CONNECT ON DATABASE whitesec_logs TO whitesec_status';
  GRANT USAGE ON SCHEMA public TO whitesec_status;
  GRANT INSERT ON public.events TO whitesec_status;
  FOR s IN SELECT sequencename FROM pg_sequences       -- chi chuoi so (sequence), khong lan bang TOAST
           WHERE schemaname = 'public'
             AND has_sequence_privilege('whitesec_app', format('public.%I', sequencename), 'USAGE') LOOP
    EXECUTE format('GRANT USAGE ON SEQUENCE public.%I TO whitesec_status', s);
  END LOOP;
END $$;
INSERT INTO public.schema_migrations (version) VALUES ('003_status_log_insert') ON CONFLICT DO NOTHING;
COMMIT;
