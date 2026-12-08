-- 005 (v2.6.1): nang gioi han file ZIP tai len tu 50 MB len 500 MB.
-- Bo moi rang buoc CHECK cu co gioi han 52428800 (ten tu dat cua PostgreSQL), them rang buoc moi 524288000.
BEGIN;
SET LOCAL lock_timeout = '5s';
DO $$
DECLARE c record;
BEGIN
  FOR c IN SELECT conname FROM pg_constraint
           WHERE conrelid = 'public.source_uploads'::regclass AND contype = 'c'
             AND pg_get_constraintdef(oid) LIKE '%52428800%'
  LOOP
    EXECUTE format('ALTER TABLE public.source_uploads DROP CONSTRAINT %I', c.conname);
  END LOOP;
END $$;
ALTER TABLE public.source_uploads ADD CONSTRAINT source_uploads_size_500mb
  CHECK (size_bytes > 0 AND size_bytes <= 524288000);
INSERT INTO public.schema_migrations (version) VALUES ('005_upload_500mb');
COMMIT;
