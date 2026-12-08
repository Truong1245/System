-- 002: Status & Results API chi doc ket qua tu PostgreSQL -> log chi duoc GHI, khong ai (ngoai quan tri) doc.
BEGIN;
SET LOCAL lock_timeout = '5s';
REVOKE SELECT ON public.events FROM whitesec_app;
INSERT INTO public.schema_migrations (version) VALUES ('002_write_only');
COMMIT;
