-- WhiteSec v2 - Centralized Log Storage: database rieng "whitesec_logs" tren Dataset (192.168.12.202).
--   Application & audit logs : API + Orchestrator (Server)     -> source 'server'
--   Worker & scan logs       : Job Receiver / worker (Pipeline)   -> source 'pipeline'
--   Processing logs          : Normalize & Merge (Pipeline)       -> source 'pipeline', category 'processing'
-- Log chi duoc THEM (khong sua, khong xoa) - worker khong doc duoc log.
BEGIN;
SET LOCAL lock_timeout = '5s';
CREATE TABLE IF NOT EXISTS public.schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now());

CREATE TABLE public.events (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  source text NOT NULL CHECK (source IN ('server','pipeline','dataset')),
  category text NOT NULL DEFAULT 'application'
    CHECK (category IN ('application','audit','worker','scan','processing','model')),
  level text NOT NULL CHECK (level IN ('DEBUG','INFO','WARNING','ERROR')),
  host text,
  job_id bigint,
  message text NOT NULL CHECK (length(message) <= 4000),
  context jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX events_created ON public.events (created_at DESC);
CREATE INDEX events_job ON public.events (job_id) WHERE job_id IS NOT NULL;

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE whitesec_logs TO whitesec_app, whitesec_worker;
GRANT USAGE ON SCHEMA public TO whitesec_app, whitesec_worker;
GRANT SELECT, INSERT ON public.events TO whitesec_app;
GRANT SELECT ON public.schema_migrations TO whitesec_app;
GRANT INSERT ON public.events TO whitesec_worker;

INSERT INTO public.schema_migrations (version) VALUES ('001_init');
COMMIT;
