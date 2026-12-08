-- 010 (de xuat "khong luu ma nguon" - buoc 1): chuan bi database, KHONG doi cach he thong dang chay.
--   (1) finding_snippets: doan code cua cac ham / vung bi gan co, worker cat luc quet va ghi CUNG transaction
--       voi findings (buoc Persist). Dashboard doc o day thay cho ZIP (khung "Doan ma", "Xem ca ham", xuat bao cao).
--       Moi doan gan voi 1 lan quet (pipeline_runs) + file + dong bat dau-ket thuc; nhieu finding chung 1 ham -> 1 dong.
--   (2) source_uploads.content duoc de trong: ZIP khong con bat buoc luu trong database (gui thang Server -> Pipeline).
--       Them content_purged_at de ghi lai luc noi dung ZIP bi xoa (buoc 4, lam sau, co hoi truoc).
--   Khong xoa / khong sua du lieu nao dang co. Worker v2.9 va API hien tai chay y nhu cu sau migration nay.
BEGIN;
SET LOCAL lock_timeout = '5s';

CREATE TABLE public.finding_snippets (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  run_id bigint NOT NULL REFERENCES public.pipeline_runs(id),
  file_path text NOT NULL CHECK (length(file_path) BETWEEN 1 AND 1000),
  line_start integer NOT NULL CHECK (line_start >= 1),
  line_end integer NOT NULL CHECK (line_end >= line_start),
  kind text NOT NULL CHECK (kind IN ('function', 'window')),   -- ca ham | +-N dong quanh dong loi
  unit_name text CHECK (unit_name IS NULL OR length(unit_name) <= 500),
  code text NOT NULL CHECK (octet_length(code) <= 65536),        -- toi da 64 KB moi doan
  code_sha256 char(64) NOT NULL CHECK (code_sha256 ~ '^[0-9a-f]{64}$'),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (run_id, file_path, line_start, line_end));
CREATE INDEX finding_snippets_lookup ON public.finding_snippets (run_id, file_path, line_start);

REVOKE ALL ON public.finding_snippets FROM PUBLIC;
GRANT INSERT ON public.finding_snippets TO whitesec_worker;      -- worker chi ghi (Persist)
GRANT SELECT ON public.finding_snippets TO whitesec_app;         -- API doc (source_view.py)
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'whitesec_ci') THEN   -- aiws-explain (neu nhom cho doc)
    GRANT SELECT ON public.finding_snippets TO whitesec_ci;
  END IF;
END $$;

ALTER TABLE public.source_uploads ALTER COLUMN content DROP NOT NULL;
ALTER TABLE public.source_uploads ADD COLUMN content_purged_at timestamptz;
COMMENT ON COLUMN public.source_uploads.content IS
  'NULL = khong luu ma nguon (ZIP gui thang Server -> Pipeline) hoac da xoa sau khi quet (xem content_purged_at)';

INSERT INTO public.schema_migrations (version) VALUES ('010_finding_snippets');
COMMIT;
