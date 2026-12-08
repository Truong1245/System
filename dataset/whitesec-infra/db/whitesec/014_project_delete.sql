-- WhiteSec: ham xoa du an chay voi quyen chu bang (SECURITY DEFINER).
-- Tai khoan API giu nguyen quyen han che (khong can DELETE tren tung bang): no chi duoc goi ham nay.
-- Chay tren may Dataset bang tai khoan chu CSDL, vd:
--   sudo -u postgres psql -d whitesec -f 014_project_delete.sql   (cap quyen cho whitesec_status - tai khoan cua backend API, v2.14)
-- Go bo:  DROP FUNCTION public.whitesec_delete_project(bigint, text); DROP FUNCTION public.whitesec__purge_refs(regclass, bigint[], int);
-- Cap them tai khoan khac (vd. API dung tai khoan rieng):
--   GRANT EXECUTE ON FUNCTION public.whitesec_delete_project(bigint, text) TO <tai_khoan>;
\set ON_ERROR_STOP on

-- v2 (23/11): them ham phu don cac bang con KHONG biet truoc (vd. finding_snippets -> pipeline_runs).
-- Chi xu ly khoa ngoai 1 cot tro vao cot id cua bang cha, kieu NO ACTION/RESTRICT; de quy toi da 6 tang.
-- Chi xoa dong tro vao dung cac id cua du an dang xoa -> khong dung toi du lieu du an khac.
CREATE OR REPLACE FUNCTION public.whitesec__purge_refs(p_tab regclass, p_ids bigint[], p_depth int DEFAULT 0)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $fn$
DECLARE r record; v_child bigint[]; n bigint := 0; k bigint;
BEGIN
  IF p_ids IS NULL OR cardinality(p_ids) = 0 THEN RETURN 0; END IF;
  IF p_depth > 6 THEN RAISE EXCEPTION 'Chuoi tham chieu qua sau tai bang %', p_tab; END IF;
  FOR r IN
    SELECT con.conrelid::regclass AS child, a.attname AS col
      FROM pg_constraint con
      JOIN pg_attribute a  ON a.attrelid = con.conrelid  AND a.attnum  = con.conkey[1]
      JOIN pg_attribute pa ON pa.attrelid = con.confrelid AND pa.attnum = con.confkey[1] AND pa.attname = 'id'
     WHERE con.contype = 'f' AND con.confrelid = p_tab AND cardinality(con.conkey) = 1
       AND con.confdeltype IN ('a', 'r') AND con.conrelid <> p_tab
  LOOP
    IF EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = r.child AND attname = 'id' AND NOT attisdropped) THEN
      EXECUTE format('SELECT coalesce(array_agg(id::bigint), ''{}'') FROM %s WHERE %I = ANY ($1)', r.child, r.col)
        INTO v_child USING p_ids;
      n := n + public.whitesec__purge_refs(r.child, v_child, p_depth + 1);
    END IF;
    EXECUTE format('DELETE FROM %s WHERE %I = ANY ($1)', r.child, r.col) USING p_ids;
    GET DIAGNOSTICS k = ROW_COUNT; n := n + k;
  END LOOP;
  RETURN n;
END
$fn$;
REVOKE ALL ON FUNCTION public.whitesec__purge_refs(regclass, bigint[], int) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.whitesec_delete_project(p_id bigint, p_confirm text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $fn$
DECLARE
  v_name text; v_active int;
  v_jobs bigint[]; v_runs bigint[]; v_versions bigint[]; v_tools bigint[]; v_uploads bigint[]; v_find bigint[];
  n_find bigint := 0; n_rev bigint := 0; n_up bigint := 0; n_other bigint := 0;
BEGIN
  SELECT name INTO v_name FROM projects WHERE id = p_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Khong tim thay du an' USING ERRCODE = 'P0002'; END IF;
  IF p_confirm IS DISTINCT FROM v_name THEN
    RAISE EXCEPTION 'Ten xac nhan khong trung ten du an' USING ERRCODE = '22023';
  END IF;
  SELECT count(*) INTO v_active FROM worker_jobs WHERE project_id = p_id AND status IN ('queued', 'running');
  IF v_active > 0 THEN
    RAISE EXCEPTION 'Du an con % job dang chay hoac dang cho. Doi job xong roi xoa.', v_active USING ERRCODE = '55006';
  END IF;

  SELECT coalesce(array_agg(id::bigint), '{}') INTO v_jobs FROM worker_jobs WHERE project_id = p_id;
  SELECT coalesce(array_agg(DISTINCT pipeline_run_id::bigint), '{}') INTO v_runs
    FROM worker_jobs WHERE project_id = p_id AND pipeline_run_id IS NOT NULL;
  IF EXISTS (SELECT 1 FROM information_schema.columns
             WHERE table_schema = 'public' AND table_name = 'pipeline_runs' AND column_name = 'project_id') THEN
    EXECUTE 'SELECT coalesce(array_agg(DISTINCT x), ''{}'') FROM (SELECT unnest($1) AS x UNION SELECT id::bigint FROM pipeline_runs WHERE project_id = $2) s'
      INTO v_runs USING v_runs, p_id;
  END IF;
  SELECT coalesce(array_agg(id::bigint), '{}') INTO v_versions FROM project_versions WHERE project_id = p_id;
  SELECT coalesce(array_agg(id::bigint), '{}') INTO v_tools FROM tool_runs WHERE pipeline_run_id = ANY (v_runs);
  -- goi ma nguon dung chung voi du an khac thi giu lai
  SELECT coalesce(array_agg(DISTINCT j.upload_id::bigint), '{}') INTO v_uploads FROM worker_jobs j
   WHERE j.project_id = p_id AND j.upload_id IS NOT NULL
     AND NOT EXISTS (SELECT 1 FROM worker_jobs o WHERE o.upload_id = j.upload_id AND o.project_id <> p_id);

  SELECT coalesce(array_agg(id::bigint), '{}') INTO v_find FROM findings WHERE tool_run_id = ANY (v_tools);
  n_other := n_other + public.whitesec__purge_refs('public.findings', v_find);
  DELETE FROM findings WHERE id = ANY (v_find); GET DIAGNOSTICS n_find = ROW_COUNT;
  n_other := n_other + public.whitesec__purge_refs('public.tool_runs', v_tools);
  DELETE FROM tool_runs WHERE id = ANY (v_tools);
  IF to_regclass('public.scan_reviews') IS NOT NULL THEN
    EXECUTE 'DELETE FROM scan_reviews WHERE (target_type = ''version'' AND target_id = ANY ($1)) '
            'OR (target_type = ''pipeline_run'' AND target_id = ANY ($2))' USING v_versions, v_runs;
    GET DIAGNOSTICS n_rev = ROW_COUNT;
  END IF;
  UPDATE worker_jobs SET pipeline_run_id = NULL WHERE project_id = p_id AND pipeline_run_id IS NOT NULL;
  n_other := n_other + public.whitesec__purge_refs('public.pipeline_runs', v_runs);
  DELETE FROM pipeline_runs WHERE id = ANY (v_runs);
  n_other := n_other + public.whitesec__purge_refs('public.project_versions', v_versions);
  DELETE FROM project_versions WHERE project_id = p_id;
  n_other := n_other + public.whitesec__purge_refs('public.worker_jobs', v_jobs);
  DELETE FROM worker_jobs WHERE project_id = p_id;
  BEGIN   -- goi ma nguon con bang khac tro toi -> giu lai, khong lam hong ca lenh xoa
    DELETE FROM source_uploads s WHERE s.id = ANY (v_uploads)
       AND NOT EXISTS (SELECT 1 FROM worker_jobs j WHERE j.upload_id = s.id);
    GET DIAGNOSTICS n_up = ROW_COUNT;
  EXCEPTION WHEN foreign_key_violation THEN n_up := 0;
  END;
  n_other := n_other + public.whitesec__purge_refs('public.projects', ARRAY[p_id]);
  DELETE FROM projects WHERE id = p_id;

  RETURN jsonb_build_object('versions', cardinality(v_versions), 'jobs', cardinality(v_jobs),
    'pipeline_runs', cardinality(v_runs), 'tool_runs', cardinality(v_tools), 'findings', n_find,
    'reviews', n_rev, 'uploads', n_up, 'other', n_other, 'active_jobs', 0);
END
$fn$;

REVOKE ALL ON FUNCTION public.whitesec_delete_project(bigint, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.whitesec_delete_project(bigint, text) TO whitesec_status;
SELECT 'Da tao ham whitesec_delete_project, cap quyen goi cho ' || 'whitesec_status' AS ket_qua;
