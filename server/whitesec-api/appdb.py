"""28/11k: TU CAP CO SO DU LIEU cho du an dua len GitLab CI (PostgreSQL rieng cho app, KHONG dung CSDL WhiteSec .202).

Khi "Dua du an len / Cap nhat ma len GitLab CI", neu ma dung PostgreSQL (Prisma, pg, Sequelize, TypeORM, Knex, Drizzle,
psycopg, SQLAlchemy, Django, Spring JDBC... hoac .env.example co DATABASE_URL / POSTGRES_* / DB_*), Dashboard:
  1. tao 2 CSDL + 2 tai khoan rieng tren may chu CSDL app (container whitesec-appdb tren Pipeline):
       app_<slug>_staging / app_<slug>_production  (moi tai khoan chi CONNECT duoc CSDL cua no)
  2. ghi chuoi ket noi vao bien kieu File AIWS_APP_ENV_STAGING / AIWS_APP_ENV_PRODUCTION cua project tren GitLab
     (GIU NGUYEN cac khoa khac nguoi dung da dien; chi them / thay DATABASE_URL, DIRECT_URL, POSTGRES_*, DB_*... ma app can)
  3. deploy.sh (sinh lai) tu chay `prisma migrate deploy` (co thu muc migrations) hoac `prisma db push` truoc khi chay app.
Chay lai duoc: tai khoan da co + bien GitLab da tro dung CSDL -> giu nguyen (rotate=true de doi mat khau).
Cau hinh (file env cua whitesec-api):  WHITESEC_APPDB_ADMIN_DSN=postgresql://whitesec_provision:<mk>@192.168.12.201:55432/postgres
                                         WHITESEC_APPDB_HOST / WHITESEC_APPDB_PORT (mac dinh lay tu DSN) - dia chi app container dung.
Khong co WHITESEC_APPDB_ADMIN_DSN -> bo qua (chi bao 'chua cai may chu CSDL app')."""
import json
import os
import re
import secrets
import urllib.parse

ENV = os.environ.get
VERSION = "appdb-2"   # 28/11m: buoc Prisma cai openssl truoc (node:20-alpine khong co -> Prisma doan nham linux-musl/openssl 1.1)
MARK_HOST = "# whitesec-appdb"          # dong danh dau trong file bien (de nhan ra cau hinh do Dashboard cap)
DB_DEPS_NODE = {"pg", "postgres", "@prisma/client", "prisma", "sequelize", "typeorm", "knex", "drizzle-orm", "@vercel/postgres",
                "pg-promise", "slonik", "@neondatabase/serverless", "kysely", "mikro-orm", "@mikro-orm/postgresql"}
DB_DEPS_PY = ("psycopg", "psycopg2", "psycopg2-binary", "asyncpg", "sqlalchemy", "django", "sqlmodel", "tortoise-orm", "peewee")
DB_KEY_RE = re.compile(r"^(DATABASE_URL|DIRECT_URL|DATABASE_URL_\w+|\w+_DATABASE_URL|POSTGRES(_\w+)?|PG(HOST|PORT|USER|PASSWORD|DATABASE)|"
                       r"DB_(HOST|PORT|USER|USERNAME|PASSWORD|NAME|DATABASE|URL)|SPRING_DATASOURCE_(URL|USERNAME|PASSWORD))$")
MYSQL_HINT = re.compile(r"mysql|mariadb", re.I)


# ---------------------------------------------------------------- nhan dien
def _txt(files, name):
    b = files.get(name)
    return b.decode("utf-8", "replace") if isinstance(b, (bytes, bytearray)) else (b or "")


def _json(files, name):
    try:
        return json.loads(_txt(files, name) or "{}")
    except ValueError:
        return {}


def detect(files, det):
    """-> {can: bool, loai: 'postgresql'|'mysql'|None, ly_do: [...], khoa: [...khoa CSDL app can], prisma: {...}|None}"""
    app_dir = (det or {}).get("app_dir") or ""
    keys = list((det or {}).get("env_keys") or [])
    why, loai = [], None
    db_keys = [k for k in keys if DB_KEY_RE.match(k)]
    if db_keys:
        why.append("biến " + ", ".join(db_keys[:4]))
    deps = {}
    for d in dict.fromkeys(["", app_dir]):
        pkg = _json(files, f"{d}/package.json" if d else "package.json")
        deps.update(pkg.get("dependencies") or {}); deps.update(pkg.get("devDependencies") or {})
    hit = sorted(DB_DEPS_NODE & set(deps))
    if hit:
        why.append("thư viện " + ", ".join(hit[:4]))
    pyreq = " ".join(_txt(files, f"{d}/{n}" if d else n).lower() for d in dict.fromkeys(["", app_dir])
                     for n in ("requirements.txt", "pyproject.toml", "Pipfile"))
    pyhit = [p for p in DB_DEPS_PY if re.search(rf"(^|[\s\"'\[]){re.escape(p)}([\s=<>~!\[\"';,]|$)", pyreq)]
    if pyhit:
        why.append("Python " + ", ".join(pyhit[:3]))
    prisma = _prisma(files, app_dir, deps)
    provider = (prisma or {}).get("provider") or ""
    blob = " ".join([provider, " ".join(deps), pyreq, " ".join(_txt(files, k)[:4000] for k in files if k.endswith((".env.example", "application.properties", "application.yml")))])
    if provider == "postgresql" or "pg" in deps or "postgres" in deps or re.search(r"postgres|psycopg|asyncpg", blob, re.I):
        loai = "postgresql"
    elif MYSQL_HINT.search(blob):
        loai = "mysql"
    elif why and not (MYSQL_HINT.search(blob)):
        loai = "postgresql"           # ORM chung (sequelize / typeorm / django) khong ghi ro -> mac dinh PostgreSQL
    can = bool(why) and loai == "postgresql"
    khoa = db_keys or ["DATABASE_URL"]
    if prisma and prisma.get("direct_url") and "DIRECT_URL" not in khoa:
        khoa.append("DIRECT_URL")
    return {"can": can, "loai": loai if why else None, "ly_do": why, "khoa": khoa, "prisma": prisma}


def _prisma(files, app_dir, deps):
    cands = [k for k in files if k.endswith("prisma/schema.prisma") and "node_modules/" not in k]
    if not cands:
        return None
    cands.sort(key=lambda k: (not k.startswith(f"{app_dir}/") if app_dir else False, len(k)))
    sch = cands[0]
    text = _txt(files, sch)
    m = re.search(r"datasource\s+\w+\s*\{(.*?)\}", text, re.S)
    ds = m.group(1) if m else ""
    prov = (re.search(r'provider\s*=\s*"([^"]+)"', ds) or [None, None])[1]
    mig = sch.rsplit("/", 1)[0] + "/migrations/"
    ver = str(deps.get("prisma") or deps.get("@prisma/client") or "5").lstrip("^~>=v ").split(" ")[0] or "5"
    if not re.fullmatch(r"[0-9][0-9A-Za-z.\-]*", ver):
        ver = "5"
    return {"schema": sch, "provider": prov, "migrations": any(k.startswith(mig) for k in files),
            "direct_url": "directUrl" in ds, "version": ver}


def prisma_block(det):
    """Doan shell chen vao deploy.sh (truoc khi chay container): tao / cap nhat bang bang Prisma."""
    p = ((det or {}).get("csdl") or {}).get("prisma")
    if not p or (p.get("provider") or "postgresql") != "postgresql":
        return ""
    cmd = "migrate deploy" if p["migrations"] else "db push --skip-generate"
    return (
        "# 28/11k: Prisma - tao / cap nhat bang tren CSDL cua moi truong nay truoc khi chay app (dat AIWS_PRISMA_MIGRATE=off de bo qua)\n"
        f"PRISMA_SCHEMA=\"{p['schema']}\"; PRISMA_VER=\"{p['version']}\"; PRISMA_CMD=\"{cmd}\"\n"
        "if [ \"${AIWS_PRISMA_MIGRATE:-auto}\" != off ] && [ ${#ENV_ARGS[@]} -gt 0 ] && grep -q '^DATABASE_URL=' \"${ENV_ARGS[1]}\"; then\n"
        "  echo \"Prisma $PRISMA_CMD ($PRISMA_SCHEMA, prisma@$PRISMA_VER) cho $ENV\"\n"
        "  docker run --rm \"${ENV_ARGS[@]}\" -v \"$PWD:/w:ro\" -w /w -e npm_config_cache=/tmp/.npm node:20-alpine \\\n"
        "    sh -c \"apk add --no-cache openssl >/dev/null && npx --yes prisma@$PRISMA_VER $PRISMA_CMD --schema $PRISMA_SCHEMA\" \\\n"
        "    || { echo \"Prisma $PRISMA_CMD loi -> dung (sua schema / migration, hoac dat bien AIWS_PRISMA_MIGRATE=off)\"; exit 1; }\n"
        "fi\n")


# ---------------------------------------------------------------- tao CSDL + tai khoan
def _qi(name):
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", name):
        raise ValueError(f"ten khong hop le: {name}")
    return '"' + name + '"'


def _ql(s):
    return "'" + str(s).replace("'", "''") + "'"


def names(project_path):
    s = re.sub(r"[^a-z0-9]+", "_", project_path.rsplit("/", 1)[-1].lower()).strip("_")[:40] or "app"
    return {env: f"app_{s}_{env}" for env in ("staging", "production")}


def target():
    dsn = ENV("WHITESEC_APPDB_ADMIN_DSN", "")
    if not dsn:
        return None
    u = urllib.parse.urlsplit(dsn)
    return {"dsn": dsn, "host": ENV("WHITESEC_APPDB_HOST") or u.hostname, "port": int(ENV("WHITESEC_APPDB_PORT") or u.port or 5432)}


def _connect(dsn):
    import psycopg  # noqa: PLC0415
    return psycopg.connect(dsn, autocommit=True, connect_timeout=8)


def ensure_db(conn, name, rotate=False):
    """Tai khoan + CSDL cung ten. -> (password|None, da_co). password None = giu mat khau cu (da co, khong rotate)."""
    exists = conn.execute(f"SELECT 1 FROM pg_roles WHERE rolname = {_ql(name)}").fetchone() is not None
    pw = None
    if not exists:
        pw = secrets.token_urlsafe(24)
        conn.execute(f"CREATE ROLE {_qi(name)} LOGIN PASSWORD {_ql(pw)} CONNECTION LIMIT 40")
    elif rotate:
        pw = secrets.token_urlsafe(24)
        conn.execute(f"ALTER ROLE {_qi(name)} PASSWORD {_ql(pw)}")
    if conn.execute(f"SELECT 1 FROM pg_database WHERE datname = {_ql(name)}").fetchone() is None:
        conn.execute(f"CREATE DATABASE {_qi(name)} OWNER {_qi(name)}")
    conn.execute(f"REVOKE ALL ON DATABASE {_qi(name)} FROM PUBLIC")
    conn.execute(f"GRANT CONNECT, TEMPORARY ON DATABASE {_qi(name)} TO {_qi(name)}")
    return pw, exists


def env_lines(khoa, user, pw, host, port, db):
    url = f"postgresql://{user}:{urllib.parse.quote(pw, safe='')}@{host}:{port}/{db}"
    jdbc = f"jdbc:postgresql://{host}:{port}/{db}"
    val = {"DATABASE_URL": url, "DIRECT_URL": url, "POSTGRES_URL": url, "POSTGRES_PRISMA_URL": url, "POSTGRES_URL_NON_POOLING": url,
           "POSTGRES_HOST": host, "POSTGRES_PORT": str(port), "POSTGRES_USER": user, "POSTGRES_PASSWORD": pw, "POSTGRES_DB": db,
           "POSTGRES_DATABASE": db, "PGHOST": host, "PGPORT": str(port), "PGUSER": user, "PGPASSWORD": pw, "PGDATABASE": db,
           "DB_HOST": host, "DB_PORT": str(port), "DB_USER": user, "DB_USERNAME": user, "DB_PASSWORD": pw, "DB_NAME": db,
           "DB_DATABASE": db, "DB_URL": url, "SPRING_DATASOURCE_URL": jdbc, "SPRING_DATASOURCE_USERNAME": user,
           "SPRING_DATASOURCE_PASSWORD": pw}
    out = {}
    for k in khoa:
        if k in val:
            out[k] = val[k]
        elif k.endswith("DATABASE_URL") or k.startswith("DATABASE_URL"):
            out[k] = url
    out.setdefault("DATABASE_URL", url)
    return out


def merge_env(text, kv, note):
    """Thay / them dong KHOA=... trong file bien, giu nguyen dong khac. Dong cu cua khoa bi thay duoc bo."""
    lines, seen = [], set()
    for line in (text or "").splitlines():
        m = re.match(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=", line)
        if m and m.group(1) in kv:
            if m.group(1) not in seen:
                lines.append(f"{m.group(1)}={kv[m.group(1)]}"); seen.add(m.group(1))
            continue
        lines.append(line)
    add = [f"{k}={v}" for k, v in kv.items() if k not in seen]
    if add:
        if lines and lines[-1].strip():
            lines.append("")
        lines += [f"{MARK_HOST} {note}"] + add
    return "\n".join(lines).rstrip("\n") + "\n"


def _has_ours(text, host, port, user):
    return f"@{host}:{port}/" in (text or "") and f"//{user}:" in (text or "")


def _gl_var(gl, GitlabError, pid, key):
    try:
        return gl("GET", f"/projects/{pid}/variables/{key}?filter%5Benvironment_scope%5D=%2A")
    except GitlabError as e:
        if e.status == 404:
            return None
        raise


def provision(project_path, pid, csdl, gl, GitlabError, rotate=False, connect=None):
    """-> {ok, may_chu, moi_truong: {staging: {...}, production: {...}}, khoa, ghi_chu}"""
    t = target()
    if not t:
        return {"ok": False, "bo_qua": True, "loi": "Chưa cài máy chủ CSDL app (WHITESEC_APPDB_ADMIN_DSN chưa có trong file env của whitesec-api)."}
    nm, khoa = names(project_path), list((csdl or {}).get("khoa") or ["DATABASE_URL"])
    out = {"ok": True, "may_chu": f"{t['host']}:{t['port']}", "khoa": khoa, "moi_truong": {}, "version": VERSION}
    conn = (connect or _connect)(t["dsn"])
    try:
        for env, db in nm.items():
            key = f"AIWS_APP_ENV_{env.upper()}"
            cur = _gl_var(gl, GitlabError, pid, key)
            cur_text = (cur or {}).get("value") or ""
            keep = (not rotate) and _has_ours(cur_text, t["host"], t["port"], db)
            pw, existed = ensure_db(conn, db, rotate=rotate or not keep)
            r = {"csdl": db, "tai_khoan": db, "bien": key, "tao_moi": not existed}
            if keep and all(re.search(rf"(?m)^\s*(?:export\s+)?{k}=", cur_text) for k in khoa):
                r["trang_thai"] = "giu_nguyen"
            else:
                if pw is None:       # tai khoan co san nhung bien GitLab thieu khoa -> phai dat mat khau moi de ghi
                    pw, _ = ensure_db(conn, db, rotate=True)
                kv = env_lines(khoa, db, pw, t["host"], t["port"], db)
                text = merge_env(cur_text, kv, f"CSDL {db} do Dashboard cap ({VERSION}) - sua khoa khac tuy y, giu cac dong duoi")
                body = {"value": text, "variable_type": "file", "protected": env == "production", "masked": False, "raw": True,
                        "environment_scope": "*"}
                if cur:
                    gl("PUT", f"/projects/{pid}/variables/{key}?filter%5Benvironment_scope%5D=%2A", body)
                else:
                    gl("POST", f"/projects/{pid}/variables", {"key": key, **body})
                r["trang_thai"] = "da_ghi" if not cur else "da_cap_nhat"
                r["khoa_ghi"] = sorted(kv)
            out["moi_truong"][env] = r
    finally:
        try:
            conn.close()
        except Exception:  # noqa: BLE001
            pass
    if (csdl or {}).get("prisma"):
        p = csdl["prisma"]
        out["ghi_chu"] = (f"Prisma ({p['schema']}): deploy.sh chạy `prisma {'migrate deploy' if p['migrations'] else 'db push'}` trước khi chạy app"
                          " (chỉ với deploy.sh sinh từ bản 28/11k - repo cũ: bấm Cập nhật mã + Sinh lại).")
    return out


def check(connect=None):
    t = target()
    if not t:
        return {"version": VERSION, "cai_dat": False, "loi": "WHITESEC_APPDB_ADMIN_DSN chưa có"}
    try:
        conn = (connect or _connect)(t["dsn"])
        try:
            row = conn.execute("SELECT current_user AS u, version() AS v, (SELECT rolcreatedb AND rolcreaterole FROM pg_roles WHERE rolname = current_user) AS q, "
                               "current_setting('createrole_self_grant', true) AS g").fetchone()
            n = conn.execute("SELECT count(*) AS n FROM pg_database WHERE datname LIKE 'app\\_%'").fetchone()
        finally:
            conn.close()
        r = dict(row) if not isinstance(row, (tuple, list)) else dict(zip(("u", "v", "q", "g"), row))
        nn = n["n"] if isinstance(n, dict) else n[0]
        return {"version": VERSION, "cai_dat": True, "may_chu": f"{t['host']}:{t['port']}", "tai_khoan": r["u"], "postgres": str(r["v"]).split(",")[0],
                "quyen_tao": bool(r["q"]), "createrole_self_grant": r["g"], "so_csdl_app": nn,
                "ok": bool(r["q"]) and "set" in str(r["g"] or "")}
    except Exception as e:  # noqa: BLE001
        return {"version": VERSION, "cai_dat": True, "ok": False, "may_chu": f"{t['host']}:{t['port']}", "loi": f"{type(e).__name__}: {e}"[:300]}
