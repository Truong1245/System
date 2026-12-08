"""29/11s: KIEM TRA "SAN SANG TRIEN KHAI" khi dua / cap nhat du an len GitLab CI (bai hoc NodeGoat2).

Truoc day Dockerfile co san + EXPOSE la "Da xac nhan" ngay, nen 3 loi chi lo ra o job deploy-staging:
  1. Dockerfile thieu CMD / ENTRYPOINT -> image chi co lenh mac dinh cua image goc (vd `node`), container thoat ngay, log trong.
  2. Dockerfile COPY file khong co trong ma (vd package*.json nam o thu muc con) -> build loi ENOENT.
  3. App can MongoDB (Dashboard chi tu cap PostgreSQL) -> app treo cho CSDL, khong mo cong.
Module nay (thuan Python, khong goi mang):
  kiem_dockerfile(text, files)  -> {cmd, base_can_cmd, expose, copy_thieu[], loi[], canh_bao[]}
  hau_kiem(files, det, detect0) -> sua det: va CMD ('va') / sinh lai Dockerfile ('sinh') / ha xac nhan; det['san_sang'] = danh sach muc
  mongo(files, det)             -> {can, ly_do[], khoa[]} - deploy.sh tu cap MongoDB tren may Pipeline (mang Docker aiws-net)
  seed_cmd(files, det)          -> lenh nap du lieu mau chay thang bang node (hoac None)
  deploy_sh_v2(sh, det)         -> bien doi deploy.sh do onboard sinh: kiem lenh chay cua image, MongoDB, chan doan khi app khong len, seed
"""
import fnmatch
import json
import re

VERSION = "san-sang-6"   # 30/11: + production ke thua khoa cau hinh tu staging, bao thieu som; bien dia chi nghe trong image; truoc: "san-sang-5"   # 29/11z: + tu do duong dan kiem tra song, chan doan chot xac nhan cua app, du lieu mau = db:setup / migrate + seed; truoc: "san-sang-4"   # 29/11y: + app nghe 0.0.0.0 (HOST...) trong container; truoc: "san-sang-3"   # 29/11x: + tu sinh bi mat cua app (JWT_SECRET, SESSION_SECRET...) neu chua khai bao; truoc: "san-sang-2"   # 29/11t: + Dockerfile.aiws du phong, npm truoc package.json, MySQL / Redis, mo cong tu dong, seed day du
MARK = "# 29/11s"

# Image goc chi co lenh "REPL / shell" mac dinh -> stage cuoi PHAI co CMD / ENTRYPOINT rieng
RUNTIME_BASE = re.compile(
    r"^(?:[\w.-]+(?::\d+)?/)?(?:library/)?(node|python|pypy|ruby|golang|go|openjdk|eclipse-temurin|amazoncorretto|ibm-semeru-runtimes|"
    r"alpine|debian|ubuntu|busybox|centos|fedora|rockylinux|almalinux|bash|denoland/deno|oven/bun|dotnet/sdk|dotnet/runtime|dotnet/aspnet|"
    r"php(?![^\s]*(apache|fpm)))(?::|@|$)", re.I)
MONGO_DEPS_NODE = {"mongoose", "mongodb", "mongojs", "monk", "@typegoose/typegoose", "connect-mongo", "mongodb-memory-server"}
MONGO_DEPS_PY = ("pymongo", "motor", "mongoengine", "djongo", "beanie")
CODE_EXT = (".js", ".cjs", ".mjs", ".ts", ".py", ".json", ".yml", ".yaml", ".env.example", ".properties")
ENV_READ = re.compile(r"process\.env\.([A-Z][A-Z0-9_]*)|process\.env\[\s*['\"]([A-Z][A-Z0-9_]*)['\"]\s*\]|"
                      r"(?:os\.environ(?:\.get)?|os\.getenv|getenv)\s*[\(\[]\s*['\"]([A-Z][A-Z0-9_]*)['\"]|"
                      r"(?<![\w.$])env\.([A-Z][A-Z0-9_]*)\b|(?<![\w.$])env\[\s*['\"]([A-Z][A-Z0-9_]*)['\"]\s*\]|"   # 29/11y: const env = process.env; env.X
                      r"Deno\.env\.get\(\s*['\"]([A-Z][A-Z0-9_]*)['\"]|import\.meta\.env\.([A-Z][A-Z0-9_]*)")


# ---------------------------------------------------------------- doc file
def _txt(files, name):
    b = files.get(name)
    return b.decode("utf-8", "replace") if isinstance(b, (bytes, bytearray)) else (b or "")


def _json(files, name):
    try:
        return json.loads(_txt(files, name) or "{}")
    except ValueError:
        return {}


# ---------------------------------------------------------------- Dockerfile
def _lines(text):
    """Dong lenh Dockerfile (gop dong noi '\\', bo chu thich / dong trong) -> [(LENH, tham_so)]."""
    out, buf = [], ""
    for raw in (text or "").splitlines():
        s = raw.rstrip()
        if s.lstrip().startswith("#") or (not s.strip() and not buf):
            continue
        if s.endswith("\\"):
            buf += s[:-1] + " "
            continue
        buf += s
        m = re.match(r"\s*([A-Za-z]+)\s*(.*)", buf, re.S)
        if m:
            out.append((m.group(1).upper(), m.group(2).strip()))
        buf = ""
    if buf.strip():
        m = re.match(r"\s*([A-Za-z]+)\s*(.*)", buf, re.S)
        if m:
            out.append((m.group(1).upper(), m.group(2).strip()))
    return out


def _args(s):
    s = s.strip()
    if s.startswith("["):
        try:
            v = json.loads(s)
            if isinstance(v, list):
                return [str(x) for x in v]
        except ValueError:
            pass
    return s.split()


def _exists(files, src, prefixes=None):
    """src (COPY / ADD) co trong ngu canh build (thu muc goc repo) khong. Glob: '*' khong qua '/'."""
    src = src.strip().strip('"\'')
    while src.startswith("./"):
        src = src[2:]
    src = src.strip("/")
    if src in ("", "."):
        return True
    keys = files.keys()
    if prefixes is None:
        prefixes = set()
        for k in keys:
            p = k.split("/")
            for i in range(1, len(p)):
                prefixes.add("/".join(p[:i]))
    if any(c in src for c in "*?["):
        rx = re.compile(fnmatch.translate(src).replace(".*", "[^/]*"))
        return any(rx.match(k) for k in keys) or any(rx.match(d) for d in prefixes)
    return src in files or src in prefixes


def kiem_dockerfile(text, files):
    """-> {cmd: bool, base_can_cmd: bool, base: str, expose: int|None, copy_thieu: [...], loi: [...], canh_bao: [...]}"""
    ins = _lines(text)
    stages, cur = [], None
    for op, a in ins:
        if op == "FROM":
            parts = [p for p in a.split() if not p.startswith("--")]
            base = parts[0] if parts else ""
            alias = parts[2].lower() if len(parts) >= 3 and parts[1].lower() == "as" else None
            inh = next((x for x in stages if x["alias"] and x["alias"] == base.lower()), None)
            cur = {"base": base, "alias": alias, "cmd": False, "expose": None, "copies": [], "pkg": bool(inh and inh["pkg"]), "npm_truoc": False}
            stages.append(cur)
        elif cur is None:
            continue
        elif op in ("CMD", "ENTRYPOINT"):
            cur["cmd"] = True
        elif op == "EXPOSE" and cur["expose"] is None:
            m = re.search(r"(\d{2,5})", a)
            cur["expose"] = int(m.group(1)) if m else None
        elif op in ("COPY", "ADD"):
            ar = [x for x in _args(a) if not x.startswith("--")]
            if re.search(r"--from[= ]", a):
                cur["pkg"] = True             # chep tu stage khac (thuong la node_modules / ban build)
                continue
            if len(ar) >= 2:
                cur["copies"].append((op, ar[:-1]))
                for x in ar[:-1]:
                    x0 = x.strip().strip('"\'').lstrip("./").rstrip("/")
                    if x0 in ("", ".") or re.search(r"(^|/)package[^/]*\.json$", x0) or "$" in x0 or f"{x0}/package.json" in files:
                        cur["pkg"] = True
        elif op == "RUN" and re.search(r"\b(npm|yarn|pnpm)\s+(ci|install|i)\b", a) and not cur["pkg"] and not re.search(r"\b(npm|yarn|pnpm)\s+(i|install)\s+-g\b", a):
            cur["npm_truoc"] = True
    if not stages:
        return {"cmd": False, "base_can_cmd": False, "base": "", "expose": None, "copy_thieu": [], "loi": ["Dockerfile không có dòng FROM."], "canh_bao": []}
    by_alias = {s["alias"]: s for s in stages if s["alias"]}

    def has_cmd(s, depth=0):
        if s["cmd"]:
            return True
        b = s["base"].lower()
        return depth < 8 and b in by_alias and has_cmd(by_alias[b], depth + 1)

    def root_base(s, depth=0):
        b = s["base"].lower()
        return root_base(by_alias[b], depth + 1) if depth < 8 and b in by_alias else s["base"]

    last = stages[-1]
    base = root_base(last)
    cmd = has_cmd(last)
    can = bool(RUNTIME_BASE.match(base or "")) and "$" not in base
    expose = next((s["expose"] for s in reversed(stages) if s["expose"]), None)
    prefixes = set()
    for k in files:
        p = k.split("/")
        for i in range(1, len(p)):
            prefixes.add("/".join(p[:i]))
    thieu = []
    for s in stages:
        for op, srcs in s["copies"]:
            for x in srcs:
                if "$" in x or re.match(r"^[a-z]+://", x, re.I):
                    continue
                if not _exists(files, x, prefixes):
                    thieu.append(x)
    thieu = list(dict.fromkeys(thieu))
    npm_truoc = any(s["npm_truoc"] for s in stages)
    loi, cb = [], []
    if not cmd and can:
        loi.append(f"Stage cuối (FROM {base}) không có CMD / ENTRYPOINT: image chỉ còn lệnh mặc định của image gốc → container thoát ngay, log trống.")
    elif not cmd:
        cb.append(f"Stage cuối không có CMD / ENTRYPOINT - dùng lệnh mặc định của image {base}.")
    if thieu:
        loi.append("COPY / ADD file không có trong mã nguồn (build sẽ lỗi): " + ", ".join(thieu[:6]) + (" …" if len(thieu) > 6 else ""))
    if npm_truoc:
        loi.append("RUN npm / yarn / pnpm install chạy khi image chưa có package.json (chưa COPY hoặc COPY sai thư mục) → build lỗi ENOENT.")
    return {"cmd": cmd, "base_can_cmd": can, "base": base, "expose": expose, "copy_thieu": thieu, "npm_truoc": npm_truoc,
            "hong": bool(thieu or npm_truoc), "loi": loi, "canh_bao": cb}


def doan_lenh_chay(files):
    """Lenh chay app (JSON exec form) tu ma o thu muc goc - cho Dockerfile co san thieu CMD. -> (list, mo_ta) | (None, None)"""
    if "package.json" in files:
        pkg = _json(files, "package.json")
        sc = pkg.get("scripts") or {}
        if sc.get("start"):
            return ["npm", "start"], f"scripts.start của package.json (`{sc['start']}`)"
        main = pkg.get("main")
        if main and main in files:
            return ["node", main], f"main của package.json ({main})"
        for f in ("server.js", "app.js", "index.js", "main.js", "bin/www"):
            if f in files:
                return ["node", f], f"file {f}"
    if "manage.py" in files:
        return None, None            # Django can gunicorn / settings - khong doan
    for f in ("main.py", "app.py", "server.py", "run.py"):
        if f in files:
            return ["python", f], f"file {f}"
    return None, None


def doan_cong(files, app_dir=""):
    """Cong app nghe (doc ma) khi Dockerfile khong EXPOSE. -> int | None"""
    pat = re.compile(r"(?:process\.env\.PORT\s*(?:\|\||\?\?)\s*['\"]?(\d{2,5}))|(?:\bport\s*[:=]\s*(?:process\.env\.PORT\s*\|\|\s*)?['\"]?(\d{4,5})\b)|"
                     r"\.listen\(\s*(\d{2,5})\b", re.I)
    seen = {}
    for k in files:
        if app_dir and not k.startswith(app_dir + "/"):
            continue
        if k.count("/") > 4 or not k.endswith((".js", ".ts", ".cjs", ".mjs")) or "node_modules/" in k or "/test" in k:
            continue
        for m in pat.finditer(_txt(files, k)[:200000]):
            n = int(next(g for g in m.groups() if g))
            if 80 <= n <= 65535 and n not in (27017, 5432, 3306, 6379):
                seen[n] = seen.get(n, 0) + 1
    return max(seen, key=seen.get) if seen else None


# ---------------------------------------------------------------- CSDL MongoDB
def _deps(files, app_dir):
    d = {}
    for x in dict.fromkeys(["", app_dir or ""]):
        pkg = _json(files, f"{x}/package.json" if x else "package.json")
        d.update(pkg.get("dependencies") or {}); d.update(pkg.get("devDependencies") or {})
    return d


def _env_reads(files, app_dir=""):
    out = []
    for k in files:
        if k.count("/") > 5 or "node_modules/" in k or not k.endswith(CODE_EXT) or (app_dir and not (k.startswith(app_dir + "/") or "/" not in k)):
            continue
        for m in ENV_READ.finditer(_txt(files, k)[:200000]):
            out.append(next(g for g in m.groups() if g))
    return list(dict.fromkeys(out))


def mongo(files, det):
    """-> {can, ly_do[], khoa[]} hoac None. khoa = ten bien app doc de lay chuoi ket noi MongoDB."""
    app_dir = (det or {}).get("app_dir") or ""
    why = []
    hit = sorted(MONGO_DEPS_NODE & set(_deps(files, app_dir)))
    if hit:
        why.append("thư viện " + ", ".join(hit[:3]))
    py = " ".join(_txt(files, f"{d}/{n}" if d else n).lower() for d in dict.fromkeys(["", app_dir]) for n in ("requirements.txt", "pyproject.toml", "Pipfile"))
    pyhit = [p for p in MONGO_DEPS_PY if re.search(rf"(^|[\s\"'\[]){p}([\s=<>~!\[\"';,]|$)", py)]
    if pyhit:
        why.append("Python " + ", ".join(pyhit))
    if any(re.search(r"spring-boot-starter-data-mongodb", _txt(files, n)) for n in ("pom.xml", "build.gradle", "build.gradle.kts")):
        why.append("Spring Data MongoDB")
    reads = _env_reads(files, app_dir)
    keys = [k for k in reads if "MONGO" in k]
    ex = [k for k in ((det or {}).get("env_keys") or []) if "MONGO" in k]
    if not why and not ex and not keys:
        return None
    if not why:
        why.append("biến " + ", ".join((keys or ex)[:3]))
    khoa = list(dict.fromkeys(keys + ex)) or ["MONGODB_URI", "MONGO_URI", "MONGO_URL"]
    return {"can": True, "loai": "mongodb", "ly_do": why, "khoa": khoa[:8]}


def seed_cmd(files, det):
    """Lenh nap du lieu mau CHAY THANG (node <file>) - khong dung script can goi dev (cross-env, grunt...). -> str | None"""
    if not str((det or {}).get("stack") or "").startswith(("Node", "Docker", "Next")):
        return None
    d = (det or {}).get("app_dir") or ""
    pre = d + "/" if d else ""
    sc = _json(files, pre + "package.json").get("scripts") or {}
    for k, v in sc.items():
        if re.search(r"(^|[:_-])(seed|seeder|populate|db[:_-]?(seed|reset|init))($|[:_-])", k, re.I):
            m = re.fullmatch(r"\s*node\s+([\w./-]+\.(?:c|m)?js)\s*", str(v))
            if m and (pre + m.group(1).lstrip("./")) in files:
                return f"node {m.group(1)}"
    for f in ("artifacts/db-reset.js", "db-reset.js", "seed.js", "seeder.js", "scripts/seed.js", "db/seed.js", "seed/index.js", "scripts/db-reset.js"):
        if pre + f in files:
            return f"node {f}"
    return None


MYSQL_DEPS_NODE = {"mysql", "mysql2", "mariadb", "@mikro-orm/mysql", "@mikro-orm/mariadb"}
MYSQL_DEPS_PY = ("pymysql", "mysqlclient", "mysql-connector-python", "aiomysql", "asyncmy")
REDIS_DEPS_NODE = {"redis", "ioredis", "connect-redis", "bull", "bullmq", "@redis/client", "rate-limit-redis", "kue", "bee-queue"}
REDIS_DEPS_PY = ("redis", "celery", "rq", "django-redis", "aioredis", "flask-caching")
SQL_KEY = re.compile(r"^(DATABASE_URL|DATABASE_URI|DB_URL|DB_URI|DB_DSN|\w*_DATABASE_URL|MYSQL\w*|DB_(HOST|PORT|USER|USERNAME|PASS|PASSWORD|NAME|DATABASE|SCHEMA)|"
                     r"DATABASE_(HOST|PORT|USER|USERNAME|PASSWORD|NAME))$")


def _pyreq(files, app_dir):
    return " ".join(_txt(files, f"{d}/{n}" if d else n).lower() for d in dict.fromkeys(["", app_dir or ""])
                    for n in ("requirements.txt", "pyproject.toml", "Pipfile"))


def _pyhit(req, names):
    return [p for p in names if re.search(rf"(^|[\s\"'\[]){re.escape(p)}([\s=<>~!\[\"';,]|$)", req)]


def mysql(files, det):
    """-> {can, loai: 'mysql', ly_do[], khoa[]} | None. deploy.sh tu cap MySQL 8 (aiws-mysql, mang aiws-net)."""
    app_dir = (det or {}).get("app_dir") or ""
    why = []
    hit = sorted(MYSQL_DEPS_NODE & set(_deps(files, app_dir)))
    if hit:
        why.append("thư viện " + ", ".join(hit[:3]))
    ph = _pyhit(_pyreq(files, app_dir), MYSQL_DEPS_PY)
    if ph:
        why.append("Python " + ", ".join(ph))
    if any(re.search(r"mysql-connector|mariadb-java-client", _txt(files, n)) for n in ("pom.xml", "build.gradle", "build.gradle.kts")):
        why.append("JDBC MySQL")
    if not why and ((det or {}).get("csdl") or {}).get("loai") == "mysql":
        why.append("cấu hình MySQL")
    if not why:
        return None
    keys = [k for k in _env_reads(files, app_dir) + list((det or {}).get("env_keys") or []) if SQL_KEY.match(k)]
    khoa = list(dict.fromkeys(keys)) or ["DATABASE_URL", "DB_HOST", "DB_PORT", "DB_USER", "DB_PASSWORD", "DB_NAME"]
    return {"can": True, "loai": "mysql", "ly_do": why, "khoa": khoa[:12]}


def redis(files, det):
    """-> {can, loai: 'redis', ly_do[], khoa[]} | None. deploy.sh tu cap Redis (aiws-redis, mang aiws-net, moi du an 1 so DB)."""
    app_dir = (det or {}).get("app_dir") or ""
    why = []
    hit = sorted(REDIS_DEPS_NODE & set(_deps(files, app_dir)))
    if hit:
        why.append("thư viện " + ", ".join(hit[:3]))
    ph = _pyhit(_pyreq(files, app_dir), REDIS_DEPS_PY)
    if ph:
        why.append("Python " + ", ".join(ph))
    keys = [k for k in _env_reads(files, app_dir) + list((det or {}).get("env_keys") or []) if "REDIS" in k]
    if not why and not keys:
        return None
    if not why:
        why.append("biến " + ", ".join(keys[:3]))
    return {"can": True, "loai": "redis", "ly_do": why, "khoa": list(dict.fromkeys(keys))[:8] or ["REDIS_URL"]}


SEED_KEY = re.compile(r"(^|[:_-])(seed|seeder|seeds|populate|fixtures?|db[:_-]?(seed|reset|init|populate))($|[:_-])", re.I)
SEED_FILES = ("artifacts/db-reset.js", "db-reset.js", "seed.js", "seeder.js", "scripts/seed.js", "db/seed.js", "seed/index.js",
              "scripts/db-reset.js", "seeds/index.js", "prisma/seed.js")


def _node_image(files, app_dir):
    """Image node de chay script nap du lieu (cung phien ban voi app): FROM node:X trong Dockerfile, hoac engines.node."""
    m = re.search(r"^\s*FROM\s+(?:--\S+\s+)*(node:[\w.-]+)", _txt(files, "Dockerfile"), re.M | re.I)
    if m:
        return m.group(1)
    eng = str((_json(files, (app_dir + "/" if app_dir else "") + "package.json").get("engines") or {}).get("node") or "")
    mm = re.search(r"(\d{1,2})", eng)
    return f"node:{mm.group(1)}-alpine" if mm and 8 <= int(mm.group(1)) <= 24 else "node:20-alpine"


SETUP_KEY = re.compile(r"(^|[:_-])(db[:_-]?(setup|init|bootstrap|prepare)|(setup|init|bootstrap)[:_-]?db)($|[:_-])", re.I)   # 29/11z: tao bang + nap mau
MIGRATE_KEY = re.compile(r"(^|[:_-])(db[:_-]?migrate|migrate|migrations?)($|[:_-](latest|up|deploy|run))?$", re.I)
NODE_FILE = re.compile(r"\s*node\s+(?:--\S+\s+)*([\w./-]+\.(?:c|m)?js)\s*")        # node [--env-file...] <file>
PASS_LIT = re.compile(r"['\"]([A-Z][A-Z0-9_]*(?:PASS|PASSWORD|PASSWD|PWD)[A-Z0-9_]*)['\"]")   # vd passwordEnv: 'SEED_ADMIN_PASSWORD'
IMPORT_REL = re.compile(r"(?:from\s+|require\(\s*|import\(\s*)['\"](\.{1,2}/[\w./-]+)['\"]")


def _node_file(files, pre, v):
    m = NODE_FILE.fullmatch(str(v))
    return m.group(1).lstrip("./") if m and (pre + m.group(1).lstrip("./")) in files else None


def _theo_import(files, tep):
    """29/11z: them file duoc import tuong doi (1 cap) - vd db/setup.js -> db/seed.js, db/migrate.js"""
    out = list(tep)
    for f in tep:
        base = f.rsplit("/", 1)[0] if "/" in f else ""
        for m in IMPORT_REL.finditer(_txt(files, f)[:200000]):
            parts = [x for x in (base + "/" + m.group(1)).split("/") if x not in ("", ".")]
            st = []
            for x in parts:
                if x == "..":
                    st and st.pop()
                else:
                    st.append(x)
            q = "/".join(st)
            for c in (q, q + ".js", q + ".mjs", q + ".cjs", q + "/index.js"):
                if c in files and c not in out:
                    out.append(c)
                    break
    return out[:12]


def seed_info(files, det):
    """-> {cmd, che_do: 'app' (chay trong container app) | 'src' (container node rieng, du goi dev), image, thu_muc, khoa[], khoa_bi_mat[]} | None
    29/11z: uu tien script tao bang + nap mau (db:setup); khong co -> chay migrate truoc seed; script 'node --co ... file.js' van nhan."""
    st = str((det or {}).get("stack") or "")
    if not st.startswith(("Node", "Docker", "Next")):
        return None
    d = (det or {}).get("app_dir") or ""
    pre = d + "/" if d else ""
    if pre + "package.json" not in files:
        return None
    sc = _json(files, pre + "package.json").get("scripts") or {}
    cmd = che_do = None; tep = []
    for k, v in sc.items():                                   # 1. db:setup (migrate + seed) chay thang bang node
        f = SETUP_KEY.search(k) and _node_file(files, pre, v)
        if f:
            cmd, che_do, tep = f"node {f}", "app", [pre + f]
            break
    if not cmd:
        for k, v in sc.items():
            f = SEED_KEY.search(k) and _node_file(files, pre, v)
            if f:
                cmd, che_do, tep = f"node {f}", "app", [pre + f]
                break
    if not cmd:
        for f in SEED_FILES:
            if pre + f in files:
                cmd, che_do, tep = f"node {f}", "app", [pre + f]
                break
    if not cmd:
        for k, v in sc.items():
            if SEED_KEY.search(k) and not re.search(r"\b(drop|destroy|undo|down|rollback)\b", k + " " + str(v), re.I):
                cmd, che_do = f"npm run {k}", "src"
                tep = [x for x in files if x.startswith(pre) and re.search(r"(seed|reset|populate|fixture)[^/]*\.(c|m)?[jt]s$", x, re.I) and "node_modules/" not in x][:6]
                break
    if not cmd:
        return None
    if not any(SETUP_KEY.search(k) and _node_file(files, pre, v) and cmd == f"node {_node_file(files, pre, v)}" for k, v in sc.items()):
        for k, v in sc.items():                               # 2. co migrate -> chay truoc seed (CSDL moi chua co bang)
            if MIGRATE_KEY.search(k) and not re.search(r"\b(drop|undo|down|rollback|reset|make|create|generate|new)\b", k + " " + str(v), re.I):
                f = _node_file(files, pre, v)
                cmd = (f"node {f}" if f else f"npm run {k}") + " && " + cmd
                if f:
                    tep.append(pre + f)
                break
    tep = _theo_import(files, tep)
    reads = []
    for f in tep:
        t = _txt(files, f)[:200000]
        for m in ENV_READ.finditer(t):
            reads.append(next(g for g in m.groups() if g))
        reads += PASS_LIT.findall(t)
    reads = [k for k in dict.fromkeys(reads) if k not in ("NODE_ENV", "PORT", "HOST")]
    bm = [k for k in reads if re.search(r"PASS|SECRET|TOKEN|KEY|PWD", k) and not re.search(r"MONGO|DATABASE|DB_|REDIS|MYSQL|POSTGRES", k)]
    return {"cmd": cmd, "che_do": che_do, "image": _node_image(files, d), "thu_muc": d, "khoa": reads[:20], "khoa_bi_mat": bm[:10]}


# 29/11x: bi mat CUA CHINH APP (khoa ky JWT, session, ma hoa...) - sinh ngau nhien duoc. Khoa cua dich vu ngoai (Stripe, SMTP, OAuth
# client secret...) KHONG tu sinh: gia ngau nhien lam app chay nhung tinh nang do hong ngam.
SECRET_SELF = re.compile(r"(SECRET|SALT|PEPPER|PASSPHRASE)|^(APP|SECRET|ENCRYPTION|ENCRYPT|CRYPTO|CIPHER|SIGNING|SIGN|HMAC|MASTER|SESSION|COOKIE|CSRF|AUTH|JWT|TOKEN)_?(KEY|SECRET)$|^JWT_")
SECRET_NGOAI = re.compile(r"CLIENT_SECRET|WEBHOOK|^(STRIPE|AWS|S3|GOOGLE|GCP|FIREBASE|GITHUB|GITLAB|OPENAI|ANTHROPIC|AZURE|SMTP|MAIL|SENDGRID|RESEND|MAILGUN|POSTMARK|TWILIO|"
                          r"CLOUDINARY|SLACK|DISCORD|TELEGRAM|PAYPAL|MOMO|VNPAY|ZALO|FACEBOOK|FB|TWITTER|SENTRY|ALGOLIA|PUSHER|SUPABASE|CLERK|AUTH0|OKTA|MAPBOX|RECAPTCHA)_")
SECRET_KHONG = re.compile(r"PUBLIC|_ID$|_URL$|_URI$|_HOST$|_PORT$|_NAME$|_USER$|_EXPIRES|_TTL$|_ALG|_ISSUER|_AUDIENCE|PASSWORD|_PATH$|_FILE$")


HOST_KEY = re.compile(r"^(HOST|HOSTNAME|BIND|BIND_HOST|BIND_ADDR|BIND_ADDRESS|BIND_IP|LISTEN_HOST|LISTEN_ADDR|LISTEN_ADDRESS|LISTEN_IP|"
                      r"APP_HOST|SERVER_HOST|HTTP_HOST|WEB_HOST|API_HOST|ADDRESS|ADDR|IP|INTERFACE)$")


def bien_host(files, det):
    """29/11y: ten bien app doc de chon dia chi nghe (HOST, BIND_ADDR...). Trong container phai la 0.0.0.0, khong phai 127.0.0.1."""
    app_dir = (det or {}).get("app_dir") or ""
    names = _env_reads(files, app_dir) + list((det or {}).get("env_keys") or [])
    return [k for k in dict.fromkeys(names) if HOST_KEY.match(k)][:6]


def bi_mat_tu_sinh(files, det):
    """Ten bien bi mat cua app (doc trong ma / .env.example) co the sinh ngau nhien. -> [ten]"""
    app_dir = (det or {}).get("app_dir") or ""
    names = _env_reads(files, app_dir) + list((det or {}).get("env_keys") or [])
    out = [k for k in dict.fromkeys(names) if SECRET_SELF.search(k) and not SECRET_NGOAI.search(k) and not SECRET_KHONG.search(k)]
    si = (det or {}).get("seed_info") or {}
    out = [k for k in out if k not in set(si.get("khoa_bi_mat") or [])]
    return out[:12]


# ---------------------------------------------------------------- hau kiem (goi sau _detect0 cua onboard)
def hau_kiem(files, det, detect0, csdl_fn=None):
    """Sua det tai cho + them det['san_sang'] (danh sach muc). detect0(files) = bo nhan dien goc cua onboard (de sinh lai Dockerfile);
    csdl_fn(files, det) = appdb.detect (nhan dien lai CSDL khi Dockerfile duoc sinh lai -> app_dir / env_keys doi)."""
    ss = []
    if det.get("dockerfile") == "co_san":
        df = _txt(files, "Dockerfile")
        k = kiem_dockerfile(df, files)
        if k["hong"]:
            alt = detect0({x: v for x, v in files.items() if x != "Dockerfile"})
            if alt.get("dockerfile") == "sinh":
                det.clear(); det.update(alt)
                if csdl_fn:
                    try:
                        det["csdl"] = csdl_fn(files, det)
                    except Exception:  # noqa: BLE001
                        det["csdl"] = None
                det["notes"] = ["Dockerfile có sẵn bị lỗi (" + k["loi"][-1] + ") → Dashboard sinh Dockerfile mới thay thế (bản cũ vẫn trong ZIP của bạn)."] + det["notes"]
                ss.append({"muc": "Dockerfile", "ket_qua": "tu_sua", "mo_ta": "Dockerfile có sẵn bị hỏng (" + k["loi"][-1] + ") → sinh Dockerfile mới theo stack " + det["stack"] + "."})
            else:
                det["confirmed"] = False
                det["notes"] = det["notes"] + [k["loi"][-1] + " - không nhận ra stack để sinh Dockerfile thay thế: sửa Dockerfile rồi đặt AIWS_DEPLOY_CONFIRMED=1."]
                ss.append({"muc": "Dockerfile", "ket_qua": "loi", "mo_ta": k["loi"][-1]})
        elif not k["cmd"] and k["base_can_cmd"]:
            cmd, nguon = doan_lenh_chay(files)
            if cmd:
                det["dockerfile"] = "va"
                det["dockerfile_text"] = (df.rstrip("\n") + f"\n\n{MARK}: Dashboard AI WhiteSec CI them lenh chay app (Dockerfile goc thieu CMD -> container thoat ngay)\n"
                                          f"CMD {json.dumps(cmd)}\n")
                det["dockerfile_va"] = f"thêm CMD {json.dumps(cmd)} (theo {nguon})"
                det["notes"] = det["notes"] + [f"Dockerfile có sẵn thiếu lệnh chạy app → Dashboard vá thêm CMD {json.dumps(cmd)} (theo {nguon})."]
                ss.append({"muc": "Lệnh chạy app", "ket_qua": "tu_sua", "mo_ta": f"Dockerfile thiếu CMD → thêm CMD {json.dumps(cmd)} theo {nguon}."})
            else:
                det["_thieu_cmd"] = True        # 29/11t: xu ly sau - co Dockerfile.aiws du phong thi deploy.sh tu dung
                ss.append({"muc": "Lệnh chạy app", "ket_qua": "loi", "mo_ta": "Dockerfile thiếu CMD và không đoán được lệnh chạy."})
        else:
            ss.append({"muc": "Dockerfile", "ket_qua": "ok", "mo_ta": "Có lệnh chạy app" + (f", EXPOSE {k['expose']}" if k["expose"] else "") + ", các file COPY đều có trong mã."})
        if det.get("dockerfile") in ("co_san", "va") and not k["expose"]:
            p = doan_cong(files)
            if p:
                det["app_port"] = p
                det["notes"] = [n for n in det["notes"] if "không có EXPOSE" not in n] + [f"Dockerfile không có EXPOSE: cổng app đọc từ mã là {p} (APP_PORT trong deploy.sh)."]
                if not any(x["ket_qua"] == "loi" for x in ss):
                    det["confirmed"] = True
                ss.append({"muc": "Cổng app", "ket_qua": "tu_sua", "mo_ta": f"Không có EXPOSE → đọc từ mã: {p}."})
            else:
                ss.append({"muc": "Cổng app", "ket_qua": "canh_bao", "mo_ta": f"Không có EXPOSE và không đọc được cổng từ mã → đoán {det.get('app_port')}."})
        elif det.get("dockerfile") in ("co_san", "va"):
            ss.append({"muc": "Cổng app", "ket_qua": "ok", "mo_ta": f"EXPOSE {k['expose']}."})
    # 29/11t: Dockerfile DU PHONG (Dockerfile.aiws, sinh theo stack) - deploy.sh tu chuyen sang khi Dockerfile cua du an build loi /
    # thieu lenh chay. Khac phuc tan goc cac loi Dockerfile ma kiem tra tinh khong bat duoc (vd RUN cd sai thu muc).
    if det.get("dockerfile") in ("co_san", "va"):
        try:
            alt = detect0({x: v for x, v in files.items() if x not in ("Dockerfile", "Dockerfile.aiws")})
        except Exception:  # noqa: BLE001
            alt = {}
        if alt.get("dockerfile") == "sinh" and alt.get("dockerfile_text") and alt.get("app_port"):
            det["dockerfile_aiws"] = "# Dockerfile DU PHONG - deploy.sh chi dung khi Dockerfile cua du an build loi / thieu lenh chay (29/11t)\n" + alt["dockerfile_text"]
            det["aiws_port"] = alt["app_port"]
            if det.pop("_thieu_cmd", None):
                ss = [x for x in ss if x["muc"] != "Lệnh chạy app"] + [{"muc": "Lệnh chạy app", "ket_qua": "tu_sua",
                      "mo_ta": "Dockerfile thiếu CMD, không đoán được lệnh → deploy.sh dùng Dockerfile.aiws (" + alt["stack"] + ")."}]
            ss.append({"muc": "Dockerfile dự phòng", "ket_qua": "tu_sua", "mo_ta": f"Gắn Dockerfile.aiws ({alt['stack']}, cổng {alt['app_port']}): "
                       "Dockerfile của dự án build lỗi hoặc thiếu lệnh chạy → deploy.sh tự build lại bằng bản này."})
    if det.pop("_thieu_cmd", None):
        det["notes"] = det["notes"] + ["Dockerfile thiếu CMD, không đoán được lệnh chạy và không nhận ra stack: thêm CMD (hoặc biến CI AIWS_APP_CMD) rồi đặt AIWS_DEPLOY_CONFIRMED=1."]
    if det.get("dockerfile") == "sinh":
        ss.append({"muc": "Dockerfile", "ket_qua": "ok" if det.get("confirmed") else "canh_bao",
                   "mo_ta": "Dashboard sinh theo mẫu đã kiểm (có CMD, cổng " + str(det.get("app_port")) + ")." if det.get("confirmed") else
                   "Dashboard sinh bản nháp - kiểm tra lệnh chạy / cổng trước khi đặt AIWS_DEPLOY_CONFIRMED=1."})
    elif det.get("dockerfile") not in ("co_san", "va"):
        ss.append({"muc": "Dockerfile", "ket_qua": "loi", "mo_ta": "Không có Dockerfile và không nhận ra stack → chưa triển khai được."})

    m = None
    try:
        m = mongo(files, det)
    except Exception:  # noqa: BLE001
        m = None
    det["mongo"] = m
    c = det.get("csdl") or None
    if m and c and c.get("loai") == "postgresql":
        dp = _deps(files, det.get("app_dir"))
        pg_ro = any(x in dp for x in ("pg", "postgres", "@prisma/client", "prisma")) or ((c.get("prisma") or {}).get("provider") == "postgresql") or \
            any("psycopg" in x or "asyncpg" in x for x in (c.get("ly_do") or []))
        if not pg_ro:
            det["csdl"] = None         # ORM chung bi doan PostgreSQL nhung app thuc ra dung MongoDB -> khong cap PostgreSQL
    if m:
        ss.append({"muc": "Cơ sở dữ liệu", "ket_qua": "tu_sua",
                   "mo_ta": "App dùng MongoDB (" + "; ".join(m["ly_do"]) + ") → deploy.sh tự tạo MongoDB riêng cho staging / production, ghi "
                   + ", ".join(m["khoa"][:4]) + " (nếu biến AIWS_APP_ENV_* chưa có)."})
    elif (det.get("csdl") or {}).get("can"):
        ss.append({"muc": "Cơ sở dữ liệu", "ket_qua": "tu_sua", "mo_ta": "App dùng PostgreSQL → Dashboard tự cấp CSDL staging / production."})
    for nm, fn, ten in (("mysql", mysql, "MySQL 8"), ("redis", redis, "Redis")):
        try:
            v = fn(files, det)
        except Exception:  # noqa: BLE001
            v = None
        if nm == "mysql" and v and (det.get("csdl") or {}).get("can"):
            v = None                    # app co PostgreSQL ro rang -> khong cap them MySQL
        det[nm] = v
        if v:
            ss.append({"muc": "Cơ sở dữ liệu" if nm == "mysql" else "Redis", "ket_qua": "tu_sua",
                       "mo_ta": f"App dùng {ten} (" + "; ".join(v["ly_do"]) + f") → deploy.sh tự tạo {ten} riêng cho staging / production, ghi "
                       + ", ".join(v["khoa"][:5]) + " (nếu AIWS_APP_ENV_* chưa khai báo)."})
    if det.get("mysql") and (det.get("csdl") or {}).get("loai") == "mysql":
        det["csdl"] = None
    det["seed_info"] = si = seed_info(files, det)
    det["seed"] = si["cmd"] if si else None
    if si:
        bm = f" Mật khẩu tài khoản mẫu ({', '.join(si['khoa_bi_mat'][:4])}) tự sinh, lưu trên máy Pipeline nếu AIWS_APP_ENV_* chưa có." if si["khoa_bi_mat"] else ""
        cach = "trong container app" if si["che_do"] == "app" else f"trong container {si['image']} riêng (cài đủ gói dev từ mã nguồn)"
        ss.append({"muc": "Dữ liệu mẫu", "ket_qua": "tu_sua", "mo_ta": f"Staging: chạy `{si['cmd']}` {cach}, một lần sau lần triển khai thành công đầu tiên.{bm}"})
    try:
        det["host_keys"] = bien_host(files, det)
    except Exception:  # noqa: BLE001
        det["host_keys"] = []
    ss.append({"muc": "Địa chỉ nghe", "ket_qua": "tu_sua", "mo_ta": "deploy.sh đặt " + ", ".join(sorted(set(["HOST"] + det["host_keys"]))) +
               "=0.0.0.0 (nếu chưa khai báo): app trong container phải nghe 0.0.0.0, nghe 127.0.0.1 thì bên ngoài không gọi được. Cổng chỉ mở trên IP WireGuard."})
    try:
        det["bi_mat"] = bi_mat_tu_sinh(files, det)
    except Exception:  # noqa: BLE001
        det["bi_mat"] = []
    if det["bi_mat"]:
        ss.append({"muc": "Bí mật của app", "ket_qua": "tu_sua", "mo_ta": "App đọc " + ", ".join(det["bi_mat"][:6]) +
                   " → nếu AIWS_APP_ENV_* chưa khai báo, deploy.sh tự sinh giá trị ngẫu nhiên đủ dài (48 byte), lưu riêng staging / production trên máy Pipeline, giữ nguyên qua các lần triển khai."})
    ss.append({"muc": "Mở cổng", "ket_qua": "tu_sua", "mo_ta": "Tạo repo / lần triển khai đầu: tự mở cổng staging + production trên Server 1 và máy Pipeline "
               "(cần cài một lần cai_tu_dong_may_chu.sh / cai_tu_dong_pipeline.sh)."})
    ss.append({"muc": "Chẩn đoán khi lỗi", "ket_qua": "ok", "mo_ta": "deploy.sh kiểm image có lệnh chạy, theo dõi container thoát / khởi động lại, in cổng app đang nghe và gợi ý cách sửa."})
    if any(x["ket_qua"] == "loi" for x in ss):
        det["confirmed"] = False
    elif det.get("dockerfile") in ("co_san", "va") and det.get("dockerfile_aiws") and det.get("app_port"):
        det["confirmed"] = True           # 29/11t: co Dockerfile du phong -> khong de ban nhap
    det["san_sang"] = ss
    return det


# ---------------------------------------------------------------- deploy.sh
BUILD_OLD = '''  DOCKER_BUILDKIT=1 docker build "${BUILD_ARGS[@]}" --label "aiws.commit=${CI_COMMIT_SHA:-}" --label "aiws.run=${AIWS_RUN_ID:-}" -t "$STAGING_IMG" .
'''
BUILD_NEW = '''  aiws_build    # 29/11t: Dockerfile du an loi -> Dockerfile.aiws du phong
'''
BUILD_FN = r'''# 29/11t: build bang Dockerfile cua du an; loi (hoac image thieu lenh chay) -> build lai bang Dockerfile.aiws (Dashboard sinh theo stack)
AIWS_FB_USED=""
aiws_build_with() {   # $1 = Dockerfile, $2 = cong app trong image
  DOCKER_BUILDKIT=1 docker build "${BUILD_ARGS[@]}" -f "$1" --label "aiws.commit=${CI_COMMIT_SHA:-}" --label "aiws.run=${AIWS_RUN_ID:-}" \
    --label "aiws.port=$2" --label "aiws.dockerfile=$1" -t "$STAGING_IMG" .
}
aiws_fallback() {   # $1 = ly do
  if [ -n "$AIWS_FB_USED" ] || [ ! -f Dockerfile.aiws ] || [ "${AIWS_FALLBACK:-auto}" = off ]; then return 1; fi
  echo "== $1 -> build lai bang Dockerfile.aiws (du phong do Dashboard sinh theo stack, cong ${AIWS_FALLBACK_PORT:-$APP_PORT})"
  AIWS_FB_USED=1
  aiws_build_with Dockerfile.aiws "${AIWS_FALLBACK_PORT:-$APP_PORT}" || { echo "Dockerfile.aiws cung build loi -> dung (xem log build o tren)"; exit 1; }
}
aiws_build() {
  if aiws_build_with Dockerfile "$APP_PORT"; then return 0; fi
  aiws_fallback "Dockerfile cua du an build loi" || { echo "Build loi (Dockerfile cua du an) va khong co Dockerfile.aiws du phong -> dung"; exit 1; }
}
'''

DS_BLOCK = r'''# 29/11s/29/11t: (1) image phai co lenh chay app (2) CSDL / Redis tu cap (3) mo cong tu dong (4) chan doan khi app khong len (5) du lieu mau
LP=$(docker image inspect -f '{{index .Config.Labels "aiws.port"}}' "$IMG" 2>/dev/null || true)
case "$LP" in ''|'<no value>') ;; *) [ "$LP" != "$APP_PORT" ] && echo "Image build bang $(docker image inspect -f '{{index .Config.Labels "aiws.dockerfile"}}' "$IMG" 2>/dev/null) -> cong app $LP"; APP_PORT=$LP ;; esac
NET_ARGS=(); CMD_ARGS=(); HOST_ARGS=(--add-host host.docker.internal:host-gateway)
aiws_no_cmd() {
  local IE IC; IE=$(docker image inspect -f '{{json .Config.Entrypoint}}' "$IMG" 2>/dev/null || echo '?'); IC=$(docker image inspect -f '{{json .Config.Cmd}}' "$IMG" 2>/dev/null || echo '?')
  case "$IE" in null|'["docker-entrypoint.sh"]'|'["docker-php-entrypoint"]') ;; *) return 1 ;; esac
  case "$IC" in null|'["node"]'|'["python3"]'|'["python"]'|'["bash"]'|'["sh"]'|'["/bin/sh"]'|'["/bin/bash"]'|'["jshell"]'|'["irb"]'|'["php","-a"]'|'["deno"]'|'["bun"]') AIWS_NOCMD="$IE $IC"; return 0 ;; esac
  return 1
}
if aiws_no_cmd; then
  if [ -n "${AIWS_APP_CMD:-}" ]; then echo "Image khong co lenh chay app ($AIWS_NOCMD) -> dung AIWS_APP_CMD: $AIWS_APP_CMD"; CMD_ARGS=(sh -c "$AIWS_APP_CMD")
  elif [ "$ENV" = staging ] && aiws_fallback "Image tu Dockerfile cua du an KHONG CO LENH CHAY UNG DUNG ($AIWS_NOCMD)"; then
    APP_PORT=${AIWS_FALLBACK_PORT:-$APP_PORT}
    if aiws_no_cmd; then echo "Dockerfile.aiws cung khong co lenh chay -> dung"; exit 1; fi
  else
    echo "$ENV: image $IMG KHONG CO LENH CHAY UNG DUNG ($AIWS_NOCMD la lenh mac dinh cua image goc) -> container se thoat ngay, log trong."
    echo "  Sua: them CMD vao cuoi Dockerfile, vd  CMD [\"npm\", \"start\"]  (hoac dat bien CI AIWS_APP_CMD), commit lai."
    exit 1
  fi
fi
AIWS_ST=${AIWS_STATE_DIR:-${HOME:-/var/tmp}/.aiws}
AIWS_NET=${AIWS_NET:-aiws-net}
aiws_sec() {   # $1 = ten file trong $AIWS_ST/<thu muc $2> -> in mat khau (tao 1 lan, quyen 600)
  mkdir -p "$AIWS_ST/$2" && chmod 700 "$AIWS_ST" "$AIWS_ST/$2"
  [ -s "$AIWS_ST/$2/$1" ] || (umask 077; head -c 18 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$AIWS_ST/$2/$1")
  cat "$AIWS_ST/$2/$1"
}
aiws_need() {   # $1 = danh sach khoa -> in lai neu KHONG khoa nao da khai bao trong AIWS_APP_ENV_* (da co -> dung cua nguoi dung)
  local k; [ -n "$1" ] || return 0
  for k in $1; do if [ -n "$EF" ] && [ -s "$EF" ] && grep -qE "^[[:space:]]*(export[[:space:]]+)?$k=" "$EF"; then echo "CSDL: AIWS_APP_ENV_${ENV^^} da khai bao $k -> dung cau hinh do (khong tu cap)" >&2; return 0; fi; done
  echo "$1"
}
aiws_val() {   # khoa scheme host port user pw db query -> gia tri theo hau to ten khoa
  case "$1" in
    *URL|*URI|*DSN|*CONNECTION_STRING|*CONN) if [ "$2" = redis ]; then echo "redis://$3:$4/$7"; else echo "$2://$5:$6@$3:$4/$7$8"; fi ;;
    *HOST|*HOSTNAME|*SERVER|*ADDR) echo "$3" ;;
    *PORT) echo "$4" ;;
    *USER|*USERNAME|*LOGIN) echo "$5" ;;
    *PASS|*PASSWORD|*PWD) echo "$6" ;;
    *NAME|*DATABASE|*DB|*SCHEMA|*INDEX) echo "$7" ;;
    *) if [ "$2" = redis ]; then echo "redis://$3:$4/$7"; else echo "$2://$5:$6@$3:$4/$7$8"; fi ;;
  esac
}
aiws_env_add() {   # khoa=gia tri vao file env cua container (tao file neu chua co)
  if [ -z "${CLEAN:-}" ]; then CLEAN=$(mktemp); trap 'rm -f "$CLEAN"' EXIT; ENV_ARGS=(--env-file "$CLEAN"); fi
  echo "$1=$2" >> "$CLEAN"
}
aiws_net() { docker network inspect "$AIWS_NET" >/dev/null 2>&1 || docker network create "$AIWS_NET" >/dev/null; NET_ARGS=(--network "$AIWS_NET"); }
aiws_svc() {   # ten image cac_tham_so... -> tao container dich vu dung chung (1 lan) trong mang aiws-net, khong mo cong ra ngoai
  local n=$1 img=$2; shift 2
  if ! docker inspect "$n" >/dev/null 2>&1; then echo "Tao $n ($img) - chi trong mang Docker $AIWS_NET"; docker run -d --name "$n" --restart unless-stopped --network "$AIWS_NET" "$@" "$img" >/dev/null; fi
  docker start "$n" >/dev/null 2>&1 || true; docker network connect "$AIWS_NET" "$n" >/dev/null 2>&1 || true
}
AIWS_DB=$(echo "app_${P}_$ENV" | tr -c 'a-zA-Z0-9_\n' '_' | cut -c1-60)
# 30/11 (lop 3): bien dia chi nghe dat san trong image (ENV X=127.0.0.1 / localhost) -> cung dat 0.0.0.0 neu chua khai bao
aiws_img_env() { docker image inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "${1:-$IMG}" 2>/dev/null || true; }
if [ "${AIWS_HOST_BIND:-auto}" != off ]; then
  for k in $(aiws_img_env | grep -E '^[A-Za-z_][A-Za-z0-9_]*=(127\.0\.0\.1|localhost|::1|\[::1\])$' | cut -d= -f1 \
      | grep -E '(HOST|BIND|ADDR|LISTEN|INTERFACE|IFACE)' | grep -vE '(DB|SQL|MONGO|REDIS|SMTP|MAIL|CACHE|QUEUE|AMQP|RABBIT|ELASTIC|KAFKA|PG|PROXY|UPSTREAM|API|BACKEND|SERVICE|EXTERNAL|REMOTE)' || true); do
    case " $HOST_KEYS " in *" $k "*) ;; *) HOST_KEYS="$HOST_KEYS $k"; echo "Image dat san $k=127.0.0.1 -> dat $k=0.0.0.0 neu AIWS_APP_ENV_${ENV^^} chua khai bao" ;; esac
  done
fi
# 29/11y: app trong container phai nghe 0.0.0.0 (cong chi publish tren IP WireGuard) - dat HOST_KEYS chua khai bao
if [ "${AIWS_HOST_BIND:-auto}" != off ]; then
  for k in ${HOST_KEYS:-HOST}; do
    if [ -n "$EF" ] && [ -s "$EF" ] && grep -qE "^[[:space:]]*(export[[:space:]]+)?$k=" "$EF"; then continue; fi
    aiws_env_add "$k" 0.0.0.0
  done
fi
# 29/11x: bi mat cua app (JWT_SECRET, SESSION_SECRET...) chua khai bao -> sinh 1 lan / moi truong (96 ky tu hex = 48 byte), luu $AIWS_ST/bi_mat (600)
if [ "${AIWS_SECRETS:-auto}" != off ] && [ -n "${SECRET_KEYS:-}" ]; then
  SF="$AIWS_ST/bi_mat/$P-$ENV.env"; SN=""
  for k in $SECRET_KEYS; do
    if [ -n "$EF" ] && [ -s "$EF" ] && grep -qE "^[[:space:]]*(export[[:space:]]+)?$k=" "$EF"; then continue; fi
    mkdir -p "$AIWS_ST/bi_mat" && chmod 700 "$AIWS_ST" "$AIWS_ST/bi_mat"
    grep -q "^$k=" "$SF" 2>/dev/null || (umask 077; echo "$k=$(head -c 48 /dev/urandom | od -An -tx1 | tr -d ' \n')" >> "$SF")
    aiws_env_add "$k" "$(sed -n "s/^$k=//p" "$SF" | head -1)"; SN="$SN $k"
  done
  [ -n "$SN" ] && echo "Bi mat cua app cho $ENV: tu sinh${SN} (luu $SF tren may Pipeline, khong in ra log; muon dat gia tri rieng -> khai bao trong AIWS_APP_ENV_${ENV^^})"
fi
if [ "${AIWS_MONGO:-auto}" != off ] && NK=$(aiws_need "${MONGO_KEYS:-}") && [ -n "$NK" ]; then
  aiws_net; RP=$(aiws_sec root mongo)
  aiws_svc aiws-mongo "mongo:${AIWS_MONGO_TAG:-4.4}" -v aiws-mongo-data:/data/db -e MONGO_INITDB_ROOT_USERNAME=aiws_root -e MONGO_INITDB_ROOT_PASSWORD="$RP"
  MSH=mongo; docker exec aiws-mongo sh -c 'command -v mongo' >/dev/null 2>&1 || MSH=mongosh
  MP=$(aiws_sec "$AIWS_DB" mongo); OK=""
  for i in $(seq 1 30); do
    if docker exec aiws-mongo "$MSH" --quiet -u aiws_root -p "$RP" --authenticationDatabase admin "$AIWS_DB" --eval \
        "if (db.getUser('$AIWS_DB')) { db.changeUserPassword('$AIWS_DB','$MP') } else { db.createUser({user:'$AIWS_DB',pwd:'$MP',roles:[{role:'dbOwner',db:'$AIWS_DB'}]}) }; print('AIWS_OK')" 2>/dev/null | grep -q AIWS_OK; then OK=1; break; fi
    sleep 2
  done
  [ -n "$OK" ] || { echo "Khong tao duoc CSDL MongoDB $AIWS_DB tren aiws-mongo (docker logs aiws-mongo). Co MongoDB rieng: dien${NK} vao AIWS_APP_ENV_${ENV^^}."; exit 1; }
  for k in $NK; do aiws_env_add "$k" "$(aiws_val "$k" mongodb aiws-mongo 27017 "$AIWS_DB" "$MP" "$AIWS_DB" "?authSource=$AIWS_DB")"; done
  echo "MongoDB cho $ENV: CSDL $AIWS_DB tren aiws-mongo -> ghi${NK}"
fi
if [ "${AIWS_MYSQL:-auto}" != off ] && NK=$(aiws_need "${MYSQL_KEYS:-}") && [ -n "$NK" ]; then
  aiws_net; RP=$(aiws_sec root mysql)
  aiws_svc aiws-mysql "mysql:${AIWS_MYSQL_TAG:-8.0}" -v aiws-mysql-data:/var/lib/mysql -e MYSQL_ROOT_PASSWORD="$RP" --default-authentication-plugin=mysql_native_password
  MP=$(aiws_sec "$AIWS_DB" mysql); OK=""
  for i in $(seq 1 45); do
    if docker exec -e MYSQL_PWD="$RP" aiws-mysql mysql -uroot -e "CREATE DATABASE IF NOT EXISTS \`$AIWS_DB\` CHARACTER SET utf8mb4; CREATE USER IF NOT EXISTS '$AIWS_DB'@'%' IDENTIFIED WITH mysql_native_password BY '$MP'; ALTER USER '$AIWS_DB'@'%' IDENTIFIED WITH mysql_native_password BY '$MP'; GRANT ALL ON \`$AIWS_DB\`.* TO '$AIWS_DB'@'%'; FLUSH PRIVILEGES;" >/dev/null 2>&1; then OK=1; break; fi
    sleep 2
  done
  [ -n "$OK" ] || { echo "Khong tao duoc CSDL MySQL $AIWS_DB tren aiws-mysql (docker logs aiws-mysql). Co MySQL rieng: dien${NK} vao AIWS_APP_ENV_${ENV^^}."; exit 1; }
  for k in $NK; do aiws_env_add "$k" "$(aiws_val "$k" mysql aiws-mysql 3306 "$AIWS_DB" "$MP" "$AIWS_DB" "")"; done
  echo "MySQL cho $ENV: CSDL $AIWS_DB tren aiws-mysql -> ghi${NK}"
fi
if [ "${AIWS_REDIS:-auto}" != off ] && NK=$(aiws_need "${REDIS_KEYS:-}") && [ -n "$NK" ]; then
  aiws_net; aiws_svc aiws-redis "redis:${AIWS_REDIS_TAG:-7-alpine}" -v aiws-redis-data:/data
  RI=$(( $(printf '%s' "$AIWS_DB" | cksum | cut -d' ' -f1) % 16 ))
  for k in $NK; do aiws_env_add "$k" "$(aiws_val "$k" redis aiws-redis 6379 "" "" "$RI" "")"; done
  echo "Redis cho $ENV: aiws-redis so DB $RI -> ghi${NK}"
fi
# 30/11 (lop 2): production so voi staging - khoa staging co ma production chua co:
#   gia tri cau hinh (BIND_ADDR, ACK_*, PORT...) -> ke thua; mat khau tai khoan mau -> tu sinh rieng; bi mat / chuoi ket noi / gia tri rieng staging -> bao som
AIWS_PROD_THIEU=""
aiws_kv() { sed -E -e 's/^[[:space:]]*export[[:space:]]+//' -e '/^[[:space:]]*(#|$)/d' -e "s/^([A-Za-z_][A-Za-z0-9_]*)=[\"'](.*)[\"'][[:space:]]*$/\1=\2/" "$1" 2>/dev/null | grep -E '^[A-Za-z_][A-Za-z0-9_]*=' || true; }
aiws_co() { { [ -n "${CLEAN:-}" ] && [ -s "$CLEAN" ] && grep -qE "^$1=" "$CLEAN"; } || { [ -n "$EF" ] && [ -s "$EF" ] && grep -qE "^[[:space:]]*(export[[:space:]]+)?$1=" "$EF"; }; }
if [ "$ENV" = production ] && [ "${AIWS_PROD_INHERIT:-auto}" != off ]; then
  SRC=""; SRCF=$(mktemp); SEF="${AIWS_APP_ENV_STAGING:-}"
  if [ -n "$SEF" ] && [ -s "$SEF" ] && [ "$SEF" != "$EF" ]; then
    aiws_kv "$SEF" > "$SRCF"; SRC="AIWS_APP_ENV_STAGING"
  elif docker inspect "$P-staging" >/dev/null 2>&1; then   # khong doc duoc bien staging -> lay tu container staging dang chay (bo bien mac dinh cua image)
    IEF=$(mktemp); aiws_img_env "$(docker inspect -f '{{.Config.Image}}' "$P-staging" 2>/dev/null)" > "$IEF"
    if [ -s "$IEF" ]; then docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$P-staging" 2>/dev/null | grep -E '^[A-Za-z_][A-Za-z0-9_]*=' | grep -vxF -f "$IEF" > "$SRCF" || true; SRC="container $P-staging"; fi
    rm -f "$IEF"
  fi
  INH=""; GEN=""; ACKS=""
  while IFS= read -r line; do
    k=${line%%=*}; v=${line#*=}
    if aiws_co "$k"; then continue; fi
    case " ${MONGO_KEYS:-} ${MYSQL_KEYS:-} ${REDIS_KEYS:-} ${SECRET_KEYS:-} ${HOST_KEYS:-} " in *" $k "*) continue ;; esac
    case " ${SEED_SECRET_KEYS:-} " in *" $k "*)
      SF2="$AIWS_ST/bi_mat/$P-$ENV.env"; mkdir -p "$AIWS_ST/bi_mat" && chmod 700 "$AIWS_ST" "$AIWS_ST/bi_mat"
      grep -q "^$k=" "$SF2" 2>/dev/null || (umask 077; echo "$k=$(head -c 9 /dev/urandom | od -An -tx1 | tr -d ' \n')Aa1" >> "$SF2")
      aiws_env_add "$k" "$(sed -n "s/^$k=//p" "$SF2" | head -1)"; GEN="$GEN $k"; continue ;;
    esac
    if echo "$k" | grep -qiE '(SECRET|PASSWORD|PASSWD|PASS$|PWD|TOKEN|APIKEY|API_KEY|PRIVATE|CREDENTIAL|SALT|PEPPER|_KEY$|^KEY$|DSN|COOKIE)' \
       || echo "$v" | grep -qE '://[^/@]*:[^/@]*@' || echo "$v" | grep -qi staging; then AIWS_PROD_THIEU="$AIWS_PROD_THIEU $k"; continue; fi
    v=${v//:$STAGING_PORT/:$PROD_PORT}
    aiws_env_add "$k" "$v"; INH="$INH $k"
    if echo "$k" | grep -qE '(ACK|CONFIRM|ACKNOWLEDGE|I_UNDERSTAND|ALLOW_PUBLIC)'; then ACKS="$ACKS $k"; fi
  done < "$SRCF"
  rm -f "$SRCF"
  [ -n "$INH" ] && echo "Production ke thua tu staging ($SRC) cac khoa chua khai bao:$INH (gia tri cau hinh, khong phai bi mat; cong $STAGING_PORT -> $PROD_PORT; tat: bien CI AIWS_PROD_INHERIT=off)"
  [ -n "$ACKS" ] && echo "  Trong do co chot xac nhan cua app da bat o staging:$ACKS - production dung cung quyet dinh (khong muon -> khai bao gia tri khac trong AIWS_APP_ENV_PRODUCTION)"
  [ -n "$GEN" ] && echo "Mat khau tai khoan mau cho production: tu sinh rieng$GEN (luu $AIWS_ST/bi_mat/$P-$ENV.env tren may Pipeline, khong in ra log)"
  if [ -n "$AIWS_PROD_THIEU" ]; then
    echo "Canh bao: production THIEU so voi staging:$AIWS_PROD_THIEU"
    echo "  (bi mat / chuoi ket noi / gia tri rieng staging -> khong tu chep. App can thi them vao AIWS_APP_ENV_PRODUCTION gia tri RIENG cho production)"
    if [ "${AIWS_PROD_STRICT:-0}" = 1 ]; then echo "AIWS_PROD_STRICT=1 -> dung truoc khi chay container"; exit 1; fi
  fi
fi
if [ -n "${CLEAN:-}" ] && grep -qE '^[A-Za-z_0-9]+=.*(//|@)(localhost|127\.0\.0\.1)[:/]' "$CLEAN"; then
  echo "Canh bao: AIWS_APP_ENV_${ENV^^} tro CSDL toi localhost / 127.0.0.1 - trong container do la CHINH container app, khong phai may Pipeline."
  echo "  Doi thanh host.docker.internal (da gan san) hoac xoa khoa do de deploy.sh tu cap CSDL."
fi
aiws_mo_cong() {   # 29/11t: mo cong staging + production tren may Pipeline (1 lan) qua hang doi root (cai_tu_dong_pipeline.sh)
  local Q=${AIWS_MO_CONG_DIR:-/var/lib/aiws-mo-cong} SL i
  SL=$(echo "$P" | tr '_.' '--' | tr -cd 'a-z0-9-' | cut -c1-60)
  [ -e "$Q/xong/$SL-$STAGING_PORT-$PROD_PORT" ] && return 0
  if [ ! -d "$Q/hang-doi" ] || [ ! -w "$Q/hang-doi" ]; then echo "Mo cong tu dong: may Pipeline chua cai (bash cai_tu_dong_pipeline.sh, 1 lan) - Server van can mo tay neu chua mo"; return 0; fi
  printf '{"mode":"pipe","slug":"%s","s":%s,"p":%s}\n' "$SL" "$STAGING_PORT" "$PROD_PORT" > "$Q/hang-doi/.$SL.tmp" && mv -f "$Q/hang-doi/.$SL.tmp" "$Q/hang-doi/$SL.json"
  for i in $(seq 1 20); do [ -e "$Q/xong/$SL-$STAGING_PORT-$PROD_PORT" ] && { echo "Mo cong Pipeline $STAGING_PORT,$PROD_PORT cho $SL: xong"; return 0; }; sleep 1; done
  echo "Mo cong Pipeline: da gui yeu cau, chua thay ket qua (xem $Q/loi/$SL.txt)"
}
aiws_mo_cong || true
aiws_chan_doan() {
  echo "---- Chan doan (29/11s) ----"
  local S X R L H x ip pt ACK c CC=""
  [ -n "${AIWS_PROD_THIEU:-}" ] && echo "* Production thieu so voi staging (30/11):$AIWS_PROD_THIEU -> neu log ben duoi bao thieu bien, them vao AIWS_APP_ENV_PRODUCTION"
  # 29/11z: app tu chan (vd "refusing to bind 0.0.0.0 without ACK_PUBLIC_BIND=1") -> neu ten bien xac nhan; KHONG tu bat (chot an toan cua tac gia app)
  ACK=$(docker logs --tail 80 "$NAME" 2>&1 | grep -iE "refus|without|requir|must|acknowledg|confirm|unless" | grep -oE "[A-Z][A-Z0-9_]{2,}=[A-Za-z0-9_.:-]+" | sort -u | head -3 | tr '\n' ' ')
  if [ -n "$ACK" ]; then
    echo "* App tu tu choi khoi dong, doi xac nhan: ${ACK% }"
    echo "  -> Day la chot an toan do tac gia app dat (doc tai lieu bao mat cua app, vd SECURITY*.md). Chap nhan thi them dong tren vao AIWS_APP_ENV_${ENV^^} roi Retry."
    echo "     deploy.sh KHONG tu bat bien xac nhan (production: tu ke thua neu staging da khai bao trong AIWS_APP_ENV_STAGING)."
  fi
  read -r S X R <<<"$(docker inspect -f '{{.State.Status}} {{.State.ExitCode}} {{.RestartCount}}' "$NAME" 2>/dev/null || echo 'khong_con - -')"
  if [ "$S" != running ]; then
    if [ "$X" = 0 ]; then echo "* Container thoat voi ma 0 (khoi dong lai $R lan): app chay xong roi thoat -> thuong la sai / thieu lenh chay (CMD trong Dockerfile)."
    else echo "* Container dung voi ma $X (khoi dong lai $R lan): app loi luc khoi dong -> doc log ben duoi (thieu bien moi truong, sai chuoi ket noi CSDL...)."; fi
    return 0
  fi
  L=$(docker exec "$NAME" sh -c 'netstat -tln 2>/dev/null || ss -tln 2>/dev/null' 2>/dev/null | awk 'NR>1 && $4 ~ /:[0-9]+$/ {print $4}' | tr '\n' ' ')
  if [ -z "$L" ]; then
    H=$(docker exec "$NAME" sh -c 'cat /proc/net/tcp /proc/net/tcp6 2>/dev/null' 2>/dev/null | awk '$4=="0A"{print $2}')
    for x in $H; do ip=${x%%:*}; pt=$((16#${x##*:}))
      case "$ip" in 00000000|00000000000000000000000000000000) ip=0.0.0.0;; 0100007F|00000000000000000000000001000000) ip=127.0.0.1;; *) ip=khac;; esac
      L="$L $ip:$pt"; done
  fi
  echo "* Container dang chay. Cong dang nghe trong container:${L:- (khong co)}"
  if [ -z "${L// }" ]; then
    echo "  -> App chua mo cong nao: thuong la dang cho CSDL / dich vu khac (kiem tra chuoi ket noi trong AIWS_APP_ENV_${ENV^^}) hoac khoi dong qua cham."
  elif ! echo " $L " | grep -qE ":$APP_PORT( |$)"; then
    echo "  -> App KHONG nghe cong APP_PORT=$APP_PORT. Dat bien CI APP_PORT bang cong dung o tren (hoac sua EXPOSE / bien PORT cua app)."
  elif ! echo " $L " | grep -qE "(0\.0\.0\.0|::|\*|\[::\]|khac):$APP_PORT( |$)"; then
    echo "  -> App chi nghe 127.0.0.1:$APP_PORT trong container -> ben ngoai khong goi duoc. deploy.sh da dat${HOST_KEYS:+ $HOST_KEYS}=0.0.0.0 nhung app khong doc bien do:"
    echo "     tim trong ma dong .listen(...) / bien host (vd grep -rn \"listen\\|HOST\" server/), them ten bien do = 0.0.0.0 vao AIWS_APP_ENV_${ENV^^} roi Retry."
    x=$(aiws_img_env | grep -E '=(127\.0\.0\.1|localhost)$' | cut -d= -f1 | tr '\n' ' ')
    [ -n "$x" ] && echo "     Goi y (30/11): bien trong image dang = 127.0.0.1/localhost: ${x% } -> thu dat = 0.0.0.0"
    if [ "$ENV" = production ]; then
      x=$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$P-staging" 2>/dev/null | grep -E '=0\.0\.0\.0$' | cut -d= -f1 | tr '\n' ' ')
      [ -n "$x" ] && echo "     Goi y (30/11): staging dang chay voi ${x% } = 0.0.0.0 -> dat giong vay trong AIWS_APP_ENV_PRODUCTION"
    fi
  else
    for c in $(printf '%s\n' "$HEALTH_PATH" / /healthz /health /api/health /status /login | awk '!s[$0]++'); do CC="$CC $c=$(curl -s -o /dev/null -m 3 -w '%{http_code}' "http://$BIND:$PORT$c")"; done
    echo "  -> App nghe dung cong $APP_PORT nhung khong duong dan kiem tra song nao tra 200/30x. Ma HTTP:$CC"
    echo "     Dat bien CI HEALTH_PATH (kieu Variable, khong dat trong AIWS_APP_ENV_*) ve trang tra 200/30x cua app${AIWS_HP_USER:+ (dang dat HEALTH_PATH=$AIWS_HP_USER)}."
  fi
}
aiws_seed() {   # 29/11t: nap du lieu mau 1 lan tren staging. che do app: trong container app; src: container node rieng, du goi dev
  [ "$ENV" = staging ] && [ -n "${AIWS_SEED_CMD:-}" ] && [ "${AIWS_SEED:-auto}" != off ] || return 0
  mkdir -p "$AIWS_ST/seed" 2>/dev/null || return 0
  [ -e "$AIWS_ST/seed/$P-$ENV" ] && return 0
  local SA=() k f="$AIWS_ST/seed/$P-$ENV.env" rc
  for k in ${SEED_SECRET_KEYS:-}; do
    if [ -n "$EF" ] && [ -s "$EF" ] && grep -qE "^[[:space:]]*(export[[:space:]]+)?$k=" "$EF"; then continue; fi
    grep -q "^$k=" "$f" 2>/dev/null || (umask 077; echo "$k=$(head -c 9 /dev/urandom | od -An -tx1 | tr -d ' \n')Aa1" >> "$f")
  done
  [ -s "$f" ] && SA=(--env-file "$f") && echo "Mat khau tai khoan mau ($(cut -d= -f1 "$f" | tr '\n' ' ')): luu o $f tren may Pipeline (khong in ra log)"
  echo "Nap du lieu mau lan dau cho $ENV: $AIWS_SEED_CMD (${AIWS_SEED_MODE:-app})"
  if [ "${AIWS_SEED_MODE:-app}" = src ]; then
    docker run --rm "${ENV_ARGS[@]}" "${SA[@]}" "${NET_ARGS[@]}" "${HOST_ARGS[@]}" -v "$PWD:/src:ro" -e npm_config_cache=/tmp/.npm "${AIWS_SEED_IMAGE:-node:20-alpine}" \
      sh -c "cp -r /src /w && cd /w/${AIWS_SEED_DIR:-.} && (npm ci --no-audit --no-fund || npm install --no-audit --no-fund) >/dev/null && $AIWS_SEED_CMD"; rc=$?
  else
    local EA=(); if [ -s "$f" ]; then while IFS= read -r k; do EA+=(-e "$k"); done < "$f"; fi
    docker exec "${EA[@]}" "$NAME" sh -c "$AIWS_SEED_CMD"; rc=$?
  fi
  if [ "$rc" = 0 ]; then date > "$AIWS_ST/seed/$P-$ENV"; echo "Nap du lieu mau: xong"
  else echo "Canh bao: nap du lieu mau loi (ma $rc, khong anh huong trien khai). Sua bien CI AIWS_SEED_CMD / AIWS_SEED_MODE hoac chay tay."; fi
}
'''

LOOP_OLD = '''for i in $(seq 1 45); do
  if curl -fsS -m 3 -o /dev/null "http://$BIND:$PORT$HEALTH_PATH"; then echo "$ENV: $IMG chay o http://$BIND:$PORT"; exit 0; fi
  sleep 2
done
echo "$ENV: ung dung khong tra loi - quay lai ban truoc (${PREV:-khong co})"
docker logs --tail 40 "$NAME" || true
'''
LOOP_NEW = '''WHY=""
aiws_ok() {   # 29/11z: HEALTH_PATH khong tra 200/30x va nguoi dung CHUA dat bien CI HEALTH_PATH -> thu cac duong dan kiem tra song thong dung
  curl -fsS -m 3 -o /dev/null "http://$BIND:$PORT$HEALTH_PATH" && return 0
  [ -z "${AIWS_HP_USER:-}" ] && [ "${AIWS_HEALTH_AUTO:-on}" != off ] || return 1
  local c
  for c in ${AIWS_HEALTH_CANDIDATES:-/healthz /health /api/health /status /login}; do
    [ "$c" = "$HEALTH_PATH" ] && continue
    if curl -fs -m 3 -o /dev/null "http://$BIND:$PORT$c" 2>/dev/null; then
      echo "Kiem tra song: $HEALTH_PATH khong tra 200/30x -> dung $c (muon co dinh: dat bien CI HEALTH_PATH=$c; tat tu do: AIWS_HEALTH_AUTO=off)"
      HEALTH_PATH=$c; return 0
    fi
  done
  return 1
}
for i in $(seq 1 45); do
  if aiws_ok; then echo "$ENV: $IMG chay o http://$BIND:$PORT"; aiws_seed || true; exit 0; fi
  read -r S X R <<<"$(docker inspect -f '{{.State.Status}} {{.State.ExitCode}} {{.RestartCount}}' "$NAME" 2>/dev/null || echo 'khong_con - -')"
  if [ "$S" != running ] || [ "${R:-0}" != 0 ]; then WHY="container $S, ma thoat $X, khoi dong lai $R lan"; sleep 2; break; fi
  sleep 2
done
echo "$ENV: ung dung khong tra loi${WHY:+ ($WHY)} - quay lai ban truoc (${PREV:-khong co})"
aiws_chan_doan || true
echo "---- Log container (60 dong cuoi) ----"
docker logs --tail 60 "$NAME" 2>&1 || true
'''
RUN_OLD = '''docker run -d --name "$NAME" --restart unless-stopped -p "$BIND:$PORT:$APP_PORT" "${ENV_ARGS[@]}" \\
  --label "aiws.env=$ENV" --label "aiws.commit=${CI_COMMIT_SHA:-}" "$IMG" >/dev/null
'''
RUN_NEW = '''docker run -d --name "$NAME" --restart unless-stopped -p "$BIND:$PORT:$APP_PORT" "${ENV_ARGS[@]}" "${NET_ARGS[@]}" "${HOST_ARGS[@]}" \\
  --label "aiws.env=$ENV" --label "aiws.commit=${CI_COMMIT_SHA:-}" "$IMG" "${CMD_ARGS[@]}" >/dev/null
'''
BACK_OLD = '''[ -n "$PREV" ] && docker run -d --name "$NAME" --restart unless-stopped -p "$BIND:$PORT:$APP_PORT" "${ENV_ARGS[@]}" "$PREV" >/dev/null
'''
BACK_NEW = '''if [ -n "$PREV" ]; then   # ban truoc: cong app theo nhan aiws.port cua image cu
  PP=$(docker image inspect -f '{{index .Config.Labels "aiws.port"}}' "$PREV" 2>/dev/null || true); case "$PP" in ''|'<no value>') PP=$APP_PORT ;; esac
  docker run -d --name "$NAME" --restart unless-stopped -p "$BIND:$PORT:$PP" "${ENV_ARGS[@]}" "${NET_ARGS[@]}" "${HOST_ARGS[@]}" "$PREV" >/dev/null
fi
'''
REQ_OLD = '''if [ -n "$REQUIRED_ENV" ] && { [ -z "$EF" ] || [ ! -s "$EF" ]; }; then'''
REQ_NEW = '''NEED_ENV=""; for k in $REQUIRED_ENV; do case " ${MONGO_KEYS:-} ${MYSQL_KEYS:-} ${REDIS_KEYS:-} ${SECRET_KEYS:-} " in *" $k "*) ;; *) NEED_ENV="$NEED_ENV $k" ;; esac; done   # 29/11s: khoa deploy.sh tu cap
if [ -n "${NEED_ENV// }" ] && { [ -z "$EF" ] || [ ! -s "$EF" ]; }; then'''


def deploy_sh_v2(sh, det):
    """Bien doi deploy.sh onboard sinh. Doan nao khong khop (mau khac) -> giu nguyen doan do (khong hong file)."""
    if not sh.startswith("#!/usr/bin/env bash") or 'NAME="$P-$ENV"\n' not in sh or MARK in sh:
        return sh
    det = det or {}
    ks = lambda x: " ".join((det.get(x) or {}).get("khoa") or []) if (det.get(x) or {}).get("can") else ""   # noqa: E731
    si = det.get("seed_info") or {}
    head = (f"{MARK}/29/11t: bien tu dong (dat bien CI cung ten de ghi de). *_KEYS: deploy.sh tu cap CSDL / Redis va ghi cac khoa nay neu AIWS_APP_ENV_* chua co;\n"
            "#   AIWS_SEED_*: nap du lieu mau 1 lan tren staging (AIWS_SEED_CMD rong / AIWS_SEED=off de tat); AIWS_FALLBACK_PORT: cong app khi dung Dockerfile.aiws\n"
            f"MONGO_KEYS=\"{ks('mongo')}\"\nMYSQL_KEYS=\"{ks('mysql')}\"\nREDIS_KEYS=\"{ks('redis')}\"\n"
            f"AIWS_SEED_CMD=${{AIWS_SEED_CMD-{_sh_q(si.get('cmd') or '')}}}\nAIWS_SEED_MODE=${{AIWS_SEED_MODE:-{si.get('che_do') or 'app'}}}\n"
            f"AIWS_SEED_IMAGE=${{AIWS_SEED_IMAGE:-{si.get('image') or 'node:20-alpine'}}}\nAIWS_SEED_DIR=${{AIWS_SEED_DIR:-{si.get('thu_muc') or '.'}}}\n"
            f"SEED_SECRET_KEYS=\"{' '.join(si.get('khoa_bi_mat') or [])}\"\n"
            f"AIWS_FALLBACK_PORT=${{AIWS_FALLBACK_PORT:-{det.get('aiws_port') or ''}}}\n"
            f"SECRET_KEYS=\"{' '.join(det.get('bi_mat') or [])}\"   # 29/11x: bi mat cua app - tu sinh neu chua khai bao\n"
            f"HOST_KEYS=\"{' '.join(sorted(set(['HOST'] + list(det.get('host_keys') or []))))}\"   # 29/11y: app nghe 0.0.0.0 trong container\n")
    sh = sh.replace("set -euo pipefail\n", head + "set -euo pipefail\n", 1)
    sh = sh.replace(REQ_OLD, REQ_NEW, 1)
    sh = sh.replace("\nHEALTH_PATH=${HEALTH_PATH:-", "\nAIWS_HP_USER=${HEALTH_PATH:-}   # 29/11z: rong = Dashboard tu chon -> deploy.sh duoc thu duong dan khac\nHEALTH_PATH=${HEALTH_PATH:-", 1)
    sh = sh.replace('for k in $REQUIRED_ENV; do echo "  $k="; done', 'for k in $NEED_ENV; do echo "  $k="; done', 1)
    sh = sh.replace('MISSING=""; for k in $REQUIRED_ENV; do', 'MISSING=""; for k in $NEED_ENV; do', 1)
    if BUILD_OLD in sh:
        sh = sh.replace('STAGING_IMG="$P:staging-$SHA"\n', 'STAGING_IMG="$P:staging-$SHA"\n' + BUILD_FN, 1).replace(BUILD_OLD, BUILD_NEW, 1)
    else:
        sh = sh.replace('NAME="$P-$ENV"\n', 'aiws_fallback() { return 1; }\nNAME="$P-$ENV"\n', 1)
    sh = sh.replace('NAME="$P-$ENV"\n', DS_BLOCK + 'NAME="$P-$ENV"\n', 1)
    for old, new in ((RUN_OLD, RUN_NEW), (LOOP_OLD, LOOP_NEW), (BACK_OLD, BACK_NEW)):
        sh = sh.replace(old, new, 1)
    return sh


def _sh_q(s):
    """Gia tri mac dinh trong ${VAR-...}: bao trong nhay don cua bash."""
    return "'" + str(s).replace("'", "'\\''") + "'" if s else ""
