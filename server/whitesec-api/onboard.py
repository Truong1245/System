"""28/11f: "Dua du an len GitLab CI" tu Dashboard (CHU DONG BAT tung du an, chi tai khoan quan tri).

  POST /api/onboard/preview   (multipart: file=ZIP ma nguon, name, version_id?)  -> ke hoach, KHONG dong vao GitLab
  POST /api/onboard/create    {token, name}                                    -> tao repo + day ma + gan CI
  GET  /api/onboard/projects                                                   -> cac du an da dua len (so cong)

create, theo thu tu (pipeline chi chay o commit CUOI, luc moi thu da san sang):
  1. tao project PRIVATE trong nhom WHITESEC_ONBOARD_GROUP (mac dinh whitesec-du-an); ten trung -> 409
  2. commit README len main ("[ci skip]") -> tao nhanh develop tu main; nhanh mac dinh = develop
  3. bao ve main (push: khong ai, merge: Maintainer) va develop (push/merge: Maintainer)
  4. bat runner #3 (orchestrator) va #4 (worker) cho project (WHITESEC_ONBOARD_RUNNERS); runner deploy #5 la instance runner
  5. bien AIWS_DB_DSN: nhom da co -> bo qua; chua co -> chep tu du an mau (WHITESEC_ONBOARD_DSN_FROM)
  6. day ma len develop theo lo ("[ci skip]"), lo CUOI kem .gitlab-ci.yml + deploy.sh (+ Dockerfile neu sinh) -> 1 pipeline
  Loi giua chung -> xoa project vua tao + tra cong (khong de lai repo do dang).
deploy.sh: co Dockerfile + EXPOSE -> da xac nhan (AIWS_DEPLOY_CONFIRMED=1); nhan ra stack -> BAN NHAP (=0, job deploy-staging
dung lai voi huong dan cho toi khi nguoi sua thanh 1); khong nhan ra -> mau bao "chua cau hinh trien khai".
Khong mo cong mang: in lenh mo_cong_du_an.sh (nginx + ufw, can sudo) de quan tri chay 1 lan."""
import base64
import fcntl
import hashlib
import io
import json
import os
import re
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from pydantic import BaseModel, Field

sys.path.insert(0, str(Path(__file__).resolve().parent))
import orchestration as orch  # noqa: E402
import appdb  # noqa: E402  28/11k: tu cap CSDL PostgreSQL cho app
import san_sang  # noqa: E402  29/11s: kiem tra san sang trien khai

router = APIRouter()
VERSION = "onboard-16"  # 29/11w .env -> bien GitLab; truoc: "onboard-15"  # 29/11t tu dong trien khai; truoc: "onboard-14"  # 29/11s san sang trien khai; truoc: "onboard-13"  # 29/11h; truoc: "onboard-12"   # 28/11o: doi chieu ban da quet
ENV = os.environ.get
GROUP = ENV("WHITESEC_ONBOARD_GROUP", "whitesec-du-an")
RUNNERS = [int(x) for x in re.findall(r"\d+", ENV("WHITESEC_ONBOARD_RUNNERS", "3,4"))]
DSN_FROM = ENV("WHITESEC_ONBOARD_DSN_FROM", "whitesec-du-an/shopnotes-demo")
# 28/11f-6: P5 ghi PostgreSQL can CA (sslmode=verify-full) -> chep CA bien File AIWS_DB_CA cung DSN (ci/README.md muc bien CI/CD)
# 28/11f-9: P5 con can MAT KHAU (libpq doc PGPASSWORD / PG*) -> chep theo MAU, khong theo danh sach co dinh
COPY_VARS = [v.strip() for v in ENV("WHITESEC_ONBOARD_COPY_VARS", "AIWS_DB_*,PG*").split(",") if v.strip()]


def _var_keys(src_project):
    """Ten bien cua du an mau khop COPY_VARS (ho tro '*'). Khong doc duoc danh sach -> dung cac ten khong co '*'."""
    import fnmatch  # noqa: PLC0415
    try:
        keys, page = [], 1
        while page <= 10:
            items = gl("GET", f"/projects/{q(src_project)}/variables?per_page=100&page={page}") or []
            keys += [it["key"] for it in items]
            if len(items) < 100:
                break
            page += 1
    except GitlabError:
        keys = ["AIWS_DB_DSN", "AIWS_DB_CA", "PGPASSWORD"]      # khong liet ke duoc -> thu cac ten thuong gap
    out = [k for k in keys if any(fnmatch.fnmatchcase(k, pat) for pat in COPY_VARS)]
    out += [pat for pat in COPY_VARS if "*" not in pat and pat not in out]
    return sorted(set(out))
PORT_LO, PORT_HI = (int(x) for x in (ENV("WHITESEC_ONBOARD_PORTS", "8101-8199").split("-") + ["8199"])[:2])
PUBLIC_HOST = ENV("WHITESEC_ONBOARD_HOST", "192.168.12.200")     # nginx Server chuyen tiep cong -> Pipeline
BIND_IP = ENV("WHITESEC_ONBOARD_BIND_IP", "192.168.12.201")       # container chay tren Pipeline (runner aiws-deploy)
STATE_DIR = Path(ENV("WHITESEC_ONBOARD_DIR", str(Path.home() / "whitesec-onboard")))
MAX_ZIP, MAX_TOTAL, MAX_FILE, MAX_FILES = 150 * 2**20, 400 * 2**20, 20 * 2**20, 8000
BATCH_FILES, BATCH_BYTES = 250, 12 * 2**20
# 28/11f-5: LUON bo (VCS, thu vien cai lai duoc, cache IDE) - khong bao gio dua vao repo
ALWAYS_SKIP = {".git", ".hg", ".svn", "node_modules", "bower_components", "venv", ".venv", "__pycache__", ".mypy_cache",
               ".pytest_cache", ".tox", ".idea", ".vscode", ".pnpm-store", "__MACOSX"}
# Thu muc build / cache: CHI dung khi du an KHONG co .gitignore (co .gitignore -> theo .gitignore cua tac gia)
BUILD_DEFAULT = {"dist", "build", "out", ".output", ".next", ".nuxt", ".turbo", ".cache", ".parcel-cache", ".vercel",
                 ".svelte-kit", ".angular", ".nyc_output", ".expo", ".terraform", ".serverless", "target", "coverage", ".gradle"}
SKIP_DIRS = ALWAYS_SKIP | BUILD_DEFAULT     # giu ten cu cho code khac
SKIP_FILES = {".DS_Store", "Thumbs.db"}
# 28/11f-5: file bi mat (.env, .env.local, .env.vps...) LUON bo - bi mat dua vao bien CI/CD, khong vao repo. Giu ban mau .example/.sample/.template
SECRET_RE = re.compile(r"^\.env(\..+)?$")
SECRET_OK = re.compile(r"\.(example|sample|template|dist)$")


def is_secret(name):
    return bool(SECRET_RE.match(name)) and not SECRET_OK.search(name)
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{1,58}[A-Za-z0-9]$")


# ------------------------------------------------------------------------------------------------ GitLab
class GitlabError(Exception):
    def __init__(self, status, msg):
        super().__init__(msg)
        self.status = status


def gl(method, path, body=None, timeout=20):
    url, token = ENV("GITLAB_URL", "").rstrip("/"), ENV("GITLAB_API_TOKEN", "")
    if not url or not token:
        raise GitlabError(0, "máy chủ chưa cấu hình GITLAB_URL / GITLAB_API_TOKEN")
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"{url}/api/v4{path}", data=data, method=method,
                                 headers={"PRIVATE-TOKEN": token, "Content-Type": "application/json", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        try:
            m = json.loads(e.read() or b"{}")
            msg = m.get("message") or m.get("error") or e.reason
        except Exception:  # noqa: BLE001
            msg = e.reason
        raise GitlabError(e.code, f"GitLab {e.code}: {msg}") from None
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise GitlabError(0, f"không gọi được GitLab ({e})") from None


def q(p):
    return urllib.parse.quote(str(p), safe="")


# ------------------------------------------------------------------------------------------------ doc ZIP
def slug(name):
    s = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return s[:60] or "du-an"


def _glob_re(pat):
    out, i = [], 0
    while i < len(pat):
        c = pat[i]
        if pat.startswith("**/", i):
            out.append("(?:.*/)?"); i += 3; continue
        if pat.startswith("/**", i) and i + 3 == len(pat):
            out.append("/.*"); i += 3; continue
        if pat.startswith("**", i):
            out.append(".*"); i += 2; continue
        if c == "*":
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "[":
            j = pat.find("]", i + 1)
            if j > i:
                body = pat[i + 1:j].replace("\\", "\\\\")
                out.append("[" + ("^" + body[1:] if body.startswith("!") else body) + "]"); i = j + 1; continue
            out.append(re.escape(c))
        else:
            out.append(re.escape(c))
        i += 1
    return "".join(out)


def gitignore_rules(text):
    """.gitignore (chi file o thu muc goc) -> [(regex, phu_dinh, chi_thu_muc, mau_goc)]. Ho tro * ** ? [..] ! / dau-cuoi."""
    rules = []
    for raw in (text or "").splitlines():
        line = raw.rstrip()
        if not line or line.startswith("#"):
            continue
        neg = line.startswith("!")
        if neg:
            line = line[1:]
        if line.startswith("\\"):
            line = line[1:]
        dironly = line.endswith("/")
        line = line.rstrip("/")
        if not line:
            continue
        anchored = "/" in line
        line = line.lstrip("/")
        rx = _glob_re(line)
        rules.append((re.compile(("" if anchored else "(?:.*/)?") + rx + "$"), neg, dironly, raw.strip()))
    return rules


def gitignored(path, rules):
    """-> (bi_bo, phan_khop): thu muc cha bi bo -> ca file bi bo (giong git, khong 'cuu' lai duoc file trong thu muc da bo)."""
    parts = path.split("/")
    for k in range(1, len(parts)):
        d = "/".join(parts[:k]); hit = None
        for rx, neg, _dir, _raw in rules:
            if rx.match(d):
                hit = not neg
        if hit:
            return True, d
    hit = None
    for rx, neg, dironly, _raw in rules:
        if not dironly and rx.match(path):
            hit = not neg
    return bool(hit), path


def read_zip(data, filtered=False):
    """-> (files {duong dan: bytes}, info). Bo 1 thu muc goc chung (vd 'terrarium-shop-main/').
    filtered=True: ZIP do Dashboard nen tu thu muc (da loc theo .gitignore + nguoi dung chon 'Giu lai') -> chi bo ALWAYS_SKIP.
    filtered=False (tai .zip): co .gitignore o goc -> theo .gitignore; khong co -> bo BUILD_DEFAULT."""
    if len(data) > MAX_ZIP:
        raise HTTPException(status_code=413, detail=f"ZIP quá {MAX_ZIP // 2**20} MB (bỏ dữ liệu / file media lớn khỏi mã nguồn)")
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise HTTPException(status_code=400, detail="File không phải ZIP hợp lệ") from None
    ents = []
    for i in z.infolist():
        if i.is_dir():
            continue
        p = PurePosixPath(i.filename.replace("\\", "/"))
        if p.is_absolute() or ".." in p.parts or not p.parts:
            raise HTTPException(status_code=400, detail=f"Đường dẫn không an toàn trong ZIP: {i.filename[:120]}")
        ents.append((p, i))
    tops = {p.parts[0] for p, _ in ents}
    root = tops.pop() if len(tops) == 1 and all(len(p.parts) > 1 for p, _ in ents) else None
    rel = lambda p: "/".join(p.parts[1:] if root else p.parts)   # noqa: E731
    rules, mode = None, "da_loc" if filtered else "mac_dinh"
    if not filtered:
        gi = next((i for p, i in ents if rel(p) == ".gitignore"), None)
        if gi is not None:
            rules, mode = gitignore_rules(z.read(gi).decode("utf-8", "replace")), "gitignore"
    files, total, groups, big, nskip = {}, 0, {}, [], 0

    def skip(key, why, size):
        g = groups.setdefault(key, {"duong_dan": key, "ly_do": why, "so_file": 0, "byte": 0}); g["so_file"] += 1; g["byte"] += size

    for p, i in ents:
        r = rel(p); parts = r.split("/")
        a = next((k for k in range(len(parts) - 1) if parts[k] in ALWAYS_SKIP), None)
        if a is not None:
            skip("/".join(parts[:a + 1]), "luon_bo", i.file_size); nskip += 1; continue
        if parts[-1] in SKIP_FILES:
            nskip += 1; continue
        if is_secret(parts[-1]):
            skip(r, "bi_mat", i.file_size); nskip += 1; continue
        if rules is not None:
            bad, key = gitignored(r, rules)
            if bad:
                skip(key, "gitignore", i.file_size); nskip += 1; continue
        elif not filtered:
            b = next((k for k in range(len(parts) - 1) if parts[k] in BUILD_DEFAULT), None)
            if b is not None:
                skip("/".join(parts[:b + 1]), "mac_dinh", i.file_size); nskip += 1; continue
        if i.file_size > MAX_FILE:
            big.append(r[:200]); continue
        total += i.file_size
        if total > MAX_TOTAL or len(files) >= MAX_FILES:
            raise HTTPException(status_code=413, detail=f"Mã nguồn quá lớn (tối đa {MAX_FILES} file / {MAX_TOTAL // 2**20} MB sau khi lọc)")
        files[r] = z.read(i)
    if not files:
        raise HTTPException(status_code=400, detail="ZIP không có file nào (sau khi bỏ .git, node_modules, thư mục build…)")
    gl_ = sorted(groups.values(), key=lambda g: -g["byte"])
    return files, {"so_file": len(files), "tong_byte": total, "thu_muc_goc_bo_di": root, "cach_loc": mode,
                   "bo_qua": {"thu_muc": [g["duong_dan"] for g in gl_][:40], "nhom": gl_[:40], "so_file": nskip, "qua_lon": big[:20]}}


# ------------------------------------------------------------------------------------------------ nhan dien + sinh file
def _txt(files, name):
    b = files.get(name)
    return "" if b is None else (b if isinstance(b, str) else b.decode("utf-8", "replace"))


# ------------------------------------------------------------------------------------------------ 28/11j: nhan dien app (ca monorepo / thu muc con)
ENV_EXAMPLES = (".env.example", ".env.sample", ".env.template", ".env.local.example", ".env.production.example", ".env.dist")
ENV_SKIP = {"PORT", "NODE_ENV", "HOSTNAME", "NEXT_TELEMETRY_DISABLED"}
NODE_SERVER_DEPS = ("express", "fastify", "koa", "@nestjs/core", "@hapi/hapi", "hono")


def _json(files, name):
    try:
        return json.loads(_txt(files, name) or "{}")
    except ValueError:
        return {}


def _pkg_deps(pkg):
    return {**(pkg.get("dependencies") or {}), **(pkg.get("devDependencies") or {})}


def _dockerfile_ok(text):
    """Dockerfile hop le toi thieu: co dong FROM rieng; khong phai ca file 1 dong voi '\\n' dang chu (vd terrarium apps/web)."""
    if not re.search(r"^\s*FROM\s+\S+", text or "", re.M | re.I):
        return False
    return not (text.count("\n") <= 1 and "\\n" in text)


def env_keys(files, app_dir=""):
    """Ten bien moi truong app can: .env.example... (goc + thu muc app) + turbo.json tasks.*.env. Chi TEN, khong gia tri."""
    keys = []
    for d in dict.fromkeys(["", app_dir]):
        for n in ENV_EXAMPLES:
            for line in _txt(files, f"{d}/{n}" if d else n).splitlines():
                m = re.match(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=", line)
                if m:
                    keys.append(m.group(1))
    for t in (_json(files, "turbo.json").get("tasks") or _json(files, "turbo.json").get("pipeline") or {}).values():
        if isinstance(t, dict):
            keys += [k for k in (t.get("env") or []) if isinstance(k, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k)]
    return [k for k in dict.fromkeys(keys) if k not in ENV_SKIP][:120]


def _pkg_manager(files, d=""):   # 29/11h: d = thu muc app (khong phai monorepo) -> lockfile cua thu muc do
    if d:
        files = {k[len(d) + 1:]: v for k, v in files.items() if k.startswith(d + "/")}
    if "pnpm-lock.yaml" in files:
        return "pnpm", "corepack enable && pnpm install --frozen-lockfile", "pnpm"
    if "yarn.lock" in files:
        return "yarn", "corepack enable && yarn install --frozen-lockfile", "yarn"
    return "npm", ("npm ci" if "package-lock.json" in files else "npm install") + " --no-audit --no-fund", "npm run"


def _node_app(files):
    """-> (app_dir, pkg, mono) hoac None. mono = workspaces / pnpm-workspace / turbo o goc."""
    root = _json(files, "package.json") if "package.json" in files else None
    mono = bool(root and root.get("workspaces")) or "pnpm-workspace.yaml" in files or "turbo.json" in files
    subs = [k[:-len("/package.json")] for k in files if k.endswith("/package.json") and k.count("/") <= 3
            and not any(p.startswith(".") for p in k.split("/"))]
    if root is not None and not mono:
        return "", root, False
    best, score = None, -1.0
    for d in subs:
        pkg = _json(files, f"{d}/package.json"); dp = _pkg_deps(pkg); sc = pkg.get("scripts") or {}
        s = 3 if "next" in dp else 2 if ("vite" in dp or "react-scripts" in dp or any(x in dp for x in NODE_SERVER_DEPS)) else 0
        s += (1 if "start" in sc or "build" in sc else 0) + (0.5 if d.startswith("apps/") else 0) + (0.3 if re.search(r"web|front|client|site", d) else 0)
        if s > score:
            best, score = d, s
    if best is not None and score >= 1:
        return best, _json(files, f"{best}/package.json"), mono
    return ("", root, mono) if root is not None else None


def _next_standalone(files, d):
    for ext in ("js", "mjs", "ts", "cjs"):
        t = _txt(files, f"{d}/next.config.{ext}" if d else f"next.config.{ext}")
        if t and re.search(r"output\s*:\s*['\"]standalone['\"]", t):
            return True
    return False


def _gen_node(files, d, pkg, mono):
    """Sinh Dockerfile cho app Node (Next standalone / Next / Vite tinh / server Node). -> (stack, port, df, confirmed, notes)"""
    pm, install, run = _pkg_manager(files, "" if mono else d)   # 29/11h
    dp, sc = _pkg_deps(pkg), pkg.get("scripts") or {}
    name = pkg.get("name") or (d.split("/")[-1] if d else "app")
    root_pkg = _json(files, "package.json")
    turbo = mono and "turbo.json" in files and "turbo" in _pkg_deps(root_pkg)
    wd = f"/repo/{d}" if d else "/repo"
    iwd = "/repo" if mono else wd   # 29/11h: thu muc con (khong monorepo) -> cai goi trong thu muc app
    build = (f"cd /repo && npx turbo run build --filter={name}" if turbo else f"{run} build") if ("build" in sc or turbo) else ("npx next build" if "next" in dp else "")
    head = (f"# Sinh boi Dashboard AI WhiteSec CI (28/11j) - nhan dien: {'monorepo ' if mono else ''}{d or '.'}\n"
            f"# File env cua app (bien File AIWS_APP_ENV tren GitLab) duoc gan luc build qua BuildKit secret (khong nam trong image).\n"
            f"FROM node:20-alpine AS build\nRUN apk add --no-cache libc6-compat openssl\nENV NEXT_TELEMETRY_DISABLED=1 TURBO_TELEMETRY_DISABLED=1\n"
            f"WORKDIR /repo\nCOPY . .\nWORKDIR {iwd}\nRUN {install}\nWORKDIR {wd}\n")   # 29/11h
    secret = f"RUN --mount=type=secret,id=appenv,target={wd}/.env.production,required=false {build}\n" if build else ""
    notes = []
    if any(x in dp for x in ("prisma", "@prisma/client")):
        notes.append("Prisma: client được sinh khi cài / build. Migration KHÔNG tự chạy - chạy `prisma migrate deploy` trên CSDL của app khi cần.")
    if "next" in dp and _next_standalone(files, d):
        df = head + secret + (
            "RUN set -e; S=.next/standalone; D=$S; if [ -f \"$S/" + (d + "/" if d else "") + "server.js\" ]; then D=\"$S/" + (d if d else "") + "\"; fi; \\\n"
            "    mkdir -p \"$D/.next\"; cp -r .next/static \"$D/.next/static\"; if [ -d public ]; then cp -r public \"$D/public\"; fi; \\\n"
            "    for P in /repo/node_modules/.prisma " + (f"{wd}/node_modules/.prisma" if d else "") + "; do if [ -d \"$P\" ]; then mkdir -p \"$D/node_modules\"; cp -r \"$P\" \"$D/node_modules/\"; fi; done; \\\n"
            "    echo \"${D#$S}\" > \"$S/.aiws_app_dir\"\n"
            "FROM node:20-alpine\nRUN apk add --no-cache libc6-compat openssl && adduser -D -u 10001 web\nWORKDIR /app\n"
            "ENV NODE_ENV=production PORT=3000 HOSTNAME=0.0.0.0 NEXT_TELEMETRY_DISABLED=1\n"
            f"COPY --from=build --chown=web {wd}/.next/standalone ./\nUSER web\nEXPOSE 3000\n"
            "CMD [\"sh\", \"-c\", \"cd \\\"/app$(cat /app/.aiws_app_dir)\\\" && exec node server.js\"]\n")
        return "Next.js (standalone" + (f", {d}" if d else "") + ")", 3000, df, True, notes
    if "next" in dp:
        df = head + secret + "ENV NODE_ENV=production PORT=3000\nEXPOSE 3000\nCMD [\"npx\", \"next\", \"start\", \"-p\", \"3000\", \"-H\", \"0.0.0.0\"]\n"
        return "Next.js" + (f" ({d})" if d else ""), 3000, df, True, notes + ["Next.js không bật output: 'standalone' → image giữ cả node_modules (lớn hơn). Bật standalone trong next.config để image gọn."]
    if "vite" in dp or "react-scripts" in dp:
        out = "build" if "react-scripts" in dp else "dist"
        df = head + secret + f"FROM nginx:1.27-alpine\nCOPY --from=build {wd}/{out} /usr/share/nginx/html\nEXPOSE 80\n"
        return ("Vite" if "vite" in dp else "Create React App") + " (web tĩnh" + (f", {d}" if d else "") + ")", 80, df, bool(build), notes + [
            f"Web tĩnh: build ra {out}/ rồi phục vụ bằng nginx; biến VITE_* / REACT_APP_* lấy từ AIWS_APP_ENV lúc build."]
    start = f"{run} start" if "start" in sc else ("node " + (pkg.get("main") or "index.js"))
    df = head + secret + f"ENV NODE_ENV=production PORT=3000\nEXPOSE 3000\nCMD {json.dumps(['sh', '-c', start])}\n"
    srv = any(x in dp for x in NODE_SERVER_DEPS)
    return "Node.js" + (f" ({d})" if d else ""), 3000, df, srv and "start" in sc, notes + ["Ứng dụng phải nghe cổng từ biến PORT (=3000)."]


def detect(files):   # 28/11k: + nhan dien CSDL app (det['csdl'])
    det = _detect0(files)
    try:
        det["csdl"] = appdb.detect(files, det)
    except Exception:  # noqa: BLE001
        det["csdl"] = None
    try:                # 29/11s: kiem Dockerfile co san (CMD / COPY / EXPOSE), MongoDB, du lieu mau
        san_sang.hau_kiem(files, det, _detect0, appdb.detect)
    except Exception as e:  # noqa: BLE001
        det["notes"] = det.get("notes", []) + [f"Không kiểm tra được mức sẵn sàng triển khai ({type(e).__name__}: {e})"[:300]]
    return det


def _detect0(files):
    """-> {stack, app_port, health, dockerfile: 'co_san'|'sinh'|None, confirmed, notes[], dockerfile_text?, app_dir, env_keys[]}"""
    names = set(files)
    notes = []
    if "Dockerfile" in names and _dockerfile_ok(_txt(files, "Dockerfile")):
        df = _txt(files, "Dockerfile")
        m = re.search(r"^\s*EXPOSE\s+(\d{2,5})", df, re.M | re.I)
        base = {"stack": "Docker (có sẵn Dockerfile)", "health": "/", "dockerfile": "co_san", "app_dir": "", "env_keys": env_keys(files)}
        if m:
            return {**base, "app_port": int(m.group(1)), "confirmed": True,
                    "notes": ["Dùng Dockerfile của dự án; kiểm tra đường dẫn kiểm tra sống (HEALTH_PATH, mặc định /) trong deploy.sh."]}
        return {**base, "app_port": 8000, "confirmed": False,
                "notes": ["Dockerfile không có EXPOSE: đã đoán cổng 8000 - sửa APP_PORT trong deploy.sh rồi đặt AIWS_DEPLOY_CONFIRMED=1."]}
    if "Dockerfile" in names:
        notes.append("Dockerfile ở thư mục gốc không hợp lệ (không có dòng FROM / cả file một dòng) → Dashboard sinh Dockerfile mới thay thế.")
    broken = [k for k in names if k.endswith("/Dockerfile") and not _dockerfile_ok(_txt(files, k))]
    if broken:
        notes.append(f"Bỏ qua Dockerfile hỏng: {', '.join(sorted(broken)[:3])} (cả file một dòng, '\\n' dạng chữ).")
    app = _node_app(files)
    if app is not None:
        d, pkg, mono = app
        stack, port, df, ok, n2 = _gen_node(files, d, pkg, mono)
        return {"stack": stack, "app_port": port, "health": "/", "dockerfile": "sinh", "confirmed": ok, "notes": notes + n2,
                "dockerfile_text": df, "app_dir": d, "env_keys": env_keys(files, d)}
    res = _detect_other(files)
    res.setdefault("app_dir", ""); res["env_keys"] = env_keys(files)
    res["notes"] = notes + res["notes"]
    return res


def _detect_other(files):
    names = set(files)
    notes = []
    req = _txt(files, "requirements.txt").lower() + _txt(files, "pyproject.toml").lower()
    if req or "manage.py" in names:
        port = 8000
        if "manage.py" in names or "django" in req:
            proj = next((k.split("/")[0] for k in names if k.endswith("/wsgi.py") and k.count("/") == 1), "config")
            cmd = ["gunicorn", f"{proj}.wsgi:application", "--bind", f"0.0.0.0:{port}"]
            stack, extra = "Python · Django", "gunicorn"
            notes.append("Django: kiểm tra ALLOWED_HOSTS, collectstatic, migrate và CSDL.")
        elif "fastapi" in req:
            mod = next((k[:-3].replace("/", ".") for k in ("main.py", "app/main.py", "app.py") if k in names), "main")
            cmd, stack, extra = ["uvicorn", f"{mod}:app", "--host", "0.0.0.0", "--port", str(port)], "Python · FastAPI", "uvicorn"
        elif "flask" in req:
            app = "app:create_app()" if "app/__init__.py" in names else "app:app"
            cmd, stack, extra = ["gunicorn", "--bind", f"0.0.0.0:{port}", app], "Python · Flask", "gunicorn"
            notes.append("Flask: đã đoán đối tượng ứng dụng là " + app + " - sửa nếu khác.")
        else:
            cmd, stack, extra = ["python", "main.py"], "Python", ""
            notes.append("Không nhận ra framework web: đã đoán `python main.py` cổng 8000.")
        inst = "COPY requirements.txt .\nRUN pip install --no-cache-dir -r requirements.txt" if "requirements.txt" in names else "COPY . .\nRUN pip install --no-cache-dir ."
        df = (f"# Sinh boi Dashboard AI WhiteSec CI (28/11) - BAN NHAP, kiem tra truoc khi dung\nFROM python:3.11-slim\nWORKDIR /app\n{inst}\n"
              f"{'RUN pip install --no-cache-dir ' + extra if extra else ''}\nCOPY . .\nRUN useradd --create-home --uid 10001 web && chown -R web /app\n"
              f"USER web\nEXPOSE {port}\nCMD {json.dumps(cmd)}\n")
        return {"stack": stack, "app_port": port, "health": "/", "dockerfile": "sinh", "confirmed": False, "notes": notes, "dockerfile_text": df}
    if "pom.xml" in names or "build.gradle" in names or "build.gradle.kts" in names:
        port = 8080
        if "pom.xml" in names:
            build_img, build = "maven:3.9-eclipse-temurin-17", "RUN mvn -q -DskipTests package"
            jar = "target/*.jar"
        else:
            build_img, build = "gradle:8-jdk17", "RUN gradle --no-daemon -q bootJar || gradle --no-daemon -q build -x test"
            jar = "build/libs/*.jar"
        df = (f"# Sinh boi Dashboard AI WhiteSec CI (28/11) - BAN NHAP, kiem tra truoc khi dung\nFROM {build_img} AS build\nWORKDIR /src\nCOPY . .\n{build}\n"
              f"FROM eclipse-temurin:17-jre\nWORKDIR /app\nCOPY --from=build /src/{jar} /app/\nRUN useradd --create-home --uid 10001 web\nUSER web\n"
              f"EXPOSE {port}\nCMD [\"sh\", \"-c\", \"java -jar /app/$(ls /app | grep -v plain | head -1)\"]\n")
        notes.append("Java: đã đoán Spring Boot / jar chạy được, cổng 8080.")
        return {"stack": "Java (Maven/Gradle)", "app_port": port, "health": "/", "dockerfile": "sinh", "confirmed": False, "notes": notes, "dockerfile_text": df}
    if "composer.json" in names or any(k.endswith(".php") for k in names):
        df = ("# Sinh boi Dashboard AI WhiteSec CI (28/11) - BAN NHAP, kiem tra truoc khi dung\nFROM php:8.2-apache\nCOPY . /var/www/html/\n"
              "RUN chown -R www-data:www-data /var/www/html\nEXPOSE 80\n")
        notes.append("PHP: chạy bằng Apache, chưa cài composer / extension CSDL.")
        return {"stack": "PHP", "app_port": 80, "health": "/", "dockerfile": "sinh", "confirmed": False, "notes": notes, "dockerfile_text": df}
    return {"stack": "Không nhận ra", "app_port": None, "health": "/", "dockerfile": None, "confirmed": False,
            "notes": ["Không có Dockerfile và không nhận ra Node / Python / Java / PHP: deploy.sh chỉ báo 'chưa cấu hình triển khai'."]}


def deploy_sh(det, stg, prod):   # 28/11k: + Prisma migrate / db push truoc khi chay app
    sh, blk, a = _deploy_sh0(det, stg, prod), appdb.prisma_block(det), 'NAME="$P-$ENV"\n'
    sh = sh.replace(a, blk + a, 1) if blk and a in sh else sh
    return san_sang.deploy_sh_v2(sh, det)   # 29/11s


def _deploy_sh0(det, stg, prod):
    if det["app_port"] is None:
        return ("#!/usr/bin/env bash\n# Sinh boi Dashboard AI WhiteSec CI (28/11): CHUA CAU HINH TRIEN KHAI.\n"
                "# Them Dockerfile + viet lai file nay theo mau ci/templates/deploy.example.sh cua AI-WhiteSec-Ci.\n"
                f"# Cong da cap: staging {stg}, production {prod} (tren {BIND_IP}).\n"
                "echo \"Du an chua cau hinh trien khai (deploy.sh mau do Dashboard sinh). Them Dockerfile va sua deploy.sh roi push lai.\"\nexit 1\n")
    head = (f"#!/usr/bin/env bash\n# deploy.sh sinh boi Dashboard AI WhiteSec CI (28/11) tu mau ci/templates/deploy.example.sh.\n"
            f"# Stack nhan ra: {det['stack']}{' (thu muc ' + det['app_dir'] + ')' if det.get('app_dir') else ''}. {'Da xac nhan (Dockerfile co san / sinh theo mau da kiem).' if det['confirmed'] else 'BAN NHAP: kiem tra Dockerfile, APP_PORT, HEALTH_PATH roi doi AIWS_DEPLOY_CONFIRMED=1.'}\n"
            f"#   ./deploy.sh staging | production   (runner tag aiws-deploy, chi mo cong tren IP WireGuard, khong 0.0.0.0)\n"
            f"AIWS_DEPLOY_CONFIRMED={1 if det['confirmed'] else 0}\n"
            f"STAGING_PORT=${{STAGING_PORT:-{stg}}}\nPROD_PORT=${{PROD_PORT:-{prod}}}\nDEPLOY_BIND_IP=${{DEPLOY_BIND_IP:-{BIND_IP}}}\n"
            f"APP_PORT=${{APP_PORT:-{det['app_port']}}}\nHEALTH_PATH=${{HEALTH_PATH:-{det['health']}}}\n"
            f"# Bien moi truong app can (tu .env.example / turbo.json). Gia tri: bien File AIWS_APP_ENV_STAGING / AIWS_APP_ENV_PRODUCTION (hoac AIWS_APP_ENV) tren GitLab.\n"
            f"REQUIRED_ENV=\"{' '.join(det.get('env_keys') or [])}\"\n"
            "if [ \"$AIWS_DEPLOY_CONFIRMED\" != 1 ]; then\n"
            "  echo \"deploy.sh la BAN NHAP do Dashboard sinh - chua ai xac nhan. Kiem tra Dockerfile / APP_PORT / HEALTH_PATH,\"\n"
            "  echo \"doi AIWS_DEPLOY_CONFIRMED=1 trong deploy.sh, commit len develop (pipeline moi se len staging).\"\n  exit 1\nfi\n")
    body = r'''set -euo pipefail
ENV=${1:?Dung: $0 staging|production}
case "$ENV" in
  staging)    PORT=$STAGING_PORT; EF="${AIWS_APP_ENV_STAGING:-${AIWS_APP_ENV:-}}" ;;
  production) PORT=$PROD_PORT;    EF="${AIWS_APP_ENV_PRODUCTION:-${AIWS_APP_ENV:-}}" ;;
  *) echo "Moi truong khong hop le: $ENV"; exit 2 ;;
esac
# 28/11j: cau hinh app = 1 bien kieu File tren GitLab (Settings > CI/CD > Variables). Khong co -> dung, liet ke khoa can dien.
if [ -n "$REQUIRED_ENV" ] && { [ -z "$EF" ] || [ ! -s "$EF" ]; }; then
  echo "Chua co cau hinh moi truong cho $ENV. Tao bien kieu FILE ten AIWS_APP_ENV_${ENV^^} (hoac AIWS_APP_ENV dung chung) tren GitLab,"
  echo "noi dung dang KHOA=gia_tri (khong dau nhay), gom cac khoa sau roi bam Retry job nay:"
  for k in $REQUIRED_ENV; do echo "  $k="; done
  exit 1
fi
ENV_ARGS=(); BUILD_ARGS=()
if [ -n "$EF" ] && [ -s "$EF" ]; then
  MISSING=""; for k in $REQUIRED_ENV; do grep -qE "^[[:space:]]*(export[[:space:]]+)?$k=" "$EF" || MISSING="$MISSING $k"; done
  [ -n "$MISSING" ] && echo "Canh bao: file cau hinh $ENV thieu:$MISSING (van tiep tuc)"
  CLEAN=$(mktemp); trap 'rm -f "$CLEAN"' EXIT     # docker --env-file khong bo dau nhay / export
  sed -E -e 's/^[[:space:]]*export[[:space:]]+//' -e '/^[[:space:]]*(#|$)/d' -e "s/^([A-Za-z_][A-Za-z0-9_]*)=[\"'](.*)[\"'][[:space:]]*$/\1=\2/" "$EF" > "$CLEAN"
  ENV_ARGS=(--env-file "$CLEAN"); BUILD_ARGS=(--secret "id=appenv,src=$EF")
fi
BIND=$DEPLOY_BIND_IP
P=$(echo "${CI_PROJECT_NAME:-app}" | tr '[:upper:]' '[:lower:]' | tr -c 'a-z0-9_.\n-' '-')
SHA=${CI_COMMIT_SHORT_SHA:-local}
STAGING_IMG="$P:staging-$SHA"
if [ "$ENV" = staging ]; then
  DOCKER_BUILDKIT=1 docker build "${BUILD_ARGS[@]}" --label "aiws.commit=${CI_COMMIT_SHA:-}" --label "aiws.run=${AIWS_RUN_ID:-}" -t "$STAGING_IMG" .
  IMG="$STAGING_IMG"
else
  docker image inspect "$STAGING_IMG" >/dev/null 2>&1 || {
    echo "Chua co anh $STAGING_IMG (commit nay chua len staging tren may nay) - khong deploy production"; exit 1; }
  IMG="$P:production-$SHA"
  docker tag "$STAGING_IMG" "$IMG"
fi
NAME="$P-$ENV"
PREV=$(docker inspect -f '{{.Config.Image}}' "$NAME" 2>/dev/null || true)
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" --restart unless-stopped -p "$BIND:$PORT:$APP_PORT" "${ENV_ARGS[@]}" \
  --label "aiws.env=$ENV" --label "aiws.commit=${CI_COMMIT_SHA:-}" "$IMG" >/dev/null
for i in $(seq 1 45); do
  if curl -fsS -m 3 -o /dev/null "http://$BIND:$PORT$HEALTH_PATH"; then echo "$ENV: $IMG chay o http://$BIND:$PORT"; exit 0; fi
  sleep 2
done
echo "$ENV: ung dung khong tra loi - quay lai ban truoc (${PREV:-khong co})"
docker logs --tail 40 "$NAME" || true
docker rm -f "$NAME" >/dev/null 2>&1 || true
[ -n "$PREV" ] && docker run -d --name "$NAME" --restart unless-stopped -p "$BIND:$PORT:$APP_PORT" "${ENV_ARGS[@]}" "$PREV" >/dev/null
exit 1
'''
    return head + body


def gitlab_ci(stg, prod):
    return (f"# .gitlab-ci.yml sinh boi Dashboard AI WhiteSec CI (28/11) tu mau ci/templates/target-project.gitlab-ci.yml.\n"
            f"# Quet (Semgrep CE || CodeBERT -> Gate 5x5) o moi push; Gate sau duyet PASS/INFO -> deploy-staging; nhanh main -> bam tay production.\n"
            f"include:\n  - project: \"{GROUP}/ai-whitesec-ci\"\n    ref: main\n    file: \"/ci/pipeline1-orchestrator.yml\"\n\n"
            f"dispatch-worker:\n  extends: .aiws-dispatch\n  trigger:\n    include:\n      - project: \"{GROUP}/ai-whitesec-ci\"\n"
            f"        ref: main\n        file: \"/ci/pipeline2-worker.yml\"\n\n"
            f"variables:\n  AIWS_STAGING_URL: \"http://{PUBLIC_HOST}:{stg}\"\n  AIWS_PROD_URL: \"http://{PUBLIC_HOST}:{prod}\"\n\n"
            f"deploy-staging:\n  extends: .aiws-deploy-staging\n\ndeploy-production:\n  extends: .aiws-deploy-production\n")


DOCKERIGNORE = ".git\nnode_modules\n**/node_modules\n.next\n**/.next\n.turbo\n**/.turbo\ndist\ncoverage\n.env\n.env.*\n!.env.example\n*.log\n"


def gen_files(name, det, stg, prod, info, who, sha, version_id, files):
    """File Dashboard sinh / gan vao repo (.gitlab-ci.yml, deploy.sh, AIWS_ONBOARD.md, Dockerfile + .dockerignore neu sinh)."""
    gen = {".gitlab-ci.yml": gitlab_ci(stg, prod).encode(), "deploy.sh": deploy_sh(det, stg, prod).encode(),
           "AIWS_ONBOARD.md": guide_md(name, det, stg, prod, info, who, sha, version_id).encode()}
    if det["dockerfile"] in ("sinh", "va"):   # 29/11s: 'va' = Dockerfile co san + CMD Dashboard them
        gen["Dockerfile"] = det["dockerfile_text"].encode()
        if det["dockerfile"] == "sinh" and ".dockerignore" not in files:
            gen[".dockerignore"] = DOCKERIGNORE.encode()
    if det.get("dockerfile_aiws"):   # 29/11t: Dockerfile du phong - deploy.sh dung khi Dockerfile du an build loi / thieu lenh chay
        gen["Dockerfile.aiws"] = det["dockerfile_aiws"].encode()
    return gen


def guide_md(name, det, stg, prod, info, who, sha, version_id):
    st = "đã xác nhận" if det["confirmed"] else ("bản nháp (AIWS_DEPLOY_CONFIRMED=0)" if det["app_port"] else "chưa cấu hình")
    notes = "\n".join(f"- {n}" for n in det["notes"])
    return (f"# {name}\n\nDự án được đưa lên GitLab CI từ Dashboard AI WhiteSec CI ngày {time.strftime('%d/%m/%Y %H:%M')} bởi `{who}`"
            f"{f' (bản mã của lượt quét version #{version_id}, SHA-256 ZIP {sha[:12]}…)' if version_id else f' (SHA-256 ZIP {sha[:12]}…)'}.\n\n"
            f"## Luồng\n\n```\npush develop → quét (Semgrep CE ‖ CodeBERT → Gate 5×5) → duyệt trên Dashboard → Staging http://{PUBLIC_HOST}:{stg}\n"
            f"merge develop → main → quét → Staging → ▶ Duyệt lên Production (Dashboard) → http://{PUBLIC_HOST}:{prod}\n```\n\n"
            f"## Triển khai\n\n- Stack nhận ra: **{det['stack']}**. Dockerfile: {'có sẵn' if det['dockerfile'] == 'co_san' else 'do Dashboard sinh (bản nháp)' if det['dockerfile'] == 'sinh' else 'có sẵn, Dashboard vá thêm lệnh chạy (CMD)' if det['dockerfile'] == 'va' else 'chưa có'}.\n"
            f"- `deploy.sh`: **{st}**. Cổng trong container: {det['app_port'] or '—'}, kiểm tra sống: `{det['health']}`.\n"
            f"- Cổng: staging **{stg}**, production **{prod}** (container trên {BIND_IP}, nginx {PUBLIC_HOST} chuyển tiếp).\n\n"
            + (f"## Cấu hình môi trường của app\n\nTạo biến **kiểu File** trên GitLab (Settings → CI/CD → Variables): `AIWS_APP_ENV_STAGING` và `AIWS_APP_ENV_PRODUCTION` "
               f"(hoặc một `AIWS_APP_ENV` dùng chung), nội dung dạng `KHOA=gia_tri`, không dấu nháy. Thiếu biến này thì `deploy.sh` dừng và liệt kê khóa cần điền.\n"
               f"Biến `NEXT_PUBLIC_*` / `VITE_*` được gắn lúc build (image staging dùng lại cho production); bí mật không nằm trong image.\n\n"
               f"Các khóa đọc từ `.env.example` / `turbo.json` ({len(det.get('env_keys') or [])}): " + ", ".join(f"`{k}`" for k in (det.get("env_keys") or [])) + "\n\n"
               if det.get("env_keys") else "") +
            f"{notes}\n\nBản nháp: kiểm tra Dockerfile / `APP_PORT` / `HEALTH_PATH` trong `deploy.sh`, đổi `AIWS_DEPLOY_CONFIRMED=1`, commit lên `develop`.\n\n"
            f"Mã đưa lên: {info['so_file']} file{'; bỏ thư mục gốc ' + info['thu_muc_goc_bo_di'] if info['thu_muc_goc_bo_di'] else ''}"
            f"{'; bỏ qua: ' + ', '.join(info['bo_qua']['thu_muc']) if info['bo_qua']['thu_muc'] else ''}.\n")


# ------------------------------------------------------------------------------------------------ cong + trang thai
def _state_path():
    STATE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    return STATE_DIR / "projects.json"


def _with_state(fn):
    p = _state_path()
    with open(STATE_DIR / ".lock", "w") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        try:
            st = json.loads(p.read_text()) if p.exists() else {"projects": []}
        except ValueError:
            st = {"projects": []}
        res = fn(st)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(st, ensure_ascii=False, indent=1))
        os.replace(tmp, p)
        return res


def alloc_ports(path):
    def f(st):
        # 28/11f-7: tao lai cung duong dan (repo cu da xoa tren GitLab) -> dung lai cap cong cu (nginx/ufw da mo khong phai mo lai)
        old = next((pr for pr in st["projects"] if pr["path"] == path and pr.get("status") == "xong"), None)
        if old:
            a, b = old["staging_port"], old["prod_port"]
            st["projects"] = [pr for pr in st["projects"] if pr is not old]
            st["projects"].append({"path": path, "staging_port": a, "prod_port": b, "status": "dang_tao", "at": time.time(), "tao_lai": True})
            return a, b
        used = {x for pr in st["projects"] for x in (pr.get("staging_port"), pr.get("prod_port"))} | {8081, 8082}
        for a in range(PORT_LO, PORT_HI, 2):
            if a not in used and a + 1 not in used:
                st["projects"].append({"path": path, "staging_port": a, "prod_port": a + 1, "status": "dang_tao", "at": time.time()})
                return a, a + 1
        raise HTTPException(status_code=507, detail=f"Hết cổng trong dải {PORT_LO}-{PORT_HI}")
    return _with_state(f)


def update_state(path, **kw):
    def f(st):
        for pr in st["projects"]:
            if pr["path"] == path and pr.get("status") == "dang_tao":
                pr.update(kw)
        if kw.get("status") == "huy":
            st["projects"] = [pr for pr in st["projects"] if not (pr["path"] == path and pr.get("status") == "huy")]
    _with_state(f)


# ------------------------------------------------------------------------------------------------ quyen
def _deps():
    from scan_requests import requester, same_origin, LOGIN_REQUIRED  # noqa: PLC0415
    import auth_gate  # noqa: PLC0415
    return requester, same_origin, LOGIN_REQUIRED, auth_gate


_requester, _same_origin, _LOGIN, _ag = _deps()


def _admin(user):
    if _LOGIN and not _ag._is_admin((user or {}).get("username") or ""):
        raise HTTPException(status_code=403, detail="Chỉ tài khoản quản trị được đưa dự án lên GitLab CI")
    return (user or {}).get("username") or (user or {}).get("ip") or "?"


# ------------------------------------------------------------------------------------------------ API
def _pending_dir():
    d = STATE_DIR / "pending"
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    for f in d.glob("*.zip"):                      # phieu cu hon 30 phut
        if time.time() - f.stat().st_mtime > 1800:
            f.unlink(missing_ok=True)
    return d


def _version_sha(version_id):
    """Chi de bao 'dung ban da quet' - loi DB (schema / quyen) KHONG duoc lam hong preview."""
    if not version_id:
        return None
    try:
        return _version_sha_db(version_id)
    except Exception as e:  # noqa: BLE001
        print(f"[onboard] _version_sha({version_id}) bo qua: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
        return None


def _version_sha_db(version_id):
    with orch.db() as conn:
        r = conn.execute("SELECT su.sha256 FROM public.project_versions pv JOIN public.worker_jobs j ON j.id = pv.job_id "
                         "JOIN public.source_uploads su ON su.id = j.upload_id WHERE pv.id = %s", (version_id,)).fetchone()
    return r["sha256"] if r else None


# ------------------------------------------------------------------------------------------------ 28/11i: cap nhat repo co san
KEEP_IN_REPO = (".gitlab-ci.yml", "deploy.sh", "AIWS_ONBOARD.md")    # + Dockerfile neu repo da co: giu ban trong repo (co the da sua tay)


def _git_blob_sha(b):
    return hashlib.sha1(b"blob %d\0" % len(b) + b).hexdigest()


def _repo_tree(pid, ref="develop"):
    out, page = {}, 1
    while page <= 200:
        items = gl("GET", f"/projects/{pid}/repository/tree?ref={q(ref)}&recursive=true&per_page=100&page={page}") or []
        out.update({it["path"]: it["id"] for it in items if it.get("type") == "blob"})
        if len(items) < 100:
            return out
        page += 1
    raise GitlabError(0, "repo quá lớn (> 20.000 file) để so sánh")


def _state_get(path):
    p = _state_path()
    try:
        st = json.loads(p.read_text()) if p.exists() else {"projects": []}
    except (OSError, ValueError):
        return None
    return next((pr for pr in st["projects"] if pr["path"] == path and pr.get("status") == "xong"), None)


def _onboarded(path, pid):
    """Repo do Dashboard tao: co trong projects.json hoac co AIWS_ONBOARD.md tren develop."""
    if _state_get(path):
        return True
    try:
        gl("GET", f"/projects/{pid}/repository/files/AIWS_ONBOARD.md?ref=develop")
        return True
    except GitlabError:
        return False


def _repo_dockerfile_2911h(pid):
    """Dockerfile tren develop (bytes) hoac None."""
    try:
        r = gl("GET", f"/projects/{pid}/repository/files/Dockerfile?ref=develop")
        return base64.b64decode(r.get("content") or "")
    except Exception:  # noqa: BLE001 - khong co / loi doc -> khong tu thay
        return None


def _tu_thay_dockerfile_2911h(pid, det):
    """29/11h: Dockerfile trong repo do Dashboard sinh (dong dau '# Sinh boi Dashboard') va KHAC ban sinh hien tai -> {Dockerfile: moi}.
    Dockerfile nguoi dung tu viet (khong co dong dau do) -> giu nguyen."""
    if det.get("dockerfile") != "sinh" or not det.get("dockerfile_text"):
        return None
    cu, moi = _repo_dockerfile_2911h(pid), det["dockerfile_text"].encode()
    if cu is None or not cu.lstrip().startswith(b"# Sinh boi Dashboard") or cu == moi:
        return None
    det["notes"] = det["notes"] + ["Dockerfile trong repo là bản Dashboard sinh trước đây (đã lỗi thời) → tự thay bằng bản sinh mới."]
    return {"Dockerfile": moi}


def update_plan(pid, files, gen=None, src_dockerfile=False):
    """gen: file sinh lai (tuy chon 'Sinh lai') -> khong giu ban repo cua cac file do. src_dockerfile: ma tai len co Dockerfile hop le."""
    head = gl("GET", f"/projects/{pid}/repository/branches/develop")["commit"]["id"]
    tree = _repo_tree(pid)
    keep = set(KEEP_IN_REPO) | ({"Dockerfile", ".dockerignore", "Dockerfile.aiws"} & set(tree))   # 29/11t: + Dockerfile.aiws
    if gen:
        keep -= set(gen)
        if src_dockerfile:
            keep.discard("Dockerfile")
        files = {**files, **gen}
    them = sorted(k for k in files if k not in tree and k not in keep)
    sua = sorted(k for k in files if k in tree and k not in keep and _git_blob_sha(files[k]) != tree[k])
    xoa = sorted(k for k in tree if k not in files and k not in keep and k != "README.md")
    giu = sorted(k for k in keep if k in tree)
    lech = sorted(k for k in keep if k in files and k in tree and _git_blob_sha(files[k]) != tree[k])
    return {"head": head, "them": them, "sua": sua, "xoa": xoa, "so_them": len(them), "so_sua": len(sua), "so_xoa": len(xoa), "sinh_lai": bool(gen),
            "giu_ban_repo": giu, "ban_tai_len_khac_repo": lech, "so_file_repo": len(tree)}


def plan_for(data, name, version_id=None, filtered=False, regen=False):   # 28/11k: + plan['csdl']
    files, info, det, plan = _plan_for0(data, name, version_id, filtered, regen)
    c = det.get("csdl") or None
    plan["csdl"] = {**c, "tu_cap": appdb.target() is not None} if c else None
    plan["san_sang"] = det.get("san_sang") or []          # 29/11s
    plan["mongo"] = det.get("mongo"); plan["seed"] = det.get("seed"); plan["dockerfile_va"] = det.get("dockerfile_va")
    plan["mysql"] = det.get("mysql"); plan["redis"] = det.get("redis")   # 29/11w
    mk = set(((det.get("mongo") or {}).get("khoa")) or [])
    if plan.get("deploy_trang_thai") == "can_env" and mk and set(plan.get("env_keys") or []) <= mk:
        plan["deploy_trang_thai"] = "da_xac_nhan"         # khoa duy nhat app can la MongoDB -> deploy.sh tu cap
    return files, info, det, plan


def _plan_for0(data, name, version_id=None, filtered=False, regen=False):
    if not NAME_RE.match(name or ""):
        raise HTTPException(status_code=422, detail="Tên dự án 3–60 ký tự: chữ, số, khoảng trắng, . _ -")
    files, info = read_zip(data, filtered)
    det = detect(files)
    path = f"{GROUP}/{slug(name)}"
    exists = None
    che_do, cap_nhat, pj = "tao_moi", None, None
    try:
        pj = gl("GET", f"/projects/{q(path)}")
        exists = True
        che_do = "trung_ten"
        if pj.get("marked_for_deletion_at") or pj.get("marked_for_deletion_on"):    # GitLab xoa tre: repo con giu ten
            det["notes"] = det["notes"] + [f"Repo {path} đã bị xóa nhưng GitLab còn giữ tên tới khi xóa hẳn ({pj.get('marked_for_deletion_on') or pj.get('marked_for_deletion_at')}). "
                                           "Xóa ngay: GitLab → nhóm whitesec-du-an → tab Inactive → dự án → Settings → General → Advanced → Delete project (xóa vĩnh viễn), hoặc đổi tên khác."]
        elif _onboarded(path, pj["id"]):            # 28/11i: repo do Dashboard tao -> CAP NHAT ma len develop thay vi bao trung ten
            st = _state_get(path) or {}
            regen_gen = None
            if regen:       # 28/11j: sinh lai Dockerfile / deploy.sh / .gitlab-ci.yml theo bo nhan dien moi (cong cu cua du an)
                if not (st.get("staging_port") and st.get("prod_port")):
                    raise HTTPException(status_code=409, detail="Không thấy cổng của dự án trong /var/lib/whitesec-onboard/projects.json - không sinh lại được deploy.sh")
                regen_gen = gen_files(name, det, st["staging_port"], st["prod_port"], info, "Dashboard (sinh lại)", hashlib.sha256(data).hexdigest(), version_id, files)
            if not regen_gen:   # 29/11h
                regen_gen = _tu_thay_2911s(pj["id"], det, files)   # 29/11s: + Dockerfile repo loi
            che_do, cap_nhat = "cap_nhat", update_plan(pj["id"], files, regen_gen, det["dockerfile"] == "co_san" and bool(regen))   # 29/11t
            if regen_gen:
                files.update(regen_gen)
            cap_nhat.update({"project_id": pj["id"], "web_url": pj.get("web_url"), "staging_port": st.get("staging_port"), "prod_port": st.get("prod_port")})
    except GitlabError as e:
        exists = False if e.status == 404 else None
        gl_err = str(e) if e.status != 404 else None
        if exists:
            che_do = "trung_ten"
    else:
        gl_err = None
    sha = hashlib.sha256(data).hexdigest()
    vsha = _version_sha(version_id)
    gen = [".gitlab-ci.yml", "deploy.sh", "AIWS_ONBOARD.md"] + (["Dockerfile"] + ([".dockerignore"] if ".dockerignore" not in files else []) if det["dockerfile"] == "sinh" else []) + (["Dockerfile"] if det["dockerfile"] == "va" else []) + (["Dockerfile.aiws"] if det.get("dockerfile_aiws") else [])   # 29/11s/t
    thay = [k for k in (".gitlab-ci.yml", "deploy.sh", "AIWS_ONBOARD.md") if k in files]
    if thay:
        det["notes"] = det["notes"] + [f"Mã nguồn đã có {', '.join(thay)}: sẽ được THAY bằng bản Dashboard sinh (bản gốc vẫn trong ZIP của bạn)."]
    return files, info, det, {
        "version": VERSION, "project_path": path, "ton_tai": exists, "loi_gitlab": gl_err, "stack": det["stack"],
        "dockerfile": det["dockerfile"], "deploy_xac_nhan": det["confirmed"], "deploy_trang_thai":
            (("can_env" if det.get("env_keys") else "da_xac_nhan") if det["confirmed"] else ("ban_nhap" if det["app_port"] else "chua_cau_hinh")),
        "env_keys": det.get("env_keys") or [], "app_dir": det.get("app_dir") or "",
        "app_port": det["app_port"], "ghi_chu": det["notes"], "file_sinh": gen, "ma_nguon": info, "sha256": sha,
        "khop_ban_da_quet": (vsha == sha) if vsha else None, "runners": RUNNERS, "dsn_tu": DSN_FROM, "nhom": GROUP,
        "che_do": che_do, "cap_nhat": cap_nhat}


def _loi_ro(where, e):
    """Loi khong luong truoc -> ghi traceback vao journal + tra chi tiet cho quan tri (thay vi 'HTTP 500' tron)."""
    import traceback  # noqa: PLC0415
    traceback.print_exc(file=sys.stderr)
    sys.stderr.flush()
    msg = f"{type(e).__name__}: {e}"
    if isinstance(e, PermissionError) or (isinstance(e, OSError) and getattr(e, "errno", 0) in (13, 30)):
        msg += f" - tiến trình whitesec-api không ghi được {STATE_DIR} (systemd ReadWritePaths / quyền thư mục)"
    return HTTPException(status_code=500, detail=f"Lỗi ở bước {where}: {msg[:400]}")


@router.post("/api/onboard/preview", dependencies=[Depends(_same_origin)])
async def onboard_preview(file: UploadFile | None = File(default=None), name: str = Form(...), version_id: int | None = Form(default=None),   # 29/11d: file tuy chon
                          loc_san: int = Form(default=0), sinh_lai: int = Form(default=0), user=Depends(_requester)):
    _admin(user)
    tu_kho = file is None
    if tu_kho:                                  # 29/11d: dung DUNG ban goc cua version da quet (kho_ma) - khong chon thu muc
        import kho_ma
        if not version_id:
            raise HTTPException(status_code=422, detail="Thiếu version_id (hoặc chọn thư mục / ZIP)")
        data = kho_ma.ma_cua_version(version_id)
        if data is None:
            raise HTTPException(status_code=409, detail=kho_ma.thong_tin_version(version_id).get("ly_do") or "Không còn bản gốc của version này")
        loc_san = 1                             # ban goc da chuan hoa luc gui quet
    else:
        data = await file.read(MAX_ZIP + 1)
    try:
        _, _, _, plan = plan_for(data, name.strip(), version_id, bool(loc_san), bool(sinh_lai))
        plan["nguon_ma"] = "kho" if tu_kho else "tai_len"
    except HTTPException:
        raise
    except Exception as e:  # noqa: BLE001
        raise _loi_ro("kiểm tra mã nguồn", e) from None
    try:
        tok = secrets.token_hex(16)
        (_pending_dir() / f"{tok}.zip").write_bytes(data)
        (_pending_dir() / f"{tok}.json").write_text(json.dumps({"name": name.strip(), "version_id": version_id, "loc_san": bool(loc_san), "sinh_lai": bool(sinh_lai), "che_do": plan["che_do"],
                                                                 "head": (plan.get("cap_nhat") or {}).get("head")}))
    except Exception as e:  # noqa: BLE001
        raise _loi_ro("lưu phiếu kiểm tra", e) from None
    plan["token"] = tok
    return plan


class CreateIn(BaseModel):
    token: str = Field(pattern=r"^[0-9a-f]{32}$")
    name: str = Field(min_length=3, max_length=60)
    env_app: str | None = Field(default=None, max_length=65536)   # 29/11w: noi dung .env cua app (khong vao repo)
    env_prod: bool = False                                          # 29/11w: nap ca cho production


def _batches(items):
    cur, size = [], 0
    for it in items:
        n = len(it["content"])
        if cur and (len(cur) >= BATCH_FILES or size + n > BATCH_BYTES):
            yield cur
            cur, size = [], 0
        cur.append(it)
        size += n
    if cur:
        yield cur


def _action(path, data, exe=False):
    return {"action": "create", "file_path": path, "content": base64.b64encode(data).decode(), "encoding": "base64",
            **({"execute_filemode": True} if exe else {})}


def copy_ci_vars(pid, group_id):
    """Chep COPY_VARS tu du an mau DSN_FROM sang project pid (nhom da co bien -> bo qua). -> {ten: trang thai}.
    Doc bien NHOM bi 403 (token khong phai Owner) -> coi nhu chua co, chep tu du an mau."""
    out = {}
    for key in _var_keys(DSN_FROM):
        try:
            gl("GET", f"/groups/{group_id}/variables/{key}")
            out[key] = "nhom"
            continue
        except GitlabError as e:
            if e.status not in (403, 404):
                raise
            g403 = e.status == 403
        try:
            src = gl("GET", f"/projects/{q(DSN_FROM)}/variables/{key}")
        except GitlabError as e2:
            if e2.status in (403, 404):
                out[key] = f"khong_kiem_duoc (nhom {'403' if g403 else '404'}, {DSN_FROM} {e2.status})"
                continue
            raise
        body = {"key": key, "value": src["value"], "masked": bool(src.get("masked", False)), "protected": bool(src.get("protected", False)),
                "variable_type": src.get("variable_type", "env_var")}
        try:
            gl("POST", f"/projects/{pid}/variables", body)
        except GitlabError as e3:
            if e3.status != 400 or "taken" not in str(e3).lower():
                raise
            gl("PUT", f"/projects/{pid}/variables/{key}", body)
        out[key] = f"chep_tu:{DSN_FROM}"
    return out


def create_project(data, name, version_id, who, filtered=False):   # 28/11k: + tu cap CSDL
    return _with_appdb(_create_project0(data, name, version_id, who, filtered))


def _create_project0(data, name, version_id, who, filtered=False):
    files, info, det, plan = plan_for(data, name, version_id, filtered)
    if plan["ton_tai"]:
        raise HTTPException(status_code=409, detail=f"Đã có dự án {plan['project_path']} trên GitLab" + (" - bấm Kiểm tra lại để chuyển sang Cập nhật mã" if plan["che_do"] == "cap_nhat" else ""))
    if plan["ton_tai"] is None:
        raise HTTPException(status_code=502, detail=plan["loi_gitlab"] or "Không kiểm được GitLab")
    path, sl = plan["project_path"], slug(name)
    stg, prod = alloc_ports(path)
    pid, steps = None, []
    try:
        grp = gl("GET", f"/groups/{q(GROUP)}")
        pr = gl("POST", "/projects", {"name": name, "path": sl, "namespace_id": grp["id"], "visibility": "private",
                                      "initialize_with_readme": False, "description": f"Đưa lên từ Dashboard AI WhiteSec CI ({who})"})
        pid = pr["id"]
        steps.append("tao_project")
        gl("POST", f"/projects/{pid}/repository/commits", {"branch": "main", "commit_message": "Khoi tao du an [ci skip]",
           "actions": [_action("README.md", f"# {name}\n\nĐưa lên từ Dashboard AI WhiteSec CI. Xem AIWS_ONBOARD.md trên nhánh develop.\n".encode())]}, timeout=60)
        gl("POST", f"/projects/{pid}/repository/branches?branch=develop&ref=main")
        gl("PUT", f"/projects/{pid}", {"default_branch": "develop"})
        steps.append("nhanh_main_develop")
        for br, push, merge in (("main", 0, 40), ("develop", 40, 40)):
            try:
                gl("DELETE", f"/projects/{pid}/protected_branches/{br}")
            except GitlabError:
                pass
            gl("POST", f"/projects/{pid}/protected_branches?name={br}&push_access_level={push}&merge_access_level={merge}")
        steps.append("bao_ve_nhanh")
        runner_ok = []
        for rid in RUNNERS:
            try:
                gl("POST", f"/projects/{pid}/runners", {"runner_id": rid})
                runner_ok.append(rid)
            except GitlabError as e:
                if e.status == 409 or "already" in str(e).lower():
                    runner_ok.append(rid)
                else:
                    raise GitlabError(e.status, f"không bật được runner #{rid}: {e}") from None
        steps.append("runner")
        bien = copy_ci_vars(pid, grp["id"])
        dsn = ", ".join(f"{k}: {v}" for k, v in bien.items())
        steps.append("bien_dsn")
        gen = gen_files(name, det, stg, prod, info, who, plan["sha256"], version_id, files)
        src_items = [{"path": k, "content": v} for k, v in sorted(files.items()) if k not in gen and k != "README.md"]
        if "README.md" in files:                    # README cua du an thay README khoi tao (update o lo cuoi)
            gen_update = {"README.md": files["README.md"]}
        else:
            gen_update = {}
        batches = list(_batches(src_items))
        last_actions = [_action(k, v, exe=(k == "deploy.sh")) for k, v in gen.items()] + \
                       [{**_action(k, v), "action": "update"} for k, v in gen_update.items()]
        commit = None
        for i, b in enumerate(batches):
            commit = gl("POST", f"/projects/{pid}/repository/commits", {"branch": "develop", "commit_message": f"Ma nguon ({i + 1}/{len(batches)}) [ci skip]",
                         "actions": [_action(x["path"], x["content"]) for x in b]}, timeout=180)
        commit = gl("POST", f"/projects/{pid}/repository/commits", {"branch": "develop", "commit_message":
                    f"Gan CI AI WhiteSec (.gitlab-ci.yml, deploy.sh{', Dockerfile' if 'Dockerfile' in gen else ''}) - dua len tu Dashboard boi {who}",
                    "actions": last_actions}, timeout=120)
        steps.append("day_ma")
        pipe = None
        for _ in range(5):                           # pipeline cua commit cuoi (vai giay moi xuat hien)
            ps = gl("GET", f"/projects/{pid}/pipelines?sha={commit['id']}&per_page=1") or []
            if ps:
                pipe = {"id": ps[0]["id"], "iid": ps[0].get("iid"), "status": ps[0].get("status"), "web_url": ps[0].get("web_url")}
                break
            time.sleep(2)
        update_state(path, status="xong", project_id=pid, web_url=pr.get("web_url"), by=who, sha256=plan["sha256"], version_id=version_id,
                     stack=det["stack"], deploy=plan["deploy_trang_thai"])
        try:
            orch.log_event("info", f"onboard {path} (project {pid}) boi {who}", "audit", context={"ports": [stg, prod], "stack": det["stack"]})
        except Exception:  # noqa: BLE001
            pass
        return {**plan, "token": None, "ok": True, "project_id": pid, "web_url": pr.get("web_url"), "staging_port": stg, "prod_port": prod,
                "staging_url": f"http://{PUBLIC_HOST}:{stg}", "prod_url": f"http://{PUBLIC_HOST}:{prod}", "runners_bat": runner_ok, "dsn": dsn,
                "so_commit": len(batches) + 2, "pipeline": pipe,
                "lenh_mo_cong": {"web": f"bash ~/cap_nhat_onboard_2811f/mo_cong_du_an.sh web {sl} {stg} {prod}",
                                 "pipe": f"bash ~/mo_cong_du_an.sh pipe {sl} {stg} {prod}"}}
    except (GitlabError, KeyError, TypeError) as e:
        if pid is not None:                          # GitLab co the chi "danh dau xoa" -> xoa han de giai phong ten
            for extra in ("", f"?permanently_remove=true&full_path={q(path)}"):
                try:
                    gl("DELETE", f"/projects/{pid}{extra}")
                except GitlabError:
                    pass
        update_state(path, status="huy")
        raise HTTPException(status_code=502, detail=f"Dừng ở bước sau '{steps[-1] if steps else 'bat dau'}': {e}. "
                                                    f"{'Đã xóa project vừa tạo trên GitLab.' if pid else ''}") from None


def update_project(data, name, version_id, who, filtered=False, expected_head=None, regen=False):   # 28/11k: + tu cap CSDL
    return _with_appdb(_update_project0(data, name, version_id, who, filtered, expected_head, regen))


def _update_project0(data, name, version_id, who, filtered=False, expected_head=None, regen=False):
    """28/11i: day ma moi len develop cua repo DO DASHBOARD TAO (them / sua / xoa file), giu .gitlab-ci.yml / deploy.sh / Dockerfile cua repo.
    Lo truoc '[ci skip]', lo cuoi kich hoat 1 pipeline -> quet -> Gate -> duyet -> Staging (Production van qua nut duyet)."""
    files, info, det, plan = plan_for(data, name, version_id, filtered, regen)
    if plan["che_do"] != "cap_nhat":
        raise HTTPException(status_code=409, detail=f"{plan['project_path']} không phải repo do Dashboard tạo (hoặc đã bị xóa) - không cập nhật")
    up = plan["cap_nhat"]; pid, path = up["project_id"], plan["project_path"]
    if expected_head and up["head"] != expected_head:
        raise HTTPException(status_code=409, detail=f"Nhánh develop đã có commit mới ({up['head'][:8]}) từ lúc Kiểm tra - bấm Kiểm tra lại để xem thay đổi mới nhất")
    if not (up["them"] or up["sua"] or up["xoa"]):
        raise HTTPException(status_code=400, detail="Mã chọn giống hệt nhánh develop - không có gì để cập nhật")
    items = [{"path": k, "content": files[k], "act": "create"} for k in up["them"]] + \
            [{"path": k, "content": files[k], "act": "update"} for k in up["sua"]] + \
            [{"path": k, "content": b"", "act": "delete"} for k in up["xoa"]]
    acts = lambda b: [{"action": "delete", "file_path": x["path"]} if x["act"] == "delete" else {**_action(x["path"], x["content"]), "action": x["act"]} for x in b]   # noqa: E731
    batches = list(_batches(items))
    msg = f"Cap nhat ma tu Dashboard boi {who}" + (f" (version #{version_id})" if version_id else "") + f": +{up['so_them']} ~{up['so_sua']} -{up['so_xoa']}"
    commit = None
    try:
        for i, b in enumerate(batches):
            last = i == len(batches) - 1
            commit = gl("POST", f"/projects/{pid}/repository/commits", {"branch": "develop", "actions": acts(b),
                        "commit_message": msg if last else f"{msg} ({i + 1}/{len(batches)}) [ci skip]"}, timeout=180)
    except GitlabError as e:
        raise HTTPException(status_code=502, detail=f"Dừng ở lô {i + 1}/{len(batches)}: {e}. Các lô trước đã vào develop (có [ci skip]); bấm Kiểm tra lại rồi cập nhật tiếp.") from None
    pipe = None
    for _ in range(5):
        ps = gl("GET", f"/projects/{pid}/pipelines?sha={commit['id']}&per_page=1") or []
        if ps:
            pipe = {"id": ps[0]["id"], "iid": ps[0].get("iid"), "status": ps[0].get("status"), "web_url": ps[0].get("web_url")}
            break
        time.sleep(2)

    def f(st):
        for pr in st["projects"]:
            if pr["path"] == path and pr.get("status") == "xong":
                pr.update({"cap_nhat_luc": time.time(), "cap_nhat_boi": who, "sha256": plan["sha256"], "version_id": version_id,
                           "so_lan_cap_nhat": int(pr.get("so_lan_cap_nhat") or 0) + 1})
    try:
        _with_state(f)
        orch.log_event("info", f"onboard cap nhat {path} boi {who}", "audit", context={k: up[k] for k in ("so_them", "so_sua", "so_xoa")})
    except Exception:  # noqa: BLE001
        pass
    stg, prod = up.get("staging_port"), up.get("prod_port")
    return {**plan, "token": None, "ok": True, "project_id": pid, "web_url": up.get("web_url"), "pipeline": pipe, "so_commit": len(batches),
            "commit": commit.get("id"), "staging_port": stg, "prod_port": prod,
            "staging_url": f"http://{PUBLIC_HOST}:{stg}" if stg else None, "prod_url": f"http://{PUBLIC_HOST}:{prod}" if prod else None}


@router.post("/api/onboard/create", dependencies=[Depends(_same_origin)])
def onboard_create(body: CreateIn, user=Depends(_requester)):
    who = _admin(user)
    d = _pending_dir()
    z, meta = d / f"{body.token}.zip", d / f"{body.token}.json"
    if not z.exists():
        raise HTTPException(status_code=410, detail="Phiếu kiểm tra đã hết hạn (30 phút) - bấm Kiểm tra lại")
    m = json.loads(meta.read_text()) if meta.exists() else {}
    data = z.read_bytes()
    try:
        if m.get("che_do") == "cap_nhat":
            res = update_project(data, body.name.strip(), m.get("version_id"), who, bool(m.get("loc_san")), m.get("head"), bool(m.get("sinh_lai")))
        else:
            res = create_project(data, body.name.strip(), m.get("version_id"), who, bool(m.get("loc_san")))
        if m.get("version_id"):                 # 29/11d: version da dua len -> kho giu ban goc (khong don)
            try:
                import kho_ma
                kho_ma.danh_dau_da_dua_len(m["version_id"])
            except Exception:  # noqa: BLE001
                pass
        if body.env_app:                        # 29/11w: .env cua app -> bien GitLab (khong vao repo)
            try:
                res["env_app_ghi"] = _ghi_env_app_2911w(res, body.env_app, bool(body.env_prod))
            except Exception as e:  # noqa: BLE001 - khong lam hong viec tao repo
                res["env_app_ghi"] = {"ok": False, "loi": f"{type(e).__name__}: {e}"[:200]}
        return res
    except HTTPException:
        raise
    except Exception as e:  # noqa: BLE001
        raise _loi_ro("tạo repo", e) from None
    finally:
        z.unlink(missing_ok=True)
        meta.unlink(missing_ok=True)


@router.get("/api/onboard/projects")
def onboard_projects():
    p = STATE_DIR / "projects.json"
    st = json.loads(p.read_text()) if p.exists() else {"projects": []}
    return {"version": VERSION, "nhom": GROUP, "projects": [x for x in st["projects"] if x.get("status") == "xong"]}


@router.get("/api/onboard/check")
def onboard_check():
    """Chi doc: token / nhom / bien DSN / runner co san sang khong (kiem_tra.sh goi qua :8000)."""
    out = {"version": VERSION, "nhom": GROUP, "runners_can": RUNNERS, "dsn_tu": DSN_FROM, "dai_cong": f"{PORT_LO}-{PORT_HI}"}
    try:
        g = gl("GET", f"/groups/{q(GROUP)}")
        out["nhom_ok"] = True
    except GitlabError as e:
        return {**out, "nhom_ok": False, "loi": str(e)}
    bien = {}
    for key in _var_keys(DSN_FROM):      # chi doc: nhom co / chep duoc tu du an mau / thieu
        try:
            gl("GET", f"/groups/{g['id']}/variables/{key}")
            bien[key] = "co_o_nhom"
            continue
        except GitlabError as e:
            st = e.status
        try:
            gl("GET", f"/projects/{q(DSN_FROM)}/variables/{key}")
            bien[key] = f"chep_tu {DSN_FROM}" + (" (bien nhom: token 403)" if st == 403 else "")
        except GitlabError as e2:
            bien[key] = f"THIEU (nhom {st}, {DSN_FROM}: {e2.status})"
    out["bien"] = bien
    out["dsn"] = bien.get("AIWS_DB_DSN", "-")
    try:
        have = {r.get("id") for r in gl("GET", f"/projects/{q(GROUP + '/ai-whitesec-ci')}/runners?per_page=100") or []}
        out["runners_thay"] = sorted(x for x in RUNNERS if x in have)
    except GitlabError as e:
        out["runners_thay"] = f"loi: {e}"
    try:   # 28/11f-3: systemd co the de home read-only -> phai ghi duoc STATE_DIR (phieu kiem tra + projects.json)
        STATE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        (STATE_DIR / ".thu_ghi").write_text("ok")
        out["thu_muc_ghi"] = f"ok {STATE_DIR}"
    except OSError as e:
        out["thu_muc_ghi"] = f"LOI {STATE_DIR}: {e}"
    p = STATE_DIR / "projects.json"
    out["da_dua_len"] = len([x for x in (json.loads(p.read_text()) if p.exists() else {"projects": []})["projects"] if x.get("status") == "xong"])
    return out


# ------------------------------------------------------------------ 28/11k: tu cap CSDL PostgreSQL cho app
def _with_appdb(res):
    """Sau khi tao / cap nhat repo: du an dung PostgreSQL -> cap CSDL staging + production, ghi bien AIWS_APP_ENV_*.
    Loi o day KHONG lam hong viec dua ma len (bao trong res['csdl_cap'])."""
    c = (res or {}).get("csdl") or {}
    if not (res or {}).get("ok") or not c.get("can"):
        return res
    try:
        res["csdl_cap"] = appdb.provision(res["project_path"], res["project_id"], c, gl, GitlabError)
    except Exception as e:  # noqa: BLE001
        res["csdl_cap"] = {"ok": False, "loi": f"{type(e).__name__}: {e}"[:300]}
    try:
        orch.log_event("info", f"appdb {res['project_path']}: {('ok' if res['csdl_cap'].get('ok') else res['csdl_cap'].get('loi'))}", "audit")
    except Exception:  # noqa: BLE001
        pass
    return res


def _repo_files_for_db(pid, ref="develop"):
    """Doc tu repo cac file du de nhan dien CSDL (package.json, requirements, .env.example, schema.prisma, migrations)."""
    tree = _repo_tree(pid, ref)
    want = [k for k in tree if "node_modules/" not in k and (k.rsplit("/", 1)[-1] in ("package.json", "requirements.txt", "pyproject.toml", "Pipfile", "turbo.json")
            or k.rsplit("/", 1)[-1] in ENV_EXAMPLES or k.endswith("prisma/schema.prisma") or k.endswith(("application.properties", "application.yml")))]
    files = {k: b"" for k in tree if "/migrations/" in k}
    for k in sorted(want, key=len)[:60]:
        try:
            files[k] = _raw(pid, k, ref)
        except GitlabError:
            pass
    return files


def _raw(pid, path, ref):
    url, token = ENV("GITLAB_URL", "").rstrip("/"), ENV("GITLAB_API_TOKEN", "")
    req = urllib.request.Request(f"{url}/api/v4/projects/{pid}/repository/files/{q(path)}/raw?ref={q(ref)}", headers={"PRIVATE-TOKEN": token})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.read(2_000_000)
    except urllib.error.HTTPError as e:
        raise GitlabError(e.code, f"GitLab {e.code}") from None


class AppDbIn(BaseModel):
    project_path: str = Field(min_length=3, max_length=200)
    rotate: bool = False


@router.get("/api/onboard/appdb/check")
def onboard_appdb_check():
    return appdb.check()


@router.post("/api/onboard/appdb", dependencies=[Depends(_same_origin)])
def onboard_appdb(body: AppDbIn, user=Depends(_requester)):
    """Cap / kiem lai CSDL cho 1 du an DA co tren GitLab (vd. du an dua len truoc 28/11k). Chi quan tri."""
    who = _admin(user)
    path = body.project_path.strip().strip("/")
    if not path.startswith(GROUP + "/"):
        raise HTTPException(status_code=422, detail=f"Chỉ cấp CSDL cho dự án trong nhóm {GROUP}")
    try:
        pr = gl("GET", f"/projects/{q(path)}")
        files = _repo_files_for_db(pr["id"], pr.get("default_branch") or "develop")
    except GitlabError as e:
        raise HTTPException(status_code=502, detail=f"Không đọc được repo {path}: {e}") from None
    keys = []
    for k in files:
        if k.rsplit("/", 1)[-1] in ENV_EXAMPLES:
            d = k.rsplit("/", 1)[0] if "/" in k else ""
            keys += env_keys(files, d)
    c = appdb.detect(files, {"app_dir": "", "env_keys": list(dict.fromkeys(keys))})
    if not c["can"]:
        return {"ok": False, "csdl": c, "loi": "Không nhận ra dự án dùng PostgreSQL (" + (c.get("loai") or "không thấy CSDL") + ") - không cấp."}
    try:
        res = appdb.provision(pr["path_with_namespace"], pr["id"], c, gl, GitlabError, rotate=body.rotate)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=f"Cấp CSDL lỗi: {type(e).__name__}: {e}"[:400]) from None
    try:
        orch.log_event("info", f"appdb {path} boi {who} (rotate={body.rotate})", "audit")
    except Exception:  # noqa: BLE001
        pass
    return {**res, "csdl": c, "project_path": pr["path_with_namespace"], "boi": who}


# ---- 28/11o: doi chieu voi ban da quet (doichieu.py) - chan ngay o buoc Kiem tra ----
import doichieu  # noqa: E402
doichieu.init(sys.modules[__name__])
doichieu.cai_hook()            # moi lan gui quet ZIP -> luu bang bam tung file (khong luu ma nguon)

_plan_for_truoc_2811o = plan_for
_create_project_truoc_2811o = create_project
_update_project_truoc_2811o = update_project


def plan_for(data, name, version_id=None, filtered=False, regen=False):   # 28/11o: + plan['doi_chieu'], plan['duoc_dua_len']
    files, info, det, plan = _plan_for_truoc_2811o(data, name, version_id, filtered, regen)
    dc = doichieu.doi_chieu(files, name, version_id)
    plan["doi_chieu"] = dc
    plan["duoc_dua_len"] = dc["duoc_dua_len"]
    return files, info, det, plan


def _chan_2811o(data, name, version_id, filtered):
    """May chu tu kiem lai (khong tin trinh duyet): chua khop ban da quet / Gate sau duyet != PASS -> 409."""
    files, _ = read_zip(data, filtered)
    dc = doichieu.doi_chieu(files, name, version_id)
    if not dc["duoc_dua_len"]:
        raise HTTPException(status_code=409, detail="Chưa đưa lên được: " + " · ".join(dc["ly_do_chan"] or ["không đối chiếu được với bản đã quét"]))
    return dc


def create_project(data, name, version_id, who, filtered=False):   # 28/11o: chan truoc khi tao repo
    _chan_2811o(data, name, version_id, filtered)
    return _create_project_truoc_2811o(data, name, version_id, who, filtered)


def update_project(data, name, version_id, who, filtered=False, expected_head=None, regen=False):   # 28/11o
    _chan_2811o(data, name, version_id, filtered)
    return _update_project_truoc_2811o(data, name, version_id, who, filtered, expected_head, regen)


@router.get("/api/onboard/doichieu/check")
def onboard_doichieu_check():
    import scan_requests as _sr  # noqa: PLC0415
    d = doichieu._store()
    return {"version": doichieu.VERSION, "onboard": VERSION, "hook_gui_quet": bool(getattr(getattr(_sr, "stash_zip", None), "_doichieu", False)),
            "so_bang_bam": len(list(d.glob("*.json"))), "thu_muc": str(d)}


# ---- 28/11p: loc ngay khi gui quet (triage.py) ----
import triage  # noqa: E402
triage.init(sys.modules[__name__])
triage.cai_hook()              # gui quet ZIP: khong con ma Python/Java/JavaScript/PHP sau khi loc -> 422, khong vao hang doi


@router.get("/api/onboard/triage-policy")
def onboard_triage_policy():
    """Bo luat loc (ban sao triage-policy.json cua worker) cho trinh duyet phan loai truoc khi gui quet."""
    import scan_requests as _sr  # noqa: PLC0415
    out = triage.policy_out()
    out["hook_gui_quet"] = bool(getattr(getattr(_sr, "stash_zip", None), "_triage", False))
    return out



# ---- 29/11d: kho ma nguon da quet ----
@router.get("/api/onboard/kho/{version_id}")
def onboard_kho(version_id: int):
    """Chi doc: version co ban goc trong kho khong (de hop thoai bo buoc chon thu muc)."""
    try:
        import kho_ma  # noqa: PLC0415
        return {"version": kho_ma.VERSION, "version_id": version_id, **kho_ma.thong_tin_version(version_id),
                "giu_ngay": kho_ma.KEEP_DAYS}
    except Exception as e:  # noqa: BLE001
        return {"co": False, "ly_do": f"Kho mã nguồn chưa sẵn sàng ({type(e).__name__})"}


@router.get("/api/onboard/kho-check")
def onboard_kho_check():
    """Chi doc (ghi 1 file thu roi xoa): tien trinh whitesec-api ghi duoc kho chua (systemd ReadWritePaths)."""
    import kho_ma  # noqa: PLC0415
    out = {"version": kho_ma.VERSION, "kho": str(kho_ma.STORE), "giu_ngay": kho_ma.KEEP_DAYS, "tran_gb": kho_ma.MAX_GB}
    try:
        (kho_ma.STORE / "idx").mkdir(mode=0o700, parents=True, exist_ok=True)
        t = kho_ma.STORE / ".thu_ghi"; t.write_text("ok"); t.unlink()
        out["ghi_duoc"] = True
        out["so_ban_goc"] = len(list(kho_ma.STORE.glob("*.zip"))); out["so_version"] = len(list((kho_ma.STORE / "idx").glob("*.json")))
        out["byte"] = sum(z.stat().st_size for z in kho_ma.STORE.glob("*.zip"))
    except OSError as e:
        out["ghi_duoc"] = False; out["loi"] = str(e)[:200]
    return out


# 29/11s: cap nhat ma - Dockerfile trong repo LOI (thieu CMD / COPY file khong co) -> thay -----------------------------------
def _tu_thay_2911s(pid, det, files):
    r = _tu_thay_2911s0(pid, det, files) or {}
    if det.get("dockerfile_aiws"):          # 29/11t: Dockerfile du phong luon theo ban nhan dien moi nhat
        r["Dockerfile.aiws"] = det["dockerfile_aiws"].encode()
    return r or None


def _tu_thay_2911s0(pid, det, files):
    r = _tu_thay_dockerfile_2911h(pid, det)
    if r:
        return r
    if det.get("dockerfile") not in ("va", "sinh", "co_san"):
        return None
    cu = _repo_dockerfile_2911h(pid)
    if cu is None:
        return None
    k = san_sang.kiem_dockerfile(cu.decode("utf-8", "replace"), files)
    if not k["loi"]:
        return None
    moi = det["dockerfile_text"].encode() if det["dockerfile"] in ("va", "sinh") and det.get("dockerfile_text") else files.get("Dockerfile")
    if not moi or moi == cu or san_sang.kiem_dockerfile(moi.decode("utf-8", "replace"), files)["loi"]:
        return None
    det["notes"] = det["notes"] + ["Dockerfile trong repo lỗi (" + k["loi"][0] + ") → thay bằng " +
                                   ("bản Dashboard vá thêm CMD." if det["dockerfile"] == "va" else "bản Dashboard sinh." if det["dockerfile"] == "sinh" else "Dockerfile trong mã bạn chọn.")]
    return {"Dockerfile": moi}


# 29/11t: MO CONG TU DONG tren Server 1 (hang doi <STATE_DIR>/mo_cong, root xu ly - cai_tu_dong_may_chu.sh) ---------------------
def _yeu_cau_mo_cong_2911t(res, cho=8):
    if not (res or {}).get("ok") or not res.get("staging_port") or not res.get("prod_port"):
        return None
    q = STATE_DIR / "mo_cong"
    sl, s, p = str(res.get("project_path") or "").split("/")[-1], int(res["staging_port"]), int(res["prod_port"])
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,59}", sl):
        return {"tu_dong": False, "ly_do": f"tên repo {sl} không hợp lệ cho nginx"}
    if not (q / ".da_cai").exists():
        return {"tu_dong": False, "ly_do": "Server 1 chưa cài mở cổng tự động (bash cai_tu_dong_may_chu.sh, 1 lần)"}
    xong = q / "xong" / f"{sl}-{s}-{p}"
    if xong.exists():
        return {"tu_dong": True, "trang_thai": "da_mo", "slug": sl}
    try:
        (q / "hang-doi" / f".{sl}.tmp").write_text(json.dumps({"mode": "web", "slug": sl, "s": s, "p": p}))
        (q / "hang-doi" / f".{sl}.tmp").rename(q / "hang-doi" / f"{sl}.json")
    except OSError as e:
        return {"tu_dong": False, "ly_do": f"không ghi được yêu cầu mở cổng: {e}"[:200]}
    for _ in range(cho * 2):
        if xong.exists():
            return {"tu_dong": True, "trang_thai": "da_mo", "slug": sl}
        loi = q / "loi" / f"{sl}.txt"
        if loi.exists() and loi.stat().st_mtime > time.time() - 30:
            return {"tu_dong": True, "trang_thai": "loi", "loi": loi.read_text(errors="replace")[-400:], "slug": sl}
        time.sleep(0.5)
    return {"tu_dong": True, "trang_thai": "dang_mo", "slug": sl}


_create_project_2911t0 = create_project
_update_project_2911t0 = update_project


def create_project(*a, **kw):   # 29/11t: + mo cong tu dong tren Server 1
    res = _create_project_2911t0(*a, **kw)
    try:
        res["mo_cong_tu_dong"] = _yeu_cau_mo_cong_2911t(res)
    except Exception as e:  # noqa: BLE001 - khong lam hong viec tao repo
        res["mo_cong_tu_dong"] = {"tu_dong": False, "ly_do": f"{type(e).__name__}: {e}"[:200]}
    return res


def update_project(*a, **kw):   # 29/11t: du an tao truoc khi co mo cong tu dong -> mo luon khi cap nhat ma
    res = _update_project_2911t0(*a, **kw)
    try:
        res["mo_cong_tu_dong"] = _yeu_cau_mo_cong_2911t({**res, "project_path": res.get("project_path")}, cho=4)
    except Exception as e:  # noqa: BLE001
        res["mo_cong_tu_dong"] = {"tu_dong": False, "ly_do": f"{type(e).__name__}: {e}"[:200]}
    return res


# 29/11w: .env cua app -> bien kieu File AIWS_APP_ENV_STAGING / _PRODUCTION (gia tri khong ra dia / log) ------------------------
_ENV_LINE_2911w = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")


def _env_parse_2911w(text):
    kv = {}
    for line in str(text or "").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = _ENV_LINE_2911w.match(line)
        if not m:
            continue
        v = m.group(2)
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1]
        elif " #" in v:
            v = v.split(" #", 1)[0].rstrip()
        if v == "" or "\n" in v:
            continue
        kv[m.group(1)] = v
    return kv


def _khoa_tu_cap_2911w(res):
    out = set()
    c = (res or {}).get("csdl") or {}
    if c.get("can"):
        out |= set(c.get("khoa") or [])
        out |= {"DATABASE_URL", "DIRECT_URL", "POSTGRES_URL", "POSTGRES_HOST", "POSTGRES_PORT", "POSTGRES_USER", "POSTGRES_PASSWORD", "POSTGRES_DB"}
    for k in ("mongo", "mysql", "redis"):
        v = (res or {}).get(k) or {}
        if v.get("can"):
            out |= set(v.get("khoa") or [])
    return out


def _ghi_env_app_2911w(res, text, prod=False):
    if not (res or {}).get("ok") or not res.get("project_id"):
        return None
    kv = _env_parse_2911w(text)
    auto = _khoa_tu_cap_2911w(res)
    bo = sorted(k for k in kv if k in auto)
    kv = {k: v for k, v in kv.items() if k not in auto}
    if not kv:
        return {"ok": True, "so_khoa": 0, "khoa": [], "bo_qua_tu_cap": bo, "moi_truong": []}
    pid, done = res["project_id"], []
    for env in (["staging", "production"] if prod else ["staging"]):
        key = f"AIWS_APP_ENV_{env.upper()}"
        cur = appdb._gl_var(gl, GitlabError, pid, key)
        text2 = appdb.merge_env((cur or {}).get("value") or "", kv, "tu .env cua du an (Dashboard 29/11w) - sua tuy y")
        body = {"value": text2, "variable_type": "file", "protected": env == "production", "masked": False, "raw": True, "environment_scope": "*"}
        if cur:
            gl("PUT", f"/projects/{pid}/variables/{key}?filter%5Benvironment_scope%5D=%2A", body)
        else:
            gl("POST", f"/projects/{pid}/variables", {"key": key, **body})
        done.append(key)
    try:
        orch.log_event("info", f"onboard {res.get('project_path')}: nap {len(kv)} khoa .env vao {', '.join(done)}", "audit")
    except Exception:  # noqa: BLE001
        pass
    return {"ok": True, "so_khoa": len(kv), "khoa": sorted(kv)[:60], "bo_qua_tu_cap": bo, "moi_truong": done}
