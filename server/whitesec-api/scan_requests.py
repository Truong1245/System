"""Gui yeu cau quet tu Web Dashboard - Server (192.168.12.200).

  GET  /api/auth/me                                               dashboard co can dang nhap khong
  POST /api/auth/login | /api/auth/logout                         chi khi WHITESEC_DASHBOARD_LOGIN=on (mac dinh tat)
  POST /api/scan-requests/repo   {repository_url, branch?}       link GitHub/GitLab - v2.6.2: TAT mac dinh
                                                                  (bat lai: WHITESEC_REPO_SUBMIT=on trong /etc/whitesec/api.env)
  POST /api/scan-requests/zip    multipart "file" + "project_name" (+ "root_folder")
                                 ma nguon (thu muc nen ZIP tren dashboard, <= 500 MB) vao DU AN -> version tu tang
  GET  /api/scan-requests                                          cac lan quet gan day + trang thai + Gate
v2.4: WHITESEC_SOURCE_MODE=gitlab -> job mang config.intake, Orchestrator day ma len GitLab truoc (xem intake.py).
Moi yeu cau -> Scan Job Orchestrator tao job (PostgreSQL) -> giao thang cho Job Receiver (Pipeline).

Tao tai khoan (tren Server):  bash ~/whitesec-infra/server/dashboard-user.sh add <ten>
"""
import base64
import hashlib
import json   # 29/11i
import hmac
import io
import os
import re
import secrets
import stat
import subprocess
import sys
import time
import unicodedata
import uuid
import zipfile
from pathlib import Path

from fastapi import APIRouter, Cookie, Depends, File, Form, Header, HTTPException, Query, Request, Response, UploadFile
from pydantic import BaseModel, Field

sys.path.insert(0, str(Path(__file__).resolve().parent))
import orchestration as orch  # noqa: E402
import spool  # noqa: E402  v2.14: ghi database qua Scan Job Orchestrator

router = APIRouter()
COOKIE = "ws_session"
SESSION_SECONDS = 8 * 3600
MAX_ZIP = 500 * 1024 * 1024                 # v2.6.1: 50 MB -> 500 MB
# v2.13 (de xuat "khong luu ma nguon" - buoc 3): ZIP cat TAM tren o dia Server, Orchestrator gui kem job sang Pipeline
# roi xoa khi khong con job dang cho / dang chay. WHITESEC_ZIP_IN_DB=1 (mac dinh buoc 3): van ghi noi dung vao
# source_uploads de quay lai duoc; buoc 4 dat =0 -> database chi giu SHA-256, ten file, so file.
UPLOAD_DIR = Path(os.environ.get("WHITESEC_UPLOAD_DIR", str(Path.home() / "whitesec-uploads")))
ZIP_IN_DB = os.environ.get("WHITESEC_ZIP_IN_DB", "1").strip().lower() not in ("0", "false", "no", "off")
MAX_ZIP_ENTRIES = 50000
MAX_ZIP_UNCOMPRESSED = 2 * 1024 * 1024 * 1024
REPO_RE = re.compile(r"^https://(github\.com|gitlab\.com)/([A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)+)$")
BRANCH_RE = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")
LOGIN_WINDOW, LOGIN_MAX_FAIL = 600, 10
SUBMIT_WINDOW, SUBMIT_MAX = 3600, 20          # moi IP toi da 20 yeu cau quet / gio
# Mac dinh KHONG can dang nhap (nhom chot 24/10): ai mo duoc dashboard trong LAN deu gui duoc yeu cau.
# Bat dang nhap: them dong WHITESEC_DASHBOARD_LOGIN=on vao /etc/whitesec/api.env roi restart whitesec-api.
LOGIN_REQUIRED = os.environ.get("WHITESEC_DASHBOARD_LOGIN", "off").lower() == "on"
# v2.6.2: chi nhan ma nguon (file ZIP / thu muc nen ZIP tren dashboard); gui link repo tat mac dinh
REPO_SUBMIT = os.environ.get("WHITESEC_REPO_SUBMIT", "off").lower() == "on"
_fails: dict[str, list[float]] = {}


def source_mode() -> str:
    """v2.4: 'direct' (Pipeline tu tai ma, nhu v2.3) | 'gitlab' (dua ma len whitesec-intake, GitLab CI kich hoat quet).
    Doi che do: bash ~/whitesec-infra/server/source-mode.sh direct|gitlab"""
    m = os.environ.get("WHITESEC_SOURCE_MODE", "direct").strip().lower()
    return m if m in ("direct", "gitlab") else "direct"


def _with_intake(cfg: dict) -> dict:
    if source_mode() == "gitlab":
        cfg["intake"] = {"state": "pending"}
    return cfg


# ------------------------------------------------------------------ mat khau
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return "scrypt$16384$8$1$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(dk).decode()


def check_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt, dk = stored.split("$")
        if algo != "scrypt":
            return False
        got = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p),
                             dklen=len(base64.b64decode(dk)))
        return hmac.compare_digest(got, base64.b64decode(dk))
    except (ValueError, TypeError):
        return False


# ------------------------------------------------------------------ phien dang nhap
def current_user(ws_session: str | None = Cookie(default=None)):
    if not ws_session or len(ws_session) > 200:
        raise HTTPException(status_code=401, detail="Chua dang nhap")
    with orch.db() as conn:
        row = conn.execute(
            "SELECT u.id, u.username FROM public.dashboard_sessions s JOIN public.dashboard_users u ON u.id = s.user_id "
            "WHERE s.token_sha256=%s AND s.revoked_at IS NULL AND s.expires_at > now() AND NOT u.disabled",
            (hashlib.sha256(ws_session.encode()).hexdigest(),)).fetchone()
    if row is None:
        raise HTTPException(status_code=401, detail="Phien dang nhap het han")
    return row


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "?"


def requester(request: Request, ws_session: str | None = Cookie(default=None)):
    """Nguoi gui: tai khoan dashboard (neu bat dang nhap) hoac dia chi IP trong LAN."""
    ip = client_ip(request)
    if LOGIN_REQUIRED:
        return {**current_user(ws_session), "ip": ip}
    return {"id": None, "username": None, "ip": ip}


def submit_quota(ip: str):
    """Dem trong PostgreSQL (dung cho moi tien trinh API): toi da SUBMIT_MAX yeu cau / gio moi IP."""
    with orch.db() as conn:
        n = conn.execute("SELECT count(*) AS n FROM public.worker_jobs WHERE config->>'requested_ip' = %s "
                         "AND created_at > now() - %s * interval '1 second'", (ip, SUBMIT_WINDOW)).fetchone()["n"]
    if n >= SUBMIT_MAX:
        raise HTTPException(status_code=429, detail=f"Moi may chi gui toi da {SUBMIT_MAX} yeu cau / gio")


def who(user) -> str:
    return user["username"] or f"LAN {user['ip']}"


def same_origin(x_whitesec_request: str | None = Header(default=None)):
    """Chong CSRF: trinh duyet chi gui header tuy bien nay tu chinh trang dashboard (API khong mo CORS)."""
    if x_whitesec_request != "1":
        raise HTTPException(status_code=403, detail="Thieu header X-WhiteSec-Request")


class LoginIn(BaseModel):
    username: str = Field(min_length=3, max_length=40)
    password: str = Field(min_length=1, max_length=200)


@router.post("/api/auth/login", dependencies=[Depends(same_origin)])
def login(body: LoginIn, request: Request, response: Response):
    if not LOGIN_REQUIRED:
        raise HTTPException(status_code=404, detail="Dashboard dang tat dang nhap (WHITESEC_DASHBOARD_LOGIN=off)")
    ip = request.client.host if request.client else "?"
    now = time.time()
    recent = [t for t in _fails.get(ip, []) if now - t < LOGIN_WINDOW]
    _fails[ip] = recent
    if len(recent) >= LOGIN_MAX_FAIL:
        raise HTTPException(status_code=429, detail="Sai qua nhieu lan, thu lai sau 10 phut")
    with orch.db() as conn:
        u = conn.execute("SELECT id, username, password_hash, disabled FROM public.dashboard_users WHERE username=%s",
                         (body.username.lower(),)).fetchone()
        ok = u is not None and not u["disabled"] and check_password(body.password, u["password_hash"])
        if not ok:
            _fails[ip].append(now)
            time.sleep(1)
        else:
            token = secrets.token_urlsafe(32)
            conn.execute("INSERT INTO public.dashboard_sessions (token_sha256, user_id, expires_at) "
                         "VALUES (%s,%s, now() + %s * interval '1 second')",
                         (hashlib.sha256(token.encode()).hexdigest(), u["id"], SESSION_SECONDS))
            conn.execute("UPDATE public.dashboard_users SET last_login_at=now() WHERE id=%s", (u["id"],))
    if not ok:
        orch.log_event("WARNING", f"Dang nhap dashboard that bai: {body.username[:40]}", "audit", context={"ip": ip})
        raise HTTPException(status_code=401, detail="Sai ten dang nhap hoac mat khau")
    response.set_cookie(COOKIE, token, max_age=SESSION_SECONDS, httponly=True, samesite="strict", path="/api")
    orch.log_event("INFO", f"{u['username']} dang nhap dashboard", "audit", context={"ip": ip})
    return {"user": {"username": u["username"]}}


@router.post("/api/auth/logout", dependencies=[Depends(same_origin)])
def logout(response: Response, ws_session: str | None = Cookie(default=None)):
    if ws_session:
        with orch.db() as conn:
            conn.execute("UPDATE public.dashboard_sessions SET revoked_at=now() WHERE token_sha256=%s AND revoked_at IS NULL",
                         (hashlib.sha256(ws_session.encode()).hexdigest(),))
    response.delete_cookie(COOKIE, path="/api")
    return {"logged_out": True}


@router.get("/api/auth/me")
def me(request: Request, ws_session: str | None = Cookie(default=None)):
    if not LOGIN_REQUIRED:
        return {"login_required": False, "user": None}
    return {"login_required": True, "user": {"username": current_user(ws_session)["username"]}}


# ------------------------------------------------------------------ project + job
def _project_for(conn, name: str, url: str):
    old = conn.execute("SELECT id, name, repository_url FROM public.projects WHERE repository_url=%s", (url,)).fetchone()
    if old:                 # repo da quet truoc do -> dung lai project cu
        return old
    name = re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-")[:90] or "project"
    try:
        return orch.create_project(conn, name, url)[0]
    except orch.Conflict:   # ten trung voi repo khac -> them hau to tu URL
        return orch.create_project(conn, f"{name}-{hashlib.sha256(url.encode()).hexdigest()[:6]}", url)[0]


PROJECT_NAME_RE = re.compile(r"^[\w .()\-]{1,80}$")


def project_key(name: str) -> str:
    """Ten du an -> khoa so sanh (khong phan biet hoa thuong, gop khoang trang)."""
    return re.sub(r"\s+", " ", name).strip().casefold()


def named_project(conn, raw_name: str):
    """v2.7: du an theo TEN nguoi dung chon/go. Da co (cung ten, khong phan biet hoa thuong) -> dung lai; chua co -> tao.
    Tra ve (project, created). Dong du an bi KHOA (FOR UPDATE) toi het transaction de cap version khong trung."""
    name = re.sub(r"\s+", " ", unicodedata.normalize("NFC", raw_name or "")).strip()
    if not PROJECT_NAME_RE.fullmatch(name):
        raise HTTPException(status_code=422, detail="Ten du an 1-80 ky tu: chu, so, khoang trang, . _ - ( )")
    key = project_key(name)
    url = "project://" + key
    row = conn.execute("SELECT id, name, repository_url FROM public.projects WHERE repository_url=%s FOR UPDATE",
                       (url,)).fetchone()
    if row is None:   # du an cu (truoc v2.7, vd tu link repo) co cung ten -> gop vao, khong tao trung
        row = conn.execute("SELECT id, name, repository_url FROM public.projects WHERE lower(name)=lower(%s) "
                           "ORDER BY id LIMIT 1 FOR UPDATE", (name,)).fetchone()
    if row is not None:
        return row, False
    try:
        row = orch.create_project(conn, name, url)[0]
    except orch.Conflict:
        raise HTTPException(status_code=409, detail="Ten du an trung voi du an khac - chon ten khac")
    conn.execute("SELECT id FROM public.projects WHERE id=%s FOR UPDATE", (row["id"],))
    return row, True


def add_version(conn, project_id: int, job_id: int, sha: str | None, root: str | None, files: int | None) -> int:
    """Cap version = lon nhat cua du an + 1 (du an da bi khoa o named_project -> khong trung khi gui dong thoi)."""
    v = conn.execute("SELECT coalesce(max(version), 0) + 1 AS v FROM public.project_versions WHERE project_id=%s",
                     (project_id,)).fetchone()["v"]
    conn.execute("INSERT INTO public.project_versions (project_id, version, job_id, source_sha256, root_folder, file_count) "
                 "VALUES (%s,%s,%s,%s,%s,%s)", (project_id, v, job_id, sha, root, files))
    return v


def _job_out(conn, job_id):
    return conn.execute(SCAN_LIST_SQL + " WHERE j.id=%s", (job_id,)).fetchone()


# ------------------------------------------------------------------ link GitHub / GitLab
class RepoIn(BaseModel):
    repository_url: str = Field(min_length=10, max_length=300)
    branch: str | None = Field(default=None, max_length=200)


def resolve_commit(url: str, branch: str | None):
    """git ls-remote (khong tai ma). Repo GitLab private: thu them SSH bang khoa ~/.ssh/id_ed25519_gitlab cua Server."""
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="/bin/true", SSH_ASKPASS="/bin/true")
    targets = [url + ".git"]
    key, kh = Path.home() / ".ssh" / "id_ed25519_gitlab", Path.home() / ".ssh" / "known_hosts"
    m = REPO_RE.fullmatch(url)
    if m and m.group(1) == "gitlab.com" and key.is_file() and kh.is_file():
        targets.append(f"git@gitlab.com:{m.group(2)}.git")
    ref = f"refs/heads/{branch}" if branch else "HEAD"
    err = ""
    for t in targets:
        e = dict(env)
        if t.startswith("git@"):
            e["GIT_SSH_COMMAND"] = f"ssh -i {key} -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes"
        try:
            r = subprocess.run(["git", "ls-remote", "--symref", t, ref], capture_output=True, text=True, timeout=25, env=e)
        except subprocess.TimeoutExpired:
            err = "het thoi gian ket noi"
            continue
        if r.returncode != 0:
            err = (r.stderr.strip().splitlines() or ["loi git"])[-1][:200]
            continue
        commit, real_branch = None, branch
        for line in r.stdout.splitlines():
            if line.startswith("ref: ") and not branch:
                real_branch = line.split()[1].removeprefix("refs/heads/")
            elif re.match(r"^[0-9a-f]{40}\t", line):
                commit = line[:40]
        if commit:
            return commit, real_branch or "main"
        err = f"khong co nhanh {branch}" if branch else "repo trong"
    raise HTTPException(status_code=422, detail=f"Khong doc duoc repo ({err}). Repo private tren GitLab can deploy key.")


@router.post("/api/scan-requests/repo", dependencies=[Depends(same_origin)])
def submit_repo(body: RepoIn, user=Depends(requester)):
    if not REPO_SUBMIT:
        raise HTTPException(status_code=410, detail="Da tat gui link repo - hay gui thu muc hoac file .zip ma nguon")
    raw = body.repository_url.strip().rstrip("/")
    raw = raw[:-4] if raw.endswith(".git") else raw
    m = REPO_RE.fullmatch(raw)
    if not m:
        raise HTTPException(status_code=422, detail="Chi nhan link https://github.com/<chu>/<repo> hoac https://gitlab.com/<nhom>/<repo>")
    branch = (body.branch or "").strip() or None
    if branch and not BRANCH_RE.fullmatch(branch):
        raise HTTPException(status_code=422, detail="Ten nhanh khong hop le")
    url = f"https://{m.group(1)}/{m.group(2)}"
    submit_quota(user["ip"])
    commit, branch = resolve_commit(url, branch)
    with orch.db() as conn:
        project = _project_for(conn, m.group(2).replace("/", "-").lower(), url)
        job, _ = orch.create_job(conn, uuid.uuid4(), project["id"], "security_scan", branch, commit,
                                 _with_intake({"requested_via": "dashboard", "requested_ip": user["ip"]}), "git", None, user["id"])
        out = _job_out(conn, job["id"])
    orch.log_event("INFO", f"{who(user)} gui yeu cau quet {url}@{branch} ({commit[:12]}) -> job {job['id']}",
                   "audit", job["id"])
    return {"request": _clean(out)}


# ------------------------------------------------------------------ file ZIP
def check_zip(data: bytes) -> int:
    """Kiem tra ZIP truoc khi luu: khong ma hoa, khong symlink, khong ../ hay duong dan tuyet doi,
    gioi han so file va dung luong giai nen (chong zip bomb). Tra ve so file."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        infos = zf.infolist()
    except (zipfile.BadZipFile, ValueError):
        raise HTTPException(status_code=422, detail="File khong phai ZIP hop le")
    if not infos:
        raise HTTPException(status_code=422, detail="File ZIP rong")
    if len(infos) > MAX_ZIP_ENTRIES:
        raise HTTPException(status_code=422, detail=f"ZIP co qua {MAX_ZIP_ENTRIES} file")
    total, files = 0, 0
    for i in infos:
        name = i.filename
        parts = name.replace("\\", "/").split("/")
        if name.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", name) or ".." in parts or "\x00" in name:
            raise HTTPException(status_code=422, detail=f"Duong dan khong an toan trong ZIP: {name[:100]}")
        if i.flag_bits & 0x1:
            raise HTTPException(status_code=422, detail="ZIP co file dat mat khau - khong ho tro")
        if stat.S_ISLNK(i.external_attr >> 16):
            raise HTTPException(status_code=422, detail=f"ZIP chua symlink: {name[:100]}")
        if not i.is_dir():
            files += 1
            total += i.file_size
    if total > MAX_ZIP_UNCOMPRESSED:
        raise HTTPException(status_code=422, detail="Dung luong giai nen vuot 2 GB")
    return files


def stash_zip(sha: str, data: bytes) -> Path:
    """v2.13: ghi ZIP tam ~/whitesec-uploads/<sha256>.zip (quyen 600, ghi file tam roi doi ten)."""
    UPLOAD_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    import shutil
    if shutil.disk_usage(UPLOAD_DIR).free < len(data) + 1024 ** 3:
        raise HTTPException(status_code=507, detail="Server khong du cho trong de nhan ZIP")
    dst = UPLOAD_DIR / f"{sha}.zip"
    tmp = UPLOAD_DIR / f".{sha}.{os.getpid()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.replace(tmp, dst)
    os.utime(dst)                               # lam moi thoi gian (chong bi don khi gui lai cung ZIP)
    return dst


@router.post("/api/scan-requests/zip", dependencies=[Depends(same_origin)])
def submit_zip(file: UploadFile = File(...), project_name: str = Form(..., max_length=200),
               root_folder: str | None = Form(default=None, max_length=200), ban_day_du: int = Form(default=0),   # 29/11d
               env_lo: str | None = Form(default=None, max_length=20000),   # 29/11i: [{file, so_bien}] trinh duyet dem (.env khong gui len)
               user=Depends(requester)):
    submit_quota(user["ip"])
    if not PROJECT_NAME_RE.fullmatch(re.sub(r"\s+", " ", unicodedata.normalize("NFC", project_name or "")).strip()):
        raise HTTPException(status_code=422, detail="Ten du an 1-80 ky tu: chu, so, khoang trang, . _ - ( )")
    root = re.sub(r"[^\w .()\-]+", "_", root_folder or "")[:120] or None
    data = file.file.read(MAX_ZIP + 1)
    if len(data) > MAX_ZIP:
        raise HTTPException(status_code=413, detail="File ZIP vuot 500 MB")
    if not data:
        raise HTTPException(status_code=422, detail="File rong")
    files = check_zip(data)
    kho = kho_info = None
    if ban_day_du:                              # 29/11d: ZIP DAY DU -> ban goc (luu kho) + ZIP quet (luong cu, ket qua quet khong doi)
        import kho_ma
        try:
            kho = kho_ma.chuan_bi(data)
        except ValueError as e:
            raise HTTPException(status_code=422, detail=str(e)[:300]) from None
        try:                                    # 29/11i: gop .env trinh duyet bao + may chu tu thay trong ZIP
            ds = json.loads(env_lo) if env_lo else []
        except ValueError:
            ds = []
        kho["env_lo"] = kho_ma.env_hop_le((kho.get("env_lo") or []) + (ds if isinstance(ds, list) else []))
        data, files = kho["quet"], kho["so_file_quet"]
    sha = hashlib.sha256(data).hexdigest()
    fname = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(file.filename or "source.zip").name)[:120] or "source.zip"
    stash_zip(sha, data)                       # v2.13: ZIP tam tren o dia Server (gui kem job)
    if kho:                                    # 29/11d: luu ban goc (loi o day KHONG lam hong viec gui quet)
        try:
            kho_info = kho_ma.luu(kho)
        except Exception as e:  # noqa: BLE001
            kho_info = {"loi": f"{type(e).__name__}: {str(e)[:200]}"}
            print(f"[kho_ma] luu {sha[:12]}: {kho_info['loi']}", file=sys.stderr, flush=True)
    # v2.14 (dung so do): Backend KHONG ghi database - Scan Job Orchestrator tao source_uploads (chi SHA-256),
    # du an, job, version (ghi_du_lieu.upload) roi tra ve dong job nhu truoc
    d = spool.call("upload", {"request_key": str(uuid.uuid4()), "sha256": sha, "filename": fname, "size_bytes": len(data),
                              "file_count": files, "project_name": project_name, "root_folder": root,
                              "requested_ip": user["ip"], "user_id": user["id"]})
    orch.log_event("INFO", f"{who(user)} gui ma nguon {d['project_name']} v{d['version']} ({root or fname}, {len(data)} byte, "
                   f"{files} file, {sha[:12]}){' - du an moi' if d['project_created'] else ''} -> job {d['job_id']}",
                   "audit", d["job_id"], {"project_id": d["project_id"], "version": d["version"], "sha256": sha})
    return {"request": d["request"], **({"ban_goc": kho_info} if kho_info else {})}   # 29/11d


# ------------------------------------------------------------------ danh sach
SCAN_LIST_SQL = """
SELECT j.id, j.job_type, j.status, j.progress, j.source_type, j.branch, j.requested_commit, j.error_message, j.attempt,
       j.created_at, j.started_at, j.finished_at, j.pipeline_run_id,
       p.id AS project_id, p.name AS project_name, p.repository_url, pv.version, pv.id AS version_id,
       u.username AS requested_by, j.config->>'requested_ip' AS requested_ip,
       su.filename AS upload_filename, su.sha256 AS upload_sha256, su.size_bytes AS upload_size,
       r.report->>'security_gate' AS gate, r.report->'summary' AS summary,
       j.config->'intake'->>'state' AS intake_state, j.config->'intake'->>'branch' AS intake_branch,
       j.config->'intake'->>'web' AS intake_web, j.config->'intake'->>'pipeline_url' AS ci_pipeline_url
FROM public.worker_jobs j
JOIN public.projects p ON p.id = j.project_id
LEFT JOIN public.dashboard_users u ON u.id = j.requested_by
LEFT JOIN public.source_uploads su ON su.id = j.upload_id
LEFT JOIN public.pipeline_runs r ON r.id = j.pipeline_run_id
LEFT JOIN public.project_versions pv ON pv.job_id = j.id
"""


def _clean(row):
    return {k: (v.isoformat() if hasattr(v, "isoformat") else v) for k, v in row.items()}


@router.get("/api/scan-requests")
def list_scan_requests(limit: int = Query(default=20, ge=1, le=100), user=Depends(requester)):
    with orch.db() as conn:
        rows = conn.execute(SCAN_LIST_SQL + " ORDER BY j.id DESC LIMIT %s", (limit,)).fetchall()
    return {"requests": [_clean(r) for r in rows]}


# ------------------------------------------------------------------ quan ly tai khoan (dong lenh)
def _cli():
    import getpass
    import psycopg
    if len(sys.argv) < 3 or sys.argv[1] not in ("add", "passwd", "disable", "list"):
        sys.exit("Cach dung: dashboard-user.sh add|passwd|disable <ten> | list x")
    cmd, name = sys.argv[1], sys.argv[2].lower()
    if cmd != "list" and not re.fullmatch(r"[a-z0-9._-]{3,40}", name):
        sys.exit("Ten dang nhap: 3-40 ky tu a-z 0-9 . _ -")
    with psycopg.connect(os.environ["WHITESEC_DATABASE_URL"]) as c:
        if cmd == "list":
            for r in c.execute("SELECT username, disabled, created_at, last_login_at FROM public.dashboard_users ORDER BY id"):
                print(*r)
            return
        if cmd == "disable":
            n = c.execute("UPDATE public.dashboard_users SET disabled=true WHERE username=%s", (name,)).rowcount
            c.execute("UPDATE public.dashboard_sessions SET revoked_at=now() WHERE user_id IN "
                      "(SELECT id FROM public.dashboard_users WHERE username=%s) AND revoked_at IS NULL", (name,))
            print("Da khoa" if n else "Khong co tai khoan nay")
            return
        pw = getpass.getpass("Mat khau moi (>= 10 ky tu): ")
        if len(pw) < 10 or pw != getpass.getpass("Nhap lai: "):
            sys.exit("Mat khau qua ngan hoac nhap lai khong khop")
        h = hash_password(pw)
        if cmd == "add":
            c.execute("INSERT INTO public.dashboard_users (username, password_hash) VALUES (%s,%s)", (name, h))
            print(f"Da tao tai khoan {name}")
        else:
            n = c.execute("UPDATE public.dashboard_users SET password_hash=%s, disabled=false WHERE username=%s",
                          (h, name)).rowcount
            c.execute("UPDATE public.dashboard_sessions SET revoked_at=now() WHERE user_id IN "
                      "(SELECT id FROM public.dashboard_users WHERE username=%s) AND revoked_at IS NULL", (name,))
            print("Da doi mat khau" if n else "Khong co tai khoan nay")


if __name__ == "__main__":
    _cli()
