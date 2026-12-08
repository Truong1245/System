"""v2.4 - Bo nhap ma (Server 192.168.12.200): dua ma can quet len GitLab de GitLab CI chay quet.

Chi dung khi WHITESEC_SOURCE_MODE=gitlab. Orchestrator goi process_one() trong vong lap:
  link GitHub / GitLab -> tai repo (ban sao tren Server), day DUNG commit len whitesec-intake, nhanh scan/<job>
                          (giu nguyen ma commit goc)
  file ZIP             -> lay tu PostgreSQL, kiem SHA-256, giai nen AN TOAN, tao 1 commit, day len nhanh zip/<job>
Day len GitLab -> GitLab tu tao pipeline (cau hinh .gitlab-ci.yml o nhanh ci-config) -> GitLab Runner trong LAN
-> /api/ci/jobs/<job>/start -> Orchestrator giao job cho Pipeline, Pipeline lay ma TU GITLAB (deploy key chi doc).

Quyen GHI len GitLab: khoa SSH ~/.ssh/id_ed25519_intake_rw = deploy key CO quyen ghi, CHI gan vao project
whitesec-intake (nhanh ci-config duoc bao ve, deploy key khong day duoc). Khong dung token ca nhan.
Khong chay lenh nao lay tu noi dung ma nguon; git chi tai/ghi du lieu.
"""
import hashlib
import io
import os
import re
import shutil
import stat
import subprocess
import tempfile
import zipfile
from pathlib import Path

MODE = os.environ.get("WHITESEC_SOURCE_MODE", "direct").strip().lower()
INTAKE_REPO = os.environ.get("WHITESEC_INTAKE_REPO", "git@gitlab.com:truong-group2/whitesec-intake.git")
INTAKE_WEB = os.environ.get("WHITESEC_INTAKE_WEB", "https://gitlab.com/truong-group2/whitesec-intake")
CI_WAIT_MINUTES = int(os.environ.get("WHITESEC_CI_WAIT_MINUTES", "15"))
HOME = Path.home()
CACHE = Path(os.environ.get("WHITESEC_INTAKE_CACHE", str(HOME / "whitesec-intake-cache")))
INTAKE_KEY = Path(os.environ.get("WHITESEC_INTAKE_KEY", str(HOME / ".ssh" / "id_ed25519_intake_rw")))
SOURCE_GITLAB_KEY = HOME / ".ssh" / "id_ed25519_gitlab"      # khoa CHI DOC co san (doc repo GitLab private)
KNOWN_HOSTS = HOME / ".ssh" / "known_hosts"
REPO_RE = re.compile(r"^https://(github\.com|gitlab\.com)/([A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)+)$")
INTAKE_RE = re.compile(r"^git@gitlab\.com:[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)+\.git$")
SHA40 = re.compile(r"^[0-9a-f]{40}$")
MAX_FILES, MAX_FILE, MAX_TOTAL = 50000, 200 * 1024 * 1024, 2 * 1024 * 1024 * 1024   # v2.6.1: ZIP <= 500 MB
GIT_TIMEOUT = 1200


class IntakeError(RuntimeError):
    pass


def enabled():
    return MODE == "gitlab"


def _ssh_cmd(key: Path):
    return (f"ssh -i {key} -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes "
            f"-o UserKnownHostsFile={KNOWN_HOSTS}")


def _git(args, env_key: Path | None = None, cwd=None, timeout=GIT_TIMEOUT):
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="/bin/true", SSH_ASKPASS="/bin/true",
               GIT_CONFIG_NOSYSTEM="1")
    env.pop("GIT_SSH_COMMAND", None)
    if env_key is not None:
        env["GIT_SSH_COMMAND"] = _ssh_cmd(env_key)
    try:
        r = subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise IntakeError(f"git {args[0]}: qua {timeout}s")
    if r.returncode != 0:
        msg = (r.stderr.strip().splitlines() or ["loi git"])[-1]
        raise IntakeError(f"git {args[0]}: {msg[:300]}")
    return r.stdout


def _check_intake():
    if not INTAKE_RE.fullmatch(INTAKE_REPO):
        raise IntakeError(f"WHITESEC_INTAKE_REPO khong hop le: {INTAKE_REPO}")
    if not INTAKE_KEY.is_file():
        raise IntakeError(f"Chua co khoa ghi GitLab {INTAKE_KEY} (chay upgrade-v2.4.sh)")


def _source_remote(url: str):
    """Link https://github.com/a/b -> chinh link do (HTTPS, khong khoa). GitLab private -> SSH bang khoa chi doc."""
    m = REPO_RE.fullmatch(url)
    if not m:
        raise IntakeError(f"Link repo khong hop le: {url}")
    if m.group(1) == "gitlab.com" and SOURCE_GITLAB_KEY.is_file():
        return f"git@gitlab.com:{m.group(2)}.git", SOURCE_GITLAB_KEY
    return url + ".git", None


def import_git(job_id: int, url: str, commit: str):
    """Day DUNG commit (giu ma commit goc) len nhanh scan/<job>. Ban sao repo luu o CACHE de lan sau nhanh hon."""
    if not SHA40.fullmatch(commit or ""):
        raise IntakeError("Commit khong hop le")
    _check_intake()
    remote, key = _source_remote(url)
    mirror = CACHE / "repos" / (hashlib.sha256(url.encode()).hexdigest()[:16] + ".git")
    mirror.parent.mkdir(parents=True, exist_ok=True)
    if not mirror.exists():
        _git(["clone", "--mirror", "--quiet", remote, str(mirror)], key)
    else:
        has = subprocess.run(["git", "--git-dir", str(mirror), "cat-file", "-e", f"{commit}^{{commit}}"],
                             capture_output=True).returncode == 0
        if not has:
            _git(["--git-dir", str(mirror), "remote", "update", "--prune"], key)
    if subprocess.run(["git", "--git-dir", str(mirror), "cat-file", "-e", f"{commit}^{{commit}}"],
                      capture_output=True).returncode != 0:
        raise IntakeError(f"Commit {commit[:12]} khong ton tai trong {url}")
    branch = f"scan/{int(job_id)}"
    _git(["--git-dir", str(mirror), "push", "--quiet", INTAKE_REPO, f"{commit}:refs/heads/{branch}"], INTAKE_KEY)
    return {"branch": branch, "commit": commit, "repo": INTAKE_REPO, "web": f"{INTAKE_WEB}/-/tree/{branch}",
            "origin": url}


def safe_extract(data: bytes, dest: Path):
    """Giai nen giong worker (khong symlink, ../, duong dan tuyet doi, file ma hoa, gioi han so file/dung luong)
    + KHONG nhan thu muc .git (git se coi la repo con / bo qua)."""
    root = dest.resolve()
    files = total = 0
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        for info in zf.infolist():
            name = info.filename.replace("\\", "/")
            parts = [x for x in name.split("/") if x not in ("", ".")]
            if name.startswith("/") or re.match(r"^[A-Za-z]:", name) or ".." in parts or "\x00" in name:
                raise IntakeError(f"ZIP co duong dan khong an toan: {name[:100]}")
            if any(p.lower() == ".git" for p in parts):
                raise IntakeError(f"ZIP chua thu muc .git: {name[:100]}")
            if info.flag_bits & 0x1 or stat.S_ISLNK(info.external_attr >> 16):
                raise IntakeError(f"ZIP co file ma hoa hoac symlink: {name[:100]}")
            if info.is_dir() or not parts:
                continue
            target = root.joinpath(*parts)
            if root not in target.parents:
                raise IntakeError(f"ZIP co duong dan ra ngoai thu muc: {name[:100]}")
            files += 1
            if files > MAX_FILES:
                raise IntakeError("ZIP co qua nhieu file")
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as fsrc, open(target, "xb") as fdst:
                size = 0
                while chunk := fsrc.read(1 << 20):
                    size += len(chunk)
                    total += len(chunk)
                    if size > MAX_FILE or total > MAX_TOTAL:
                        raise IntakeError("ZIP giai nen vuot gioi han dung luong (chong zip bomb)")
                    fdst.write(chunk)
    if files == 0:
        raise IntakeError("ZIP khong co file nao")
    return files


def import_zip(job_id: int, data: bytes, sha256: str, filename: str):
    """Giai nen an toan -> 1 commit (ghi SHA-256 cua ZIP) -> day len nhanh zip/<job>."""
    if hashlib.sha256(data).hexdigest() != sha256:
        raise IntakeError("File ZIP khong khop SHA-256")
    _check_intake()
    (CACHE / "zip-work").mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix=f"zip-{int(job_id)}-", dir=CACHE / "zip-work"))
    try:
        files = safe_extract(data, work)
        _git(["init", "--quiet", "-b", "zip"], cwd=work)
        _git(["add", "--all", "--force", "."], cwd=work)
        safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", filename or "source.zip")[:120]
        msg = f"WhiteSec ZIP upload {safe_name}\n\nsha256: {sha256}\nfiles: {files}\njob: {int(job_id)}\n"
        _git(["-c", "user.name=WhiteSec Intake", "-c", "user.email=intake@whitesec.local", "-c", "commit.gpgsign=false",
              "commit", "--quiet", "--no-verify", "-m", msg], cwd=work)
        commit = _git(["rev-parse", "HEAD"], cwd=work).strip()
        branch = f"zip/{int(job_id)}"
        _git(["push", "--quiet", INTAKE_REPO, f"HEAD:refs/heads/{branch}"], INTAKE_KEY, cwd=work)
        return {"branch": branch, "commit": commit, "repo": INTAKE_REPO, "web": f"{INTAKE_WEB}/-/tree/{branch}",
                "origin": f"upload://{sha256}", "files": files}
    finally:
        for p in [work, *work.rglob("*")]:
            try:
                if p.is_dir() and not p.is_symlink():
                    p.chmod(0o755)
            except OSError:
                pass
        shutil.rmtree(work, ignore_errors=True)


def process_one(orch, log=print):
    """Nhap 1 job (neu co). Tra ve id job da xu ly hoac None."""
    if not enabled():
        return None
    with orch.db("whitesec-intake") as conn:
        for row in orch.expire_intake(conn, CI_WAIT_MINUTES):
            orch.log_event("WARNING", f"Job {row['id']}: het thoi gian cho GitLab -> failed", "worker", row["id"])
        job = orch.pick_intake_job(conn)
        if job is None:
            return None
        project = conn.execute("SELECT repository_url FROM public.projects WHERE id=%s", (job["project_id"],)).fetchone()
        upload = None
        if job["source_type"] == "upload":
            upload = conn.execute("SELECT sha256, filename, content FROM public.source_uploads WHERE id=%s",
                                  (job["upload_id"],), binary=True).fetchone()
    try:
        if job["source_type"] == "upload":
            if upload is None:
                raise IntakeError("Khong co file ZIP cua job")
            info = import_zip(job["id"], bytes(upload["content"]), upload["sha256"], upload["filename"])
        else:
            info = import_git(job["id"], project["repository_url"], job["requested_commit"])
    except Exception as e:  # noqa: BLE001 - loi nhap -> job failed (khong bao gio PASS)
        msg = f"Dua ma len GitLab that bai: {e}"
        with orch.db("whitesec-intake") as conn:
            orch.intake_failed(conn, job["id"], msg)
        orch.log_event("ERROR", f"Job {job['id']}: {msg}", "worker", job["id"])
        log({"event": "intake_failed", "job_id": job["id"], "error": str(e)[:300]})
        return job["id"]
    with orch.db("whitesec-intake") as conn:
        orch.intake_pushed(conn, job["id"], info)
    orch.log_event("INFO", f"Job {job['id']}: da day len GitLab {info['branch']} ({info['commit'][:12]})", "worker",
                   job["id"], {"branch": info["branch"], "commit": info["commit"], "origin": info["origin"]})
    log({"event": "intake_pushed", "job_id": job["id"], "branch": info["branch"], "commit": info["commit"]})
    return job["id"]
