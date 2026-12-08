"""Backend API -> Scan Job Orchestrator -> PostgreSQL (dung so do ha tang): Backend API KHONG ghi database.

Backend API (whitesec-api, tai khoan database CHI DOC) kiem tra yeu cau roi dat PHIEU YEU CAU:
    ~/whitesec-uploads/spool/req/<id>.json   {id, op, payload, at}
Scan Job Orchestrator (whitesec-orchestrator, tai khoan whitesec_app - noi DUY NHAT con quyen ghi) co 1 luong rieng
kiem thu muc moi 0,3 giay: doi ten phieu -> .work (chi 1 ben xu ly), ghi database, tra PHIEU KET QUA:
    ~/whitesec-uploads/spool/res/<id>.json   {ok, status, detail | data}
Backend cho phieu ket qua (mac dinh toi da 30 giay) roi tra loi dashboard Y NHU TRUOC (dashboard khong doi).
Het gio ma phieu chua duoc nhan -> Backend tu rut phieu (khong tao trung khi nguoi dung gui lai) va bao 503.
Thu muc chi chu so huu doc/ghi (700, file 600); ca 2 dich vu chay cung user. Orchestrator kiem lai moi truong.
"""
import json
import os
import re
import time
import uuid
from pathlib import Path

UPLOAD_DIR = Path(os.environ.get("WHITESEC_UPLOAD_DIR", str(Path.home() / "whitesec-uploads")))
SPOOL = UPLOAD_DIR / "spool"
REQ, RES = SPOOL / "req", SPOOL / "res"
WAIT = float(os.environ.get("WHITESEC_SPOOL_WAIT", "30"))      # giay Backend cho Orchestrator
WORK_WAIT = 120                                                # phieu dang xu ly (.work): cho them toi da
KEEP = 600                                                     # don phieu ket qua / phieu treo cu hon 10 phut
RID = re.compile(r"^[0-9a-f]{32}$")


class Pending(Exception):
    """Het gio cho. picked=False: Orchestrator chua nhan, da rut phieu (khong ghi gi); True: dang xu ly qua lau."""
    def __init__(self, rid, picked):
        super().__init__(rid)
        self.picked = picked


class WriteError(Exception):
    def __init__(self, status: int, detail):
        super().__init__(str(detail))
        self.status, self.detail = status, detail


def _dirs():
    for d in (SPOOL, REQ, RES):
        d.mkdir(mode=0o700, parents=True, exist_ok=True)


def _write(path: Path, obj):
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, default=str)
    os.replace(tmp, path)


# ------------------------------------------------------------------ phia Backend API
def submit(op: str, payload: dict, wait: float | None = None) -> dict:
    """Dat phieu, cho ket qua. Tra ve dict ket qua {ok, status, detail|data}; het gio -> Pending."""
    _dirs()
    rid = uuid.uuid4().hex
    req, res = REQ / f"{rid}.json", RES / f"{rid}.json"
    _write(req, {"id": rid, "op": op, "payload": payload, "at": time.time()})
    end, picked = time.monotonic() + (WAIT if wait is None else wait), False
    while True:
        if res.exists():
            try:
                out = json.loads(res.read_text(encoding="utf-8"))
            except ValueError:            # dang ghi do - doc lai
                time.sleep(0.05)
                continue
            res.unlink(missing_ok=True)
            return out
        if time.monotonic() >= end:
            if picked:                    # da nhan ma qua lau khong xong
                raise Pending(rid, True)
            try:
                req.unlink()              # Orchestrator chua nhan -> rut phieu, khong ghi gi
                raise Pending(rid, False)
            except FileNotFoundError:     # da nhan (dang xu ly) -> cho them
                picked, end = True, time.monotonic() + WORK_WAIT
        time.sleep(0.1)


def call(op: str, payload: dict) -> dict:
    """submit() + doi ket qua thanh HTTPException cua FastAPI (dung trong endpoint POST)."""
    from fastapi import HTTPException
    try:
        out = submit(op, payload)
    except Pending as e:
        raise HTTPException(status_code=503, detail="Scan Job Orchestrator dang xu ly lau - xem lai danh sach sau it phut, "
                            "dung gui lai" if e.picked else "Scan Job Orchestrator khong tra loi (chua ghi gi) - thu lai")
    if not out.get("ok"):
        raise HTTPException(status_code=int(out.get("status") or 500), detail=out.get("detail") or "Loi ghi du lieu")
    return out.get("data") or {}


# ------------------------------------------------------------------ phia Scan Job Orchestrator
def serve_once(handlers: dict, log) -> int:
    _dirs()
    n = 0
    for p in sorted(REQ.glob("*.json"), key=lambda x: x.stat().st_mtime if x.exists() else 0):
        if not RID.fullmatch(p.stem):
            p.unlink(missing_ok=True)
            continue
        work = p.with_suffix(".work")
        try:
            os.rename(p, work)            # nhan phieu (Backend het gio se khong rut duoc nua)
        except FileNotFoundError:
            continue
        out = {"ok": False, "status": 400, "detail": "Phieu yeu cau khong hop le"}
        op = None
        try:
            req = json.loads(work.read_text(encoding="utf-8"))
            op = req.get("op")
            if req.get("id") != p.stem or op not in handlers or not isinstance(req.get("payload"), dict):
                raise WriteError(400, "Phieu yeu cau khong hop le")
            out = {"ok": True, "status": 200, "data": handlers[op](req["payload"])}
        except WriteError as e:
            out = {"ok": False, "status": e.status, "detail": e.detail}
        except Exception as e:  # noqa: BLE001 - HTTPException cua cac ham dung chung hoac loi database
            st = getattr(e, "status_code", None)
            out = {"ok": False, "status": int(st) if st else 500,
                   "detail": getattr(e, "detail", None) or f"Loi ghi du lieu: {type(e).__name__}: {str(e)[:300]}"}
            if not st:
                log("spool_write_failed", op=op, error=str(e)[:300])
        _write(RES / f"{p.stem}.json", out)
        work.unlink(missing_ok=True)
        log("spool_done", op=op, ok=out["ok"], status=out["status"])
        n += 1
    now = time.time()
    for p in list(RES.glob("*.json")) + list(REQ.glob("*.work")) + list(SPOOL.rglob(".*.tmp")):
        try:
            if now - p.stat().st_mtime > KEEP:
                p.unlink(missing_ok=True)
        except FileNotFoundError:
            pass
    return n


def serve_forever(handlers: dict, log, every: float = 0.3):
    log("spool_started", dir=str(SPOOL), ops=sorted(handlers))
    while True:
        try:
            serve_once(handlers, log)
        except Exception as e:  # noqa: BLE001
            log("spool_failed", error=str(e)[:300])
            time.sleep(2)
        time.sleep(every)
