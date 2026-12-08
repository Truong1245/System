import fcntl
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, os.environ.get("AIWS_CI_HOME", "/opt/aiws/ci"))
from aiws_ci import common as C
from aiws_ci.p3_codebert import explain_units

STEP = "aiws-explain"
IO = Path(os.environ.get("AIWS_EXPLAIN_IO", "/io"))
MODELS = Path(os.environ.get("AIWS_MODEL_STORE", "/models"))
WORKER_MODELS = Path(os.environ.get("AIWS_WORKER_MODEL_STORE", "/worker_models"))
WORKER_LOCK = Path(os.environ.get("AIWS_WORKER_LOCK", "/worker.lock"))


class Unavailable(Exception):
    pass


class Skip(Exception):
    pass


def same_checkpoint(ck: Path, name: str, want: str):
    got = C.sha256_file(ck)
    if got == want:
        return True, "SHA-256 model.safetensors trung"
    sums = WORKER_MODELS / name / "SHA256SUMS"
    if not sums.is_file() or C.sha256_file(sums) != want:
        return False, "SHA256SUMS cua worker khong khop luot quet"
    for line in sums.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[-1].lstrip("*").replace("\\", "/").endswith("model.safetensors"):
            ok = parts[0].lower() == got
            return ok, "SHA256SUMS cua worker liet ke dung model.safetensors cua kho CI" if ok else \
                "model.safetensors cua worker KHAC kho CI"
    return False, "SHA256SUMS cua worker khong co dong model.safetensors"


def worker_busy():
    if not WORKER_LOCK.is_file():
        return False
    with WORKER_LOCK.open("rb") as fh:
        try:
            fcntl.flock(fh, fcntl.LOCK_SH | fcntl.LOCK_NB)
            fcntl.flock(fh, fcntl.LOCK_UN)
            return False
        except BlockingIOError:
            return True


class GpuScorer:

    def __init__(self, url, token, mdir: Path, deadline: float):
        self.url, self.token, self.deadline = url.rstrip("/"), token, deadline
        lock = C.read_json(mdir / "model-lock.json", {})
        h = self._call("GET", "/health", None, 10)
        want = (lock.get("files") or {}).get("checkpoint/model.safetensors")
        mode = ((lock.get("inference") or {}).get("mode")) or "head512"
        if h.get("model") != lock.get("name") or not want or h.get("checkpoint") != want:
            raise Unavailable(f"dich vu GPU nap {h.get('model')} ({str(h.get('checkpoint'))[:12]}), "
                              f"kho CI {lock.get('name')} ({str(want)[:12]})")
        if h.get("mode") != mode or mode != "window":
            raise Unavailable(f"cach suy luan khac (GPU {h.get('mode')}, kho CI {mode}) - chi ho tro window")
        if not str(h.get("device", "")).startswith("cuda"):
            raise Unavailable(f"dich vu khong chay GPU (device {h.get('device')})")
        self.mode, self.model = mode, lock.get("name")
        self.device = f"GPU {h.get('gpu_name')} ({self.url})"

    def _call(self, method, path, body, timeout):
        req = urllib.request.Request(self.url + path, method=method,
                                     data=None if body is None else json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json",
                                              "Authorization": f"Bearer {self.token}"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.load(r)
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise Unavailable(f"dich vu GPU {self.url}: {type(e).__name__}: {str(e)[:150]}")

    def score(self, codes, batch=8, start_lines=None):
        codes = [c or "" for c in codes]
        if not codes:
            return []
        if time.time() > self.deadline:
            raise Unavailable("het gio cho phep")
        if worker_busy():
            raise Unavailable("worker bat dau quet - dung, lam bu sau")
        for attempt in range(3):
            try:
                left = max(5, min(300, self.deadline - time.time()))
                return self._call("POST", "/v1/score", {"model": self.model, "codes": codes, "batch": batch,
                                                        "start_lines": start_lines}, left)["results"]
            except Unavailable as e:
                if "HTTP Error 503" not in str(e) or attempt == 2:
                    raise
                time.sleep(5)
            except KeyError:
                raise Unavailable("dich vu GPU tra loi sai dinh dang")

    def probs(self, codes, batch=8):
        return [r["probs"] for r in self.score(codes, batch)]

    def seen_until(self, code, start):
        return None


def refine_lines(sc, u, ex, p, batch, max_groups=40, keep=5):
    best = None
    for b in ex.get("blocks") or []:
        for c, d in (b.get("drop") or {}).items():
            if isinstance(d, (int, float)) and (best is None or d > best[0]):
                best = (d, b, c)
    if not best or best[0] <= 0:
        return []
    _, b, c = best
    cname = C.canon_class(c)
    if cname not in C.GROUPS:
        return []
    gi = C.GROUPS.index(cname)
    lines, s0 = u["code"].split("\n"), u["start"]
    a, z = max(int(b["start"]), s0) - s0, min(int(b["end"]), s0 + len(lines) - 1) - s0
    if z < a:
        return []
    step = max(1, -(-(z - a + 1) // max_groups))
    groups = [(i, min(i + step - 1, z)) for i in range(a, z + 1, step)]
    groups = [g for g in groups if any(lines[k].strip() for k in range(g[0], g[1] + 1))]
    if not groups:
        return []
    variants = []
    for g0, g1 in groups:
        v = list(lines)
        for k in range(g0, g1 + 1):
            v[k] = ""
        variants.append("\n".join(v))
    res = sc.score(variants, batch, [s0] * len(variants))
    base = p[gi]
    scored = sorted(((base - r["probs"][gi], g0 + s0, g1 + s0) for r, (g0, g1) in zip(res, groups)), reverse=True)
    return [{"start": a_, "end": b_, "drop": round(d, 4), "cls": cname} for d, a_, b_ in scored[:keep] if d > 0]


def run(req: dict) -> dict:
    t0 = time.time()
    deadline = t0 + float(req.get("deadline") or 300)
    name, want = str(req.get("model") or ""), req.get("checkpoint_sha256")
    units = []
    for u in req.get("units") or []:
        flagged = [C.canon_class(g) for g in (u.get("classes") or [])]
        flagged = [g for g in flagged if g in C.GROUPS]
        if flagged and isinstance(u.get("code"), str) and isinstance(u.get("start"), int):
            units.append({**u, "flagged": flagged})
    if not units:
        return {"status": "done", "units": 0, "explanations": {}, "reason": "khong co ham CodeBERT gan co"}
    mdir = MODELS / name
    ck = mdir / "checkpoint" / "model.safetensors"
    if not name or not ck.is_file():
        raise Skip(f"kho CI khong co model {name or '?'}")
    if want:
        ok, how = same_checkpoint(ck, name, want)
        if not ok:
            raise Skip(f"checkpoint kho CI khac luot quet ({str(want)[:12]}): {how}")
    url, tok = os.environ.get("AIWS_GPU_URL", "").strip(), os.environ.get("AIWS_GPU_TOKEN", "").strip()
    if not (url and tok):
        raise Unavailable("chua cau hinh AIWS_GPU_URL / AIWS_GPU_TOKEN")
    sc = GpuScorer(url, tok, mdir, deadline)
    C.log(STEP, f"{len(units)} ham CodeBERT gan co, cham diem tren {sc.device}")
    out, batch, blocks = {}, int(req.get("batch") or 8), int(req.get("max_blocks") or 6)
    for n, u in enumerate(units, 1):
        try:
            meta = sc.score([u["code"]], batch, [u["start"]])
            p = meta[0]["probs"]
            th = {g: (0.0 if g in u["flagged"] else 2.0) for g in C.GROUPS}
            ex = explain_units(sc, [u], [p], th, 1, blocks, batch, meta).get(u["id"])
        except Unavailable as e:
            if not out:
                raise
            return {"status": "partial", "device": sc.device, "units": len(out), "explanations": out,
                    "reason": f"{e} - da giai thich {len(out)}/{len(units)} ham, phan con lai lam bu sau"[:500]}
        if ex is not None:
            ex["p_full"] = {g: round(p[C.GROUPS.index(g)], 4) for g in u["flagged"]}
            try:
                ex["lines"] = refine_lines(sc, u, ex, p, batch)
            except Unavailable as e:
                out[str(u["id"])] = ex
                return {"status": "partial", "device": sc.device, "units": len(out), "explanations": out,
                        "reason": f"{e} - da giai thich {len(out)}/{len(units)} ham, phan con lai lam bu sau"[:500]}
            except Exception:
                pass
            out[str(u["id"])] = ex
        if n % 50 == 0:
            C.log(STEP, f"  {n}/{len(units)} ham ({round(time.time() - t0)} s)")
    return {"status": "done", "device": sc.device, "units": len(out), "explanations": out}


def main():
    t0 = time.time()
    try:
        req = json.loads((IO / "in.json").read_text(encoding="utf-8"))
        res = run(req)
    except Skip as e:
        res = {"status": "skipped", "units": 0, "explanations": {}, "reason": str(e)[:500]}
    except Unavailable as e:
        res = {"status": "unavailable", "units": 0, "explanations": {}, "reason": str(e)[:500]}
    except Exception as e:
        res = {"status": "unavailable", "units": 0, "explanations": {}, "reason": f"{type(e).__name__}: {str(e)[:400]}"}
    res["seconds"] = round(time.time() - t0, 1)
    tmp = IO / ".out.json.tmp"
    tmp.write_text(json.dumps(res, ensure_ascii=False))
    os.replace(tmp, IO / "out.json")
    C.log(STEP, f"{res['status']}: {res['units']} ham trong {res['seconds']} s"
                f"{' - ' + res['reason'] if res.get('reason') else ''}")


if __name__ == "__main__":
    main()