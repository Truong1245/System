"""Lop mong cho dich vu GPU tren laptop: chay NGUYEN aiws_infer.py (ban cua nhom), chi them vao /health
checkpoint_sha256 (SHA-256 cua SHA256SUMS trong thu muc model - worker dung de chac GPU cung model) va gpu_name."""
import hashlib, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import aiws_infer as A

def _sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()

def _wrap(orig):
    def info(self):
        d = orig(self)
        s = Path(str(d.get("model_dir", ""))) / "SHA256SUMS"
        d["checkpoint_sha256"] = _sha(s) if s.is_file() else None
        try:
            import torch
            d["gpu_name"] = torch.cuda.get_device_name(0) if str(d.get("device", "")).startswith("cuda") else None
        except Exception:
            d["gpu_name"] = None
        return d
    return info

for _n in ("CodeBertInference", "MultiLabelInference"):
    _c = getattr(A, _n, None)
    if _c is not None and "info" in _c.__dict__:
        _c.info = _wrap(_c.__dict__["info"])

if __name__ == "__main__":
    sys.exit(A.main())
