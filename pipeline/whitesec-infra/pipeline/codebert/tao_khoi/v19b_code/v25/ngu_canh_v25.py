"""V25 – khối ngữ cảnh = decl + caller (BỎ callee, theo ablation 25/11: callee gây hại, decl/caller trung tính).
Dùng lại nguyên ngu_canh_v24 (không sửa file đã khoá), chỉ đặt MAX_CALLEES = 0 -> mọi hàm con bị loại lý do 'cap'.
Ngân sách: decl ≤ 30 token (≤ 3 câu, không import) -> caller = phần còn lại (chữ ký + ±2 dòng). Tổng ≤ 150."""
import os
import sys

_H = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_H, "..", "v24"))
import ngu_canh_v24 as _M  # noqa: E402

_M.MAX_CALLEES = 0
from ngu_canh_v24 import (T, N, V, TOTAL, DECL_CAP, CALLER_CTX, NO_CONTEXT, MAX_DECLS, MAX_CALLERS,  # noqa: E402,F401
                          build_context_v24, block_text, validate_v24)
MAX_CALLEES = 0
VERSION = "v25a-2026-11-25 (ngu_canh_v24 " + _M.VERSION + ", MAX_CALLEES=0)"
