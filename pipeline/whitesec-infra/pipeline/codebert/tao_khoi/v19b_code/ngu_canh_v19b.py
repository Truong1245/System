"""V19B / S2 – chọn và cắt hàm con trong CÙNG FILE làm ngữ cảnh cho một unit (cục bộ, không API, không Semgrep,
không nhãn). Dựa trên ts_ngu_canh.py (S1).

  build_context(p, unit_start, unit_end, tok=None, mode="syntax") -> {"target", "callees", "dropped"}
      payload theo SCHEMA_NGU_CANH_V19B: callees[{name, scope, snippet, tokens, call_lines, rank, resolved_by}],
      dropped[{name, reason}], reason ∈ REASONS.  Không có hàm đích (đoạn module / không ghép được) -> rỗng.
  resolve(p, call, target, defs) -> (Def | None, reason | None, resolved_by | None)
  snippet(p, d, tok, budget=44) -> (text, n_tokens, truncated) | None (chữ ký đã vượt ngân sách)
  validate_payload(payload) -> [lỗi]

Quy tắc phân giải (receiver × ngôn ngữ, đã chốt 2026-11-21):
  self/this/$this, cls/static/self:: -> method CÙNG class của hàm đích; không thấy -> external (có thể kế thừa)
  parent/super -> external · Tên class (Helper.write) -> method của class đó · new X / X() -> constructor của X
  không receiver: Python/JS/PHP -> hàm cấp module; Java -> method cùng class (this ngầm), overload lọc theo số đối số
  biểu thức khác (db.all) -> chỉ khi tên DUY NHẤT trong file (resolved_by=unique_name), không thì external
  ≥ 2 ứng viên -> ambiguous · chính hàm đích -> self_call · hàm có tên định nghĩa bên trong hàm đích -> in_target
Xếp hạng (mode="syntax", V19): (1) hàm con nhận tham số của hàm đích, (2) dòng gọi đầu tiên. Tối đa MAX_CALLEES (=1).
mode="rules" (V21): (0) hàm con có gọi tên trong luat_ngu_canh.yaml (sink/source/sanitizer, hợp mọi nhóm) xếp trước;
  khi cắt đoạn, câu lệnh chứa lời gọi chạm luật được giữ trước câu lệnh dùng tham số. Luật chỉ để chọn, không vào khối.
mode="v22": khối = [khai báo cấp file/class hàm đích dùng (không import, ≤ DECL_BUDGET, ≤ MAX_DECLS câu)] → [hàm con như
  V19, ngân sách còn lại] → [1 caller: chữ ký + DÒNG gọi hàm đích, nếu còn chỗ]; tổng ≤ budget (90). Mỗi phần là 1 phần
  tử trong payload.callees có thêm "kind" ∈ decl|callee|caller (train/infer không đổi: nối snippet bằng '\n').
  call_lines (mốc cửa sổ case 2): decl = dòng dùng đầu tiên; callee = dòng gọi; caller = dòng đầu unit.
Cắt đoạn: chữ ký + câu lệnh dùng tham số CỦA HÀM CON trước, rồi câu lệnh khác theo thứ tự, ≤ budget token BPE
CodeBERT (mặc định 1 hàm con × 90), không cắt ngang câu lệnh, giữ thứ tự gốc; phần bỏ thay bằng '...' (Python) / '// ...' (Java, JS, PHP)."""
from __future__ import annotations

import os
import re
import textwrap

import ts_ngu_canh as T
import ts_parse as _tp

VERSION = "s2e-2026-11-22"
MAX_CALLEES = 1          # chốt 2026-11-21: 1 hàm con × 90 token (S2 đo: 81% bị cắt ở 2 × 44)
CALLEE_BUDGET = 90
DECL_BUDGET = 30         # V22: trần token cho khai báo (đi trước) -> hàm con còn ≥ 60 trong 90
MAX_DECLS = 3
MAX_CALLERS = 1
ALLOW_UNIQUE_NAME = True  # cờ ablation: receiver biểu thức + tên duy nhất trong file
REASONS = ("ambiguous", "self_call", "external", "cap", "token_budget", "in_target")
_HERE = os.path.dirname(os.path.abspath(__file__))
TOKENIZER_JSON = os.environ.get("AIWS_TOKENIZER_JSON") or os.path.normpath(
    os.path.join(_HERE, "..", "release", "V15", "model_V15", "checkpoint", "tokenizer.json"))
_TOK = None
RULES_YAML = os.path.join(_HERE, "luat_ngu_canh.yaml")
_RULES = {}


def load_rules(path=RULES_YAML):
    """V21: luat_ngu_canh.yaml -> ({lang: set(tên lời gọi chạm luật)}, sha256 file). Hợp sink + source + sanitizer
    của MỌI nhóm (bộ trích không biết nhãn). Chỉ dùng để CHỌN / XẾP, không sinh điểm."""
    import hashlib
    import yaml
    if path not in _RULES:
        raw = open(path, "rb").read()
        d = yaml.safe_load(raw.decode("utf-8"))
        names = {lang: set(v.get("sink") or []) | set(v.get("source") or []) | set(v.get("sanitizer") or [])
                 for lang, v in (d.get("langs") or {}).items()}
        _RULES[path] = (names, hashlib.sha256(raw).hexdigest(), d.get("version"))
    return _RULES[path]


class Tok:
    """Đếm token BPE CodeBERT (tokenizer.json của gói model; không thêm <s></s>)."""

    def __init__(self, path=TOKENIZER_JSON):
        from tokenizers import Tokenizer
        self.t = Tokenizer.from_file(path)

    def count(self, s):
        return len(self.t.encode(s, add_special_tokens=False).ids)


def default_tok():
    global _TOK
    if _TOK is None:
        _TOK = Tok()
    return _TOK


# ----------------------------------------------------------------------------- phân giải
def _inside(d, target):
    return d.start_byte > target.start_byte and d.end_byte <= target.end_byte


def _top_level(d):
    return d.scope is None and d.parent_def is None


def _member(d, cls):
    return cls is not None and d.scope == cls and d.parent_def is None


def resolve(p, call, target, defs, allow_unique_name=None):
    allow_unique_name = ALLOW_UNIQUE_NAME if allow_unique_name is None else allow_unique_name
    lang, name, rk = p.lang, call.name, call.receiver_kind
    same = [d for d in defs if d.name == name]
    if rk is None and any(_inside(d, target) for d in same):
        return None, "in_target", None
    cands, by = [], None
    if rk in ("self", "cls"):
        cands, by = [d for d in same if _member(d, target.scope)], ("self_this" if rk == "self" else "cls")
    elif rk == "parent":
        return None, "external", None
    elif rk == "name":
        cls = T._tp._short(call.receiver or "")
        cands, by = [d for d in same if _member(d, cls)], "class_name"
    elif rk == "new":
        cands, by = [d for d in defs if _member(d, name) and d.kind == "constructor"], "constructor"
    elif rk is None:
        if lang == "Java":
            cands, by = [d for d in same if _member(d, target.scope)], "same_class"
        else:
            cands, by = [d for d in same if _top_level(d)], "module_fn"
            if not cands:                       # Python Repo(conn): gọi tên class = constructor
                cands, by = [d for d in defs if _member(d, name) and d.kind == "constructor"], "constructor"
    else:  # expr
        pool = [d for d in same if d.parent_def is None]
        if len(pool) == 1 and allow_unique_name:
            cands, by = pool, "unique_name"
        elif len(pool) == 1:
            return None, "external", None
        elif len(pool) > 1:
            return None, "ambiguous", None
    if len(cands) > 1 and call.n_args >= 0:     # overload: lọc theo số đối số
        k = [d for d in cands if len(d.params) == call.n_args]
        cands = k or cands
    if not cands:
        return None, "external", None
    if len(cands) > 1:
        return None, "ambiguous", None
    d = cands[0]
    if d.start_byte == target.start_byte:
        return None, "self_call", None
    return d, None, by


# ----------------------------------------------------------------------------- cắt đoạn
def _reindent(p, a, b, col):
    """Đoạn src[a:b] bắt đầu ở cột col -> chuỗi nhiều dòng giữ thụt lề tương đối."""
    return (" " * col + T.text(p, a, b)).expandtabs(4)


def snippet(p, d, tok=None, budget=CALLEE_BUDGET, rule_names=None):
    tok = tok or default_tok()
    br = T.body_ranges(p, d)
    lang = p.lang
    col0 = d.node.start_point[1]
    sig = textwrap.dedent((" " * col0 + br["sig_text"]).expandtabs(4)).rstrip()
    if d.kind in ("arrow", "anonymous") and d.name and not re.match(r"(async\s+)?(function\*?\s+)?\$?" + re.escape(d.name) + r"\b", sig):
        sig = ("$" if lang == "PHP" else "") + d.name + " = " + sig          # const f = () => ... : giữ tên hàm con
        assigned = True
    else:
        assigned = False
    stmts = br["stmts"]
    brace = lang != "Python" and sig.endswith("{")
    gap = "..." if lang == "Python" else "// ..."
    params = set(d.params)
    bodies = []
    for s in stmts:
        ls = p.src.rfind(b"\n", 0, s["start_byte"]) + 1
        col = len(p.src[ls:s["start_byte"]].decode("utf-8", errors="replace").expandtabs(4))
        bodies.append(_reindent(p, s["start_byte"], s["end_byte"], col))
    base = min((len(x) - len(x.lstrip(" ")) for x in bodies), default=0)
    ind = "    "

    def render(chosen):
        lines, last = [sig], -1
        for i in sorted(chosen):
            if i != last + 1:
                lines.append(ind + gap)
            blk = "\n".join(ind + ln[base:] if ln.strip() else "" for ln in bodies[i].split("\n"))
            lines.append(blk)
            last = i
        if last != len(stmts) - 1:
            lines.append(ind + gap)
        if brace:
            lines.append("};" if assigned else "}")
        return "\n".join(lines)

    if not stmts:
        txt = sig if not brace else sig + ("\n};" if assigned else "\n}")
        n = tok.count(txt)
        return (txt, n, False) if n <= budget else None
    if tok.count(render([])) > budget:
        return None
    order = []
    if rule_names:                                  # V21: câu lệnh chứa lời gọi chạm luật được giữ trước
        hits = [c.start_byte for c in T.calls_v2(p, d) if c.name in rule_names]
        order = [i for i, s in enumerate(stmts) if any(s["start_byte"] <= b < s["end_byte"] for b in hits)]
    order += [i for i, s in enumerate(stmts) if params & set(s["idents"]) and i not in order]
    order += [i for i in range(len(stmts)) if i not in order]
    chosen = []
    for i in order:
        if tok.count(render(chosen + [i])) <= budget:
            chosen.append(i)
    txt = render(chosen)
    return txt, tok.count(txt), len(chosen) < len(stmts)


def parse_errors(code, lang):
    return _tp.analyze(code, lang)["n_err"]


# ----------------------------------------------------------------------------- dựng ngữ cảnh
def build_context(p, unit_start, unit_end, tok=None, mode="syntax", defs=None, targets=None,
                  max_callees=None, budget=None, allow_unique_name=None, rules_path=None, decls=None, callers=None):
    """decls / callers (chỉ mode v22): nguon_v22.decl_index(p) / nguon_v22.caller_index(p, defs) tính sẵn theo file."""
    max_callees = MAX_CALLEES if max_callees is None else max_callees
    budget = CALLEE_BUDGET if budget is None else budget
    if mode not in ("syntax", "rules", "v22"):
        raise ValueError(f"mode {mode!r}: chỉ 'syntax' (V19), 'rules' (V21) hoặc 'v22'")
    out = {"target": None, "callees": [], "dropped": []}
    if p is None:
        return out
    tok = tok or default_tok()
    defs = defs if defs is not None else T.defs_v2(p)
    targets = targets if targets is not None else T.targets_v2(p)
    target = T.match_unit(targets, unit_start, unit_end)
    if target is None:
        return out
    out["target"] = {"name": target.name, "scope": target.scope, "start_line": target.start_line,
                     "end_line": target.end_line}
    groups, order, dropped, seen_drop = {}, [], [], set()

    def drop(name, reason):
        if (name, reason) not in seen_drop:
            seen_drop.add((name, reason))
            dropped.append({"name": name, "reason": reason})

    tparams = set(target.params)
    for c in T.calls_v2(p, target):
        if not unit_start <= c.line <= unit_end:   # chỉ lời gọi NẰM TRONG unit (def tree-sitter có thể rộng hơn unit lizard)
            continue
        d, reason, by = resolve(p, c, target, defs, allow_unique_name)
        if d is None:
            drop(c.name, reason)
            continue
        g = groups.get(d.start_byte)
        if g is None:
            g = groups[d.start_byte] = {"def": d, "by": by, "lines": [], "takes": False}
            order.append(d.start_byte)
        if c.line not in g["lines"]:
            g["lines"].append(c.line)
        g["takes"] |= bool(tparams & set(c.arg_idents))
    rule_names = None
    if mode == "rules":                             # V21: hàm con có gọi sink/source/sanitizer xếp trước
        rule_names = load_rules(rules_path or RULES_YAML)[0].get(p.lang, set())
        for g in groups.values():
            g["rule"] = any(c.name in rule_names for c in T.calls_v2(p, g["def"]))
        ranked = sorted((groups[k] for k in order), key=lambda g: (not g["rule"], not g["takes"], min(g["lines"])))
    else:
        ranked = sorted((groups[k] for k in order), key=lambda g: (not g["takes"], min(g["lines"])))
    pre, total = [], budget
    if mode == "v22":                               # V22 phần 1: khai báo (đi trước hàm con)
        pre = _v22_decls(p, target, unit_start, unit_end, tok, min(DECL_BUDGET, total), decls, defs, drop)
        if pre:
            budget = total - tok.count("\n".join(x["snippet"] for x in pre) + "\n")
    for g in ranked:
        d = g["def"]
        if len(out["callees"]) >= max_callees:
            drop(d.name, "cap")
            continue
        sn = snippet(p, d, tok, budget, rule_names) if budget > 0 else None
        if sn is None:
            drop(d.name, "token_budget")
            continue
        out["callees"].append({"name": d.name, "scope": d.scope, "snippet": sn[0], "tokens": sn[1],
                               "call_lines": sorted(g["lines"]), "rank": len(out["callees"]) + 1,
                               "resolved_by": g["by"], "truncated": sn[2],
                               **({"touches_rule": g["rule"]} if mode == "rules" else {}),
                               **({"kind": "callee"} if mode == "v22" else {})})
    if mode == "v22":                               # V22 phần 3: caller nếu còn chỗ; tổng kiểm lại bằng token thật
        parts = pre + out["callees"]
        cl = _v22_caller(p, target, unit_start, tok, total, parts, callers, defs, drop)
        parts += cl
        while parts and tok.count("\n".join(x["snippet"] for x in parts)) > total:
            x = parts.pop()                         # BPE nối biên hiếm khi làm vượt: bỏ phần cuối
            drop(x["name"], "token_budget")
        for i, x in enumerate(parts):
            x["rank"] = i + 1
        out["callees"] = parts
    out["dropped"] = dropped
    return out


def _gap(lang):
    return "..." if lang == "Python" else "// ..."


def _v22_decls(p, target, a, b, tok, cap, decls, defs, drop):
    import nguon_v22 as V
    idx = decls if decls is not None else V.decl_index(p)
    fnames = {d.name for d in defs}
    use = V.used_first_line(p, target, a, b)
    hits = sorted(((ln, n) for n, ln in use.items() if n in idx and idx[n][0] != "import" and n not in fnames))
    out, seen, txts = [], set(), []
    for ln, n in hits:
        kind, node = idx[n]
        if node.start_byte in seen:                 # a, b = 1, 2 -> một câu
            continue
        if len(out) >= MAX_DECLS:
            drop(n, "cap")
            continue
        ls = p.src.rfind(b"\n", 0, node.start_byte) + 1
        col = len(p.src[ls:node.start_byte].decode("utf-8", errors="replace").expandtabs(4))
        txt = textwrap.dedent(_reindent(p, node.start_byte, node.end_byte, col)).strip("\n")
        if tok.count("\n".join(txts + [txt])) > cap:
            drop(n, "token_budget")
            continue
        seen.add(node.start_byte)
        txts.append(txt)
        out.append({"name": n, "scope": kind, "snippet": txt, "tokens": tok.count(txt), "call_lines": [ln],
                    "rank": 0, "resolved_by": "decl_" + kind, "truncated": False, "kind": "decl"})
    return out


def _v22_caller(p, target, unit_start, tok, total, parts, callers, defs, drop):
    import nguon_v22 as V
    idx = callers if callers is not None else V.caller_index(p, defs)
    cands = [(d, c) for d, c in idx.get(target.start_byte, [])
             if not (d.start_byte >= target.start_byte and d.end_byte <= target.end_byte)]
    cands.sort(key=lambda dc: (dc[1].n_args == 0, dc[1].line))
    used = tok.count("\n".join(x["snippet"] for x in parts) + "\n") if parts else 0
    out = []
    for d, c in cands:
        if out:
            drop(d.name, "cap")
            continue
        br = T.body_ranges(p, d)
        col0 = d.node.start_point[1]
        sig = textwrap.dedent((" " * col0 + br["sig_text"]).expandtabs(4)).rstrip()
        ls = p.src.rfind(b"\n", 0, c.start_byte) + 1
        le = p.src.find(b"\n", c.start_byte)
        line = p.src[ls:le if le >= 0 else len(p.src)].decode("utf-8", errors="replace").strip()
        g = _gap(p.lang)
        txt = "\n".join([sig, "    " + g, "    " + line, "    " + g] + (["}"] if p.lang != "Python" and sig.endswith("{") else []))
        n = tok.count(txt)
        if used + n > total:
            drop(d.name, "token_budget")
            continue
        out.append({"name": d.name, "scope": d.scope, "snippet": txt, "tokens": n, "call_lines": [unit_start],
                    "rank": 0, "resolved_by": "caller", "truncated": True, "kind": "caller"})
    return out


def validate_payload(pl, max_callees=None):
    max_callees = MAX_CALLEES if max_callees is None else max_callees
    err = []
    if set(pl) - {"target", "callees", "dropped"} or not {"callees", "dropped"} <= set(pl):
        err.append(f"khoa payload sai: {sorted(pl)}")
    for i, c in enumerate(pl.get("callees", [])):
        need = {"name": str, "snippet": str, "tokens": int, "call_lines": list, "rank": int}
        for k, ty in need.items():
            if not isinstance(c.get(k), ty):
                err.append(f"callees[{i}].{k} sai kieu")
        if not (c.get("scope") is None or isinstance(c.get("scope"), str)):
            err.append(f"callees[{i}].scope sai kieu")
        if c.get("rank") != i + 1:
            err.append(f"callees[{i}].rank != {i + 1}")
        if any(not isinstance(x, int) for x in c.get("call_lines", [])):
            err.append(f"callees[{i}].call_lines khong phai so")
    if any(c.get("kind") for c in pl.get("callees", [])):      # V22: mỗi loại có trần riêng
        k = [c.get("kind") for c in pl["callees"]]
        if k.count("callee") > max_callees or k.count("decl") > MAX_DECLS or k.count("caller") > MAX_CALLERS:
            err.append("qua tran V22")
    elif len(pl.get("callees", [])) > max_callees:
        err.append("qua MAX_CALLEES")
    for i, d in enumerate(pl.get("dropped", [])):
        if d.get("reason") not in REASONS:
            err.append(f"dropped[{i}].reason la {d.get('reason')!r}")
    return err
