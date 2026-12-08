"""V24 – khối ngữ cảnh tĩnh 150 token (tree-sitter, CÙNG FILE, không nhãn, không API, không luật source/sink).
Module MỚI: không sửa ngu_canh_v19b.py / nguon_v22.py (đã khoá cho V19/V22), chỉ import và dùng lại.

  build_context_v24(p, unit_start, unit_end, tok, defs, targets, decls, callers) -> payload
      {"target", "callees": [phần khối, có "kind" ∈ decl|callee|caller], "dropped": [{name, reason}]}
  Ngân sách bậc thang, tổng ≤ TOTAL (150):
      decl   ≤ DECL_CAP (30), ≤ 3 câu, KHÔNG import (như V22; import để V25)
      callee ≤ CALLEE_CAP (90) + phần decl không dùng; tối đa 2 hàm con, mỗi hàm con = CẮT LÁT XUÔI (slice_snippet)
      caller = phần còn lại; 1 caller: chữ ký + ±2 dòng quanh dòng gọi hàm đích (thu ±1, ±0 nếu không vừa)
  slice_snippet(p, d, tok, budget): giữ chữ ký; tập theo dõi = tham số hàm con; duyệt câu lệnh theo thứ tự (2 lượt):
      câu lá dùng tên trong tập -> giữ, phép gán/khai báo/vòng for thêm biến vế trái vào tập (bắc cầu);
      câu ghép (if/for/while/try/switch...) -> giữ dòng đầu (điều kiện) nếu dùng tên trong tập, kèm return/throw/raise
      ngay trong khối đó; câu lá được giữ kéo theo dòng đầu + dòng '}' của các khối cha;
      bỏ comment, lệnh print/log, câu không liên quan; đoạn bỏ thay bằng '...' / '// ...'.
      Không xét thứ tự thực thi (flow-insensitive), không phân tích liên hàm, không dùng danh sách sink/source."""
from __future__ import annotations

import os
import re
import sys
import textwrap

_H = os.path.dirname(os.path.abspath(__file__))
_P = os.path.dirname(_H)
if _P not in sys.path:
    sys.path.insert(0, _P)
import ts_ngu_canh as T  # noqa: E402
import ngu_canh_v19b as N  # noqa: E402
import nguon_v22 as V  # noqa: E402

VERSION = "v24a-2026-11-24"
TOTAL, DECL_CAP, CALLEE_CAP, CALLER_CAP = 150, 30, 90, 30
MAX_CALLEES, MAX_DECLS, MAX_CALLERS, CALLER_CTX = 2, N.MAX_DECLS, 1, 2
NO_CONTEXT = "no context"
BLOCK_TYPES = {"block", "statement_block", "compound_statement", "constructor_body", "switch_block_statement_group",
               "switch_case", "switch_default", "case_statement", "default_statement"}
CTRL_TYPES = {"return_statement", "throw_statement", "raise_statement", "break_statement", "continue_statement",
              "exit_statement"}
LHS_OK = {"identifier", "variable_name", "pattern_list", "tuple_pattern", "list_pattern", "array_pattern",
          "object_pattern", "shorthand_property_identifier_pattern", "list_literal"}
DEF_NODES = {"assignment", "augmented_assignment", "assignment_expression", "augmented_assignment_expression",
             "variable_declarator", "named_expression"}
LOG_RE = re.compile(
    r"^(?:print|printf|println|pprint|console\.\w+|System\.(?:out|err)\.\w+|error_log|var_dump|print_r"
    r"|(?:(?:self|this|\$this|cls)(?:\.|->|::))?(?:_?log|_?logger|_?LOG|_?LOGGER|logging|Log|log4j|logger_)(?:\.|->|::)\w+)$")


def _line_of(n, end=False):
    return (n.end_point if end else n.start_point)[0] + 1


def _is_block(n):
    return n.type in BLOCK_TYPES


def _is_def(p, n):
    return n.type in T.SCOPE_TYPES[p.lang] or T._is_named_def(p, n) or n.type in (
        "lambda", "arrow_function", "function_expression", "anonymous_function_creation_expression",
        "anonymous_function", "lambda_expression", "function_definition", "method_declaration", "class_body")


def _is_stmt(p, n):
    t = n.type
    if t == "comment" or _is_block(n) or _is_def(p, n):
        return False
    return t.endswith("_statement") or t.endswith("_declaration")


def _child_stmts(p, block):
    for c in block.named_children:
        if _is_block(c):
            yield from _child_stmts(p, c)
        elif _is_stmt(p, c):
            yield c


def _sub_blocks(p, s):
    """Các khối con trực tiếp của câu ghép s (không đi vào hàm lồng)."""
    out, st = [], list(reversed(s.children))
    while st:
        x = st.pop()
        if _is_def(p, x):
            continue
        if _is_block(x):
            out.append(x)
            continue
        st.extend(reversed(x.children))
    return out


def _idents(p, a, b, node):
    return set(T.idents_in(p, a, b, node)) if b > a else set()


def _defs_in(p, node, a, b):
    """Tên được GÁN trong vùng [a, b) của node (không đi vào khối con / hàm lồng). Gán vào thuộc tính/chỉ số -> bỏ."""
    lang, out = p.lang, set()
    st = [node]
    while st:
        x = st.pop()
        if x is not node and (_is_block(x) or _is_def(p, x)):
            continue
        if x.start_byte >= b or x.end_byte <= a:
            continue
        t = x.type
        lefts = []
        if t in DEF_NODES:
            lefts = [x.child_by_field_name("left") or x.child_by_field_name("name")]
        elif t in ("for_statement", "for_in_statement"):
            lefts = [x.child_by_field_name("left")]
        elif t in ("enhanced_for_statement", "catch_formal_parameter"):
            lefts = [x.child_by_field_name("name")]
        elif t == "as_pattern_target":
            lefts = [x]
        elif t == "foreach_statement" and lang == "PHP":
            vs = [c for c in x.named_children if c.type in ("variable_name", "pair", "by_ref")]
            lefts = vs[1:]
        for lf in lefts:
            if lf is None:
                continue
            if lf.type in LHS_OK or lf.type in ("pair", "by_ref", "as_pattern_target"):
                out |= set(T.idents_in(p, lf.start_byte, lf.end_byte, lf))
        st.extend(x.children)
    return out


def _sig(p, d):
    """Chữ ký đã dedent. Python: tới dấu ':' của def (body_ranges lấy tới câu lệnh đầu -> kéo theo comment)."""
    br = T.body_ranges(p, d)
    st = br["sig_text"]
    if p.lang == "Python":
        col = [c for c in d.node.children if c.type == ":"]
        if col:
            st = T.text(p, d.start_byte, col[-1].end_byte)
    col0 = d.node.start_point[1]
    return textwrap.dedent((" " * col0 + st).expandtabs(4)).rstrip()


def _is_ctrl(s):
    if s.type in CTRL_TYPES:
        return True
    return s.type == "expression_statement" and len(s.named_children) == 1 and \
        s.named_children[0].type in ("throw_expression", "exit_expression")


def _is_log(p, s):
    if s.type != "expression_statement" or len(s.named_children) != 1:
        return False
    c = s.named_children[0]
    if c.type == "await_expression" and c.named_children:
        c = c.named_children[0]
    if c.type not in ("call", "call_expression", "method_invocation", "function_call_expression",
                      "member_call_expression", "scoped_call_expression"):
        return False
    an = T._args_node(c)
    head = T.text(p, c.start_byte, an.start_byte if an is not None else c.end_byte)
    return bool(LOG_RE.match(re.sub(r"\s+", "", head)))


class _Item:
    __slots__ = ("node", "kind", "lines", "idents", "defs", "log", "ctrl", "subs", "parents")

    def __init__(self, node, kind):
        self.node, self.kind = node, kind
        self.lines, self.idents, self.defs = set(), set(), set()
        self.log = self.ctrl = False
        self.subs, self.parents = [], []      # subs: [_Sub]; parents: [(_Item ghép, _Sub)] từ ngoài vào


class _Sub:
    __slots__ = ("block", "hdr", "close", "idents", "defs", "children")

    def __init__(self, block):
        self.block, self.hdr, self.close = block, set(), None
        self.idents, self.defs, self.children = set(), set(), []


def _collect(p, stmts, parents, out, brace, lines_txt):
    for s in stmts:
        subs = _sub_blocks(p, s)
        if not subs:
            it = _Item(s, "leaf")
            it.lines = set(range(_line_of(s), _line_of(s, True) + 1))
            it.idents = _idents(p, s.start_byte, s.end_byte, s)
            it.defs = _defs_in(p, s, s.start_byte, s.end_byte)
            it.log, it.ctrl = _is_log(p, s), _is_ctrl(s)
            it.parents = list(parents)
            out.append(it)
            continue
        it = _Item(s, "comp")
        it.parents = list(parents)
        out.append(it)
        prev_end = s.start_byte
        for k, b in enumerate(subs):
            sb = _Sub(b)
            if b.parent is not None and b.parent.id != s.id and b.parent.start_byte >= s.start_byte:
                h0 = b.parent                      # else/elif/catch/finally/case: dòng đầu mệnh đề
            else:
                h0 = s if k == 0 else b
            a = h0.start_byte if h0 is not b else b.start_byte
            hs = _line_of(h0)
            he = _line_of(b) if brace else max(hs, _line_of(b) - (1 if _line_of(b) > hs else 0))
            sb.hdr = set(range(hs, he + 1))
            if brace:
                le = _line_of(b, True)
                if 0 < le <= len(lines_txt) and lines_txt[le - 1].strip().startswith("}"):
                    sb.close = le
            hb = b.start_byte if h0 is not b else b.start_byte + 1
            sb.idents = _idents(p, min(a, hb), hb, s) if hb > a else set()
            sb.defs = _defs_in(p, s, max(a, prev_end if k else a), hb)
            prev_end = b.end_byte
            it.subs.append(sb)
            _collect(p, list(_child_stmts(p, b)), parents + [(it, sb)], sb.children, brace, lines_txt)


def _flat(items):
    for it in items:
        yield it
        for sb in it.subs:
            yield from _flat(sb.children)


def slice_snippet(p, d, tok=None, budget=CALLEE_CAP):
    """Đoạn cắt lát xuôi của hàm con d -> (text, n_token, truncated) | None (chữ ký đã vượt ngân sách)."""
    tok = tok or N.default_tok()
    lang = p.lang
    brace = lang != "Python"
    body = d.node.child_by_field_name("body")
    if body is None or not _is_block(body) and body.type != "block":
        return N.snippet(p, d, tok, budget)             # arrow thân biểu thức / không thân: như V19
    sig = _sig(p, d)
    assigned = False
    if d.kind in ("arrow", "anonymous") and d.name and not re.match(
            r"(async\s+)?(function\*?\s+)?\$?" + re.escape(d.name) + r"\b", sig):
        sig, assigned = ("$" if lang == "PHP" else "") + d.name + " = " + sig, True
    sig_last = _line_of(body) if brace else _line_of(body) - 1
    first_body = sig_last + 1
    last_body = _line_of(d.node, True) - (1 if brace else 0)
    lines_txt = p.src.decode("utf-8", errors="replace").split("\n")
    if first_body > last_body or _line_of(body) == _line_of(d.node) and not brace:
        return N.snippet(p, d, tok, budget)             # hàm một dòng
    stmts = [s for s in _child_stmts(p, body)]
    if lang == "Python" and stmts and T._is_docstring(stmts[0], lang):
        stmts = stmts[1:]
    items = []
    _collect(p, stmts, [], items, brace, lines_txt)
    flat = list(_flat(items))
    tracked = set(d.params)
    rel_leaf, rel_sub = set(), set()
    for _ in range(3):                                  # điểm bất động: vòng lặp gán ngược
        n0 = len(tracked) + len(rel_leaf) + len(rel_sub)
        for it in flat:
            if it.kind == "leaf":
                if it.idents & tracked and not it.log:
                    rel_leaf.add(id(it))
                    tracked |= it.defs
            else:
                for sb in it.subs:
                    if sb.idents & tracked:
                        rel_sub.add(id(sb))
                        tracked |= sb.defs
        if len(tracked) + len(rel_leaf) + len(rel_sub) == n0:
            break

    def closes(it, sb):
        out, cur = set(), sb
        while cur is not None and cur.close:
            out.add(cur.close)
            t = lines_txt[cur.close - 1].strip()
            nxt = None
            if t != "}" and t.endswith("{"):           # "} else {" / "} catch (E e) {": đóng luôn mệnh đề sau
                nxt = next((x for x in it.subs if x is not cur and cur.close in x.hdr), None)
            cur = nxt
        return out

    def chain(parents):
        s = set()
        for pit, sb in parents:
            s |= sb.hdr | closes(pit, sb)
        return s

    units = []
    for it in flat:
        if it.kind == "leaf" and id(it) in rel_leaf:
            units.append(it.lines | chain(it.parents))
        elif it.kind == "comp":
            for sb in it.subs:
                if id(sb) in rel_sub:
                    u = set(sb.hdr) | closes(it, sb) | chain(it.parents)
                    for c in sb.children:
                        if c.kind == "leaf" and c.ctrl:
                            u |= c.lines
                    units.append(u)
    units = [{x for x in u if first_body <= x <= last_body} for u in units]
    units = [u for u in units if u]
    units.sort(key=min)
    n_leaf = sum(1 for it in flat if it.kind == "leaf" and not it.log)

    def content(i):
        s = lines_txt[i - 1].strip() if 0 < i <= len(lines_txt) else ""
        return bool(s) and not s.startswith(("#", "//", "/*", "*", "*/"))

    gap = "..." if lang == "Python" else "// ..."
    ind = "    "

    def render(keep):
        out = [sig]
        ks = sorted(keep)
        if ks:
            base = min(len(lines_txt[i - 1].expandtabs(4)) - len(lines_txt[i - 1].expandtabs(4).lstrip(" ")) for i in ks)
        last = sig_last
        for i in ks:
            if any(content(j) for j in range(last + 1, i)):
                out.append(ind + gap)
            out.append(ind + lines_txt[i - 1].expandtabs(4)[base:].rstrip())
            last = i
        if any(content(j) for j in range(last + 1, last_body + 1)):
            out.append(ind + gap)
        if brace:
            out.append("};" if assigned else "}")
        return "\n".join(out)

    if tok.count(render(set())) > budget:
        return None
    keep, used_units = set(), 0
    for u in units:
        if u <= keep:
            used_units += 1
            continue
        if tok.count(render(keep | u)) <= budget:
            keep |= u
            used_units += 1
    txt = render(keep)
    kept_leaf = sum(1 for it in flat if it.kind == "leaf" and not it.log and it.lines <= keep)
    return txt, tok.count(txt), kept_leaf < n_leaf


def caller_snippet(p, d, c, tok, budget):
    """Caller d gọi hàm đích ở lời gọi c: chữ ký + ±CALLER_CTX dòng quanh dòng gọi (thu dần nếu vượt ngân sách)."""
    lang = p.lang
    brace = lang != "Python"
    sig = _sig(p, d)
    body = d.node.child_by_field_name("body")
    lines_txt = p.src.decode("utf-8", errors="replace").split("\n")
    if body is None:
        return None
    first_body = (_line_of(body) if brace else _line_of(body) - 1) + 1
    last_body = _line_of(d.node, True) - (1 if brace else 0)
    cl = c.line
    gap = "..." if lang == "Python" else "// ..."
    for r in range(CALLER_CTX, -1, -1):
        a, b = max(first_body, cl - r), min(last_body, cl + r)
        if a > b:                                       # lời gọi trên cùng dòng chữ ký
            a = b = cl
        rows = [lines_txt[i - 1].expandtabs(4) for i in range(a, b + 1) if 0 < i <= len(lines_txt)]
        rows = [x for x in rows if x.strip()]
        base = min((len(x) - len(x.lstrip(" ")) for x in rows), default=0)
        out = [sig] + (["    " + gap] if a > first_body else []) + ["    " + x[base:].rstrip() for x in rows] + \
              (["    " + gap] if b < last_body else []) + (["}"] if brace and sig.rstrip().endswith("{") else [])
        txt = "\n".join(out)
        n = tok.count(txt)
        if n <= budget:
            return txt, n, True
    return None


def build_context_v24(p, unit_start, unit_end, tok=None, defs=None, targets=None, decls=None, callers=None,
                      total=TOTAL):
    out = {"target": None, "callees": [], "dropped": []}
    if p is None:
        return out
    tok = tok or N.default_tok()
    defs = defs if defs is not None else T.defs_v2(p)
    targets = targets if targets is not None else T.targets_v2(p)
    target = T.match_unit(targets, unit_start, unit_end)
    if target is None:
        return out
    out["target"] = {"name": target.name, "scope": target.scope, "start_line": target.start_line,
                     "end_line": target.end_line}
    dropped, seen = [], set()

    def drop(name, reason):
        if (name, reason) not in seen:
            seen.add((name, reason))
            dropped.append({"name": name, "reason": reason})

    nl = lambda parts: tok.count("\n".join(x["snippet"] for x in parts)) if parts else 0  # noqa: E731
    # 1) decl (như V22, trần 30, không import)
    parts = N._v22_decls(p, target, unit_start, unit_end, tok, min(DECL_CAP, total), decls, defs, drop)
    used = nl(parts)
    # 2) hàm con: xếp hạng như V19/V22 (nhận tham số hàm đích trước, rồi dòng gọi đầu)
    groups, order = {}, []
    tparams = set(target.params)
    for c in T.calls_v2(p, target):
        if not unit_start <= c.line <= unit_end:
            continue
        d, reason, by = N.resolve(p, c, target, defs)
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
    ranked = sorted((groups[k] for k in order), key=lambda g: (not g["takes"], min(g["lines"])))
    bc = min(CALLEE_CAP + max(0, DECL_CAP - used), total - used - (1 if parts else 0))
    rem, cal = bc, []
    for j, g in enumerate(ranked):
        d = g["def"]
        if len(cal) >= MAX_CALLEES:
            drop(d.name, "cap")
            continue
        more = len(cal) == 0 and j + 1 < len(ranked)
        share = rem // 2 if more else rem
        sn = slice_snippet(p, d, tok, share) if share > 0 else None
        if sn is None and more:
            sn = slice_snippet(p, d, tok, rem)
        if sn is None:
            drop(d.name, "token_budget")
            continue
        cal.append({"name": d.name, "scope": d.scope, "snippet": sn[0], "tokens": sn[1], "call_lines": sorted(g["lines"]),
                    "rank": 0, "resolved_by": g["by"], "truncated": sn[2], "kind": "callee", "_def": d})
        rem -= sn[1] + 1
    if cal:                                             # hàm con 1 lấy lại phần hàm con 2 không dùng / không có
        d = cal[0]["_def"]
        sn = slice_snippet(p, d, tok, bc - (cal[1]["tokens"] + 1 if len(cal) == 2 else 0))
        if sn is not None and sn[1] >= cal[0]["tokens"]:
            cal[0].update(snippet=sn[0], tokens=sn[1], truncated=sn[2])
    for x in cal:
        x.pop("_def", None)
    parts += cal
    # 3) caller: phần còn lại
    idx = callers if callers is not None else V.caller_index(p, defs)
    cands = [(d, c) for d, c in idx.get(target.start_byte, [])
             if not (d.start_byte >= target.start_byte and d.end_byte <= target.end_byte)]
    cands.sort(key=lambda dc: (dc[1].n_args == 0, dc[1].line))
    left = total - nl(parts) - (1 if parts else 0)
    got = False
    for d, c in cands:
        if got:
            drop(d.name, "cap")
            continue
        sn = caller_snippet(p, d, c, tok, left) if left > 0 else None
        if sn is None:
            drop(d.name, "token_budget")
            continue
        parts.append({"name": d.name, "scope": d.scope, "snippet": sn[0], "tokens": sn[1], "call_lines": [unit_start],
                      "rank": 0, "resolved_by": "caller", "truncated": True, "kind": "caller"})
        got = True
    while parts and nl(parts) > total:                  # BPE nối biên: bỏ phần cuối
        x = parts.pop()
        drop(x["name"], "token_budget")
    for i, x in enumerate(parts):
        x["rank"] = i + 1
    out["callees"], out["dropped"] = parts, dropped
    return out


def block_text(payload):
    cs = (payload or {}).get("callees") or []
    return "\n".join(c["snippet"] for c in cs) if cs else ""


def validate_v24(pl, tok=None, total=TOTAL):
    err = []
    if set(pl) - {"target", "callees", "dropped"} or not {"callees", "dropped"} <= set(pl):
        err.append(f"khoa payload sai: {sorted(pl)}")
    k = [c.get("kind") for c in pl.get("callees", [])]
    if k.count("callee") > MAX_CALLEES or k.count("decl") > MAX_DECLS or k.count("caller") > MAX_CALLERS:
        err.append("qua tran so phan")
    if k != sorted(k, key=["decl", "callee", "caller"].index):
        err.append(f"sai thu tu phan {k}")
    for i, c in enumerate(pl.get("callees", [])):
        if c.get("rank") != i + 1:
            err.append(f"rank {i}")
    for d in pl.get("dropped", []):
        if d.get("reason") not in N.REASONS:
            err.append(f"ly do {d.get('reason')}")
    if tok is not None and pl.get("callees"):
        n = tok.count(block_text(pl))
        if n > total:
            err.append(f"khoi {n} > {total} token")
    return err
