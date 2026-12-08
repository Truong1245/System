"""V19B / S1 – phân tích cú pháp toàn file cho ngữ cảnh tĩnh (tree-sitter, cục bộ).

CHỈ phân tích cú pháp: không phân giải hàm con, không xếp hạng, không cắt đoạn, không dùng nhãn, không gọi mạng.
Dùng lại parser + FN_TYPES + CALL_NODES + _call_name + _def_name của ../v15_code/ts_parse.py (sha 07510ffa, KHÔNG sửa).

API:
  parse_file(code, language)          -> Parsed | None   (code: str hoặc bytes; CRLF -> LF; byte lỗi -> U+FFFD)
  defs_v2(p)                          -> [Def]           định nghĩa hàm có tên: name, scope, kind, dòng, params
  match_unit(defs, start, end)        -> Def | None      ghép unit lizard (dòng 1-based) với định nghĩa tree-sitter
  calls_v2(p, d)                      -> [Call]          lời gọi TRONG thân d (bỏ hàm/class CÓ TÊN lồng bên trong;
                                                         lambda / arrow / closure vô danh thì đi xuyên qua)
  body_ranges(p, d)                   -> {sig_end, sig_text, stmts:[{start_byte, end_byte, start_line, end_line,
                                                                     kind, idents}]}  câu lệnh cấp 1, bỏ docstring/comment
  idents_in(p, start_byte, end_byte)  -> [str]           định danh trong một khoảng (cho def-use theo tên biến ở S2)
  text(p, a, b)                       -> str
Mọi số dòng là 1-based theo file gốc. Vị trí byte là theo p.src (đã chuẩn hóa)."""
from __future__ import annotations

import hashlib
import os
import sys
from dataclasses import dataclass, field

EXTRACTOR_VERSION = "s1-2026-11-21"
_HERE = os.path.dirname(os.path.abspath(__file__))
_TS_DIR = os.path.normpath(os.path.join(_HERE, "..", "v15_code"))
TS_PARSE_SHA = "07510ffa480c"
if _TS_DIR not in sys.path:
    sys.path.insert(0, _TS_DIR)
import ts_parse as _tp  # noqa: E402

LANGS = tuple(_tp._PARSER)

# Nút "vỏ" tạo scope (class/interface/trait/enum...)
SCOPE_TYPES = {
    "Python": {"class_definition"},
    "Java": {"class_declaration", "interface_declaration", "enum_declaration", "record_declaration"},
    "JavaScript": {"class_declaration", "class"},
    "PHP": {"class_declaration", "interface_declaration", "trait_declaration", "enum_declaration"},
}
# Định danh dùng cho def-use / đối số (PHP: biến là variable_name, bỏ '$')
IDENT_TYPES = {"Python": {"identifier"}, "Java": {"identifier"},
               "JavaScript": {"identifier", "shorthand_property_identifier_pattern", "shorthand_property_identifier"},
               "PHP": {"variable_name"}}
SELF_WORDS = {"self", "this", "$this"}
CLS_WORDS = {"cls", "static", "self::"}


@dataclass
class Parsed:
    lang: str
    src: bytes
    tree: object
    prefix_bytes: int


@dataclass
class Def:
    name: str
    scope: str | None
    kind: str                 # function | method | constructor | arrow | anonymous
    start_line: int
    end_line: int
    outer_start_line: int     # Python: dòng decorator đầu tiên (nếu có), còn lại = start_line
    params: list
    parent_def: str | None
    start_byte: int
    end_byte: int
    node: object = field(repr=False, compare=False)

    def key(self):
        return {"name": self.name, "scope": self.scope, "kind": self.kind, "start_line": self.start_line,
                "end_line": self.end_line, "outer_start_line": self.outer_start_line, "params": self.params,
                "parent_def": self.parent_def}


@dataclass
class Call:
    name: str
    receiver: str | None
    receiver_kind: str | None  # None | self | cls | parent | new | name | expr
    line: int
    arg_idents: list
    start_byte: int
    n_args: int = -1          # số đối số (để lọc overload Java ở S2); không nằm trong key() -> golden S1 không đổi

    def key(self):
        return {"name": self.name, "receiver": self.receiver, "receiver_kind": self.receiver_kind,
                "line": self.line, "arg_idents": self.arg_idents}


# ----------------------------------------------------------------------------- tiện ích
def ts_parse_sha():
    with open(os.path.join(_TS_DIR, "ts_parse.py"), "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def text(p, a, b):
    return p.src[a:b].decode("utf-8", errors="replace")


def _t(p, n):
    return text(p, n.start_byte, n.end_byte)


def _walk(node, stop=None):
    """Duyệt tiền thứ tự (theo vị trí); stop(n) True -> không đi vào cây con của n (n vẫn không được trả)."""
    st = [node]
    while st:
        x = st.pop()
        if stop is not None and x is not node and stop(x):
            continue
        yield x
        st.extend(reversed(x.children))


def _norm_ident(s, lang):
    return s[1:] if lang == "PHP" and s.startswith("$") else s


# ----------------------------------------------------------------------------- parse
def parse_file(code, language):
    lang = language if language in _tp._PARSER else None
    if lang is None or code is None:
        return None
    if isinstance(code, bytes):
        code = code.decode("utf-8", errors="replace")
    code = code.replace("\r\n", "\n")
    pre = ""
    if lang == "PHP" and "<?" not in code[:200]:
        pre = "<?php "                     # cùng dòng 1 -> số dòng không lệch
    src = (pre + code).encode("utf-8")
    return Parsed(lang, src, _tp._PARSER[lang].parse(src), len(pre.encode("utf-8")))


# ----------------------------------------------------------------------------- định nghĩa
def _params(p, node):
    lang = p.lang
    ps = node.child_by_field_name("parameters")
    if ps is None:
        one = node.child_by_field_name("parameter")          # JS: x => ...
        return [_t(p, one)] if one is not None and one.type == "identifier" else []
    out = []
    for c in ps.named_children:
        if c.type == "comment":
            continue
        name = None
        f = c.child_by_field_name("name")
        if f is not None:
            name = _t(p, f) if f.type != "variable_declarator" else _t(p, f.child_by_field_name("name") or f)
        elif c.type in IDENT_TYPES[lang] or c.type == "identifier":
            name = _t(p, c)
        else:
            g = c.child_by_field_name("left") or c.child_by_field_name("pattern")
            cand = g if g is not None else c
            if cand.type in ("object_pattern", "array_pattern"):       # JS destructuring -> mọi tên
                out += [_t(p, x) for x in _walk(cand) if x.type in IDENT_TYPES[lang]]
                continue
            for x in _walk(cand):
                if x.type in IDENT_TYPES[lang] or x.type == "identifier":
                    name = _t(p, x)
                    break
        if name:
            out.append(_norm_ident(name.lstrip("*&."), lang))
    if lang == "Python" and out and out[0] in ("self", "cls"):
        out = out[1:]
    return out


def _scope_name(p, node):
    f = node.child_by_field_name("name")
    if f is not None:
        return _t(p, f)
    par = node.parent                                            # JS: const A = class {...}
    if par is not None:
        g = par.child_by_field_name("name")
        if g is not None:
            return _t(p, g)
    return None


def _java_decl_line(node):
    """Dòng của token đầu tiên KHÔNG phải annotation (vd. '@Override' dòng 9, 'public' dòng 10 -> 10)."""
    ann = ("marker_annotation", "annotation")
    for c in node.children:
        if c.type == "modifiers":
            for m in c.children:
                if m.type not in ann:
                    return m.start_point[0] + 1
            continue
        if c.type not in ann:
            return c.start_point[0] + 1
    return None


def _is_named_def(p, n):
    return n.type in _tp.FN_TYPES[p.lang] and _tp._def_name(n, p.lang, p.src) is not None


def defs_v2(p, include_anonymous=False):
    """include_anonymous=True: thêm hàm vô danh (callback, IIFE...) với name=None – CHỈ dùng làm hàm đích để ghép unit
    lizard ('(anonymous)'), không bao giờ là hàm con (không có tên để phân giải)."""
    if p is None:
        return []
    lang, out = p.lang, []
    st = [(p.tree.root_node, None, None)]           # (node, scope, parent_def)
    while st:
        x, scope, pdef = st.pop()
        nscope, npdef = scope, pdef
        if x.type in SCOPE_TYPES[lang]:
            nscope = _scope_name(p, x) or scope
        elif x.type in _tp.FN_TYPES[lang] and x.start_byte >= p.prefix_bytes:
            name = _tp._def_name(x, lang, p.src)
            if name or include_anonymous:
                name = _norm_ident(name, lang) if name else None
                if x.type in ("arrow_function",):
                    kind = "arrow"
                elif x.type in ("function_expression", "anonymous_function") or name is None:
                    kind = "anonymous"
                elif x.type == "constructor_declaration" or name in ("__init__", "__construct", "constructor"):
                    kind = "constructor"
                else:
                    kind = "method" if scope is not None and pdef is None else "function"
                start = outer = x.start_point[0] + 1
                if lang == "Python" and x.parent is not None and x.parent.type == "decorated_definition":
                    outer = x.parent.start_point[0] + 1
                if lang == "Java":                    # annotation nằm TRONG nút -> start = token đầu sau annotation
                    start = _java_decl_line(x) or start
                out.append(Def(name, scope, kind, start, x.end_point[0] + 1, outer,
                               _params(p, x), pdef, x.start_byte, x.end_byte, x))
                npdef = name if name else npdef
        for c in reversed(x.children):
            st.append((c, nscope, npdef))
    out.sort(key=lambda d: (d.start_byte, -d.end_byte))
    return out


def targets_v2(p):
    """Ứng viên hàm đích để ghép unit lizard = defs_v2 + hàm vô danh."""
    return defs_v2(p, include_anonymous=True)


def match_unit(defs, start, end):
    """Unit lizard [start, end] (1-based) -> Def. Quy tắc: (a) đầu và cuối lệch ≤ 1 dòng (tính cả dòng decorator)
    -> khớp; (c) đầu lệch ≤ 1 dòng và unit nằm TRỌN trong def (lizard cắt cụt cuối hàm) -> khớp; (b) nếu không,
    chồng lấn dòng / max(độ dài unit, độ dài def) ≥ 0,8 -> khớp. Nhiều ứng viên -> chọn chồng lấn lớn nhất, rồi lệch đầu
    ít nhất, lệch cuối ít nhất, rồi def nhỏ nhất (trong cùng). Không có -> None (vd. đoạn cấp module, lizard nhận nhầm foreach là hàm).
    Nên truyền targets_v2(p) để ghép được cả hàm vô danh."""
    best = None
    lu = end - start + 1
    for d in defs:
        st_ok = min(abs(d.start_line - start), abs(d.outer_start_line - start)) <= 1
        near = st_ok and (abs(d.end_line - end) <= 1 or end <= d.end_line)
        ov = min(end, d.end_line) - max(start, d.outer_start_line) + 1
        ratio = ov / max(lu, d.end_line - d.outer_start_line + 1) if ov > 0 else 0.0
        if near:
            ratio = max(ratio, 1.0)
        if ratio >= 0.8:
            sd = min(abs(d.start_line - start), abs(d.outer_start_line - start))
            cand = (ratio, -sd, -abs(d.end_line - end), -(d.end_line - d.start_line), d)
            if best is None or cand[:4] > best[:4]:
                best = cand
    return best[4] if best else None


# ----------------------------------------------------------------------------- lời gọi
def _stop_nested(p):
    lang = p.lang
    return lambda n: n.type in SCOPE_TYPES[lang] or _is_named_def(p, n)


def _receiver(p, x):
    lang, t = p.lang, x.type
    if t in ("object_creation_expression", "new_expression"):
        return "new", "new"
    obj = None
    if lang == "Python":
        f = x.child_by_field_name("function")
        if f is not None and f.type == "attribute":
            obj = f.child_by_field_name("object")
    elif lang == "Java":
        obj = x.child_by_field_name("object")
    elif lang == "JavaScript":
        f = x.child_by_field_name("function")
        if f is not None and f.type == "member_expression":
            obj = f.child_by_field_name("object")
    else:  # PHP
        obj = x.child_by_field_name("object") or x.child_by_field_name("scope")
    if obj is None:
        return None, None
    r = _t(p, obj)
    rs = r.strip()
    if rs in SELF_WORDS:
        k = "self"
    elif rs in ("cls", "static", "self") and (lang != "Python" or rs == "cls"):
        k = "cls"            # PHP static:: / self::, Python cls.
    elif rs == "parent" or rs == "super" or rs.startswith("super("):
        k = "parent"
    elif obj.type in ("identifier", "name", "type_identifier", "qualified_name") and rs[:1].isupper():
        k = "name"
    else:
        k = "expr"
    return rs[:60], k


def _args_node(x):
    return x.child_by_field_name("arguments") or next((c for c in x.named_children if c.type == "arguments"), None)


def idents_in(p, a, b, node=None):
    lang = p.lang
    root = node if node is not None else p.tree.root_node.descendant_for_byte_range(a, b)
    out, seen = [], set()
    for x in _walk(root):
        if x.start_byte < a or x.end_byte > b:
            continue
        if x.type in IDENT_TYPES[lang]:
            s = _norm_ident(_t(p, x), lang)
            if s and s not in seen:
                seen.add(s)
                out.append(s)
    return out


def calls_v2(p, d):
    if p is None or d is None:
        return []
    lang = p.lang
    body = d.node.child_by_field_name("body") or d.node
    stop = _stop_nested(p)
    out = []
    for x in _walk(body, stop):
        if x.type not in _tp.CALL_NODES[lang]:
            continue
        name = _tp._call_name(x, lang, p.src)
        if not name:
            continue
        recv, kind = _receiver(p, x)
        an = _args_node(x)
        args = idents_in(p, an.start_byte, an.end_byte, an) if an is not None else []
        na = len([c for c in an.named_children if c.type != "comment"]) if an is not None else 0
        out.append(Call(name, recv, kind, x.start_point[0] + 1, args, x.start_byte, na))
    out.sort(key=lambda c: c.start_byte)
    return out


# ----------------------------------------------------------------------------- câu lệnh cấp 1
def _is_docstring(st, lang):
    return lang == "Python" and st.type == "expression_statement" and st.named_children \
        and st.named_children[0].type == "string"


def body_ranges(p, d):
    lang = p.lang
    body = d.node.child_by_field_name("body")
    if body is None:
        return {"sig_end": d.end_byte, "sig_text": text(p, d.start_byte, d.end_byte), "stmts": []}
    block = body.type in ("block", "statement_block", "compound_statement", "constructor_body", "class_body")
    if lang == "Python":
        sig_end = body.start_byte
    elif block:
        sig_end = body.start_byte + 1                         # gồm '{'
    else:                                                     # arrow có thân biểu thức
        return {"sig_end": body.start_byte, "sig_text": text(p, d.start_byte, body.start_byte),
                "stmts": [{"start_byte": body.start_byte, "end_byte": body.end_byte,
                           "start_line": body.start_point[0] + 1, "end_line": body.end_point[0] + 1,
                           "kind": "expression", "idents": idents_in(p, body.start_byte, body.end_byte, body)}]}
    stmts, first = [], True
    for s in body.named_children:
        if s.type == "comment" or (first and _is_docstring(s, lang)):
            first = False if s.type != "comment" else first
            continue
        first = False
        stmts.append({"start_byte": s.start_byte, "end_byte": s.end_byte, "start_line": s.start_point[0] + 1,
                      "end_line": s.end_point[0] + 1, "kind": s.type,
                      "idents": idents_in(p, s.start_byte, s.end_byte, s)})
    return {"sig_end": sig_end, "sig_text": text(p, d.start_byte, sig_end).rstrip(), "stmts": stmts}
