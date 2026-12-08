"""V15 – phân tích phụ bằng tree-sitter cho MỘT hàm do lizard tách (giữ lizard làm ranh giới).
Phiên bản cố định: tree-sitter 0.26.1, tree-sitter-python 0.25.0, -java 0.23.5, -javascript 0.25.0, -php 0.25.1.
API:
  analyze(code, language) -> dict(ok, n_err, wrap, header_end, header_kind, calls=[(tên, dòng 1-based)], fn_found)
    header_end: vị trí KÝ TỰ (trong code gốc) kết thúc phần "chữ ký + câu khai báo đầu hàm" (ranh giới câu lệnh).
Mẩu code không đứng riêng được (PHP thiếu <?php, method ngoài class...) được bọc tạm; mọi vị trí trả về theo code gốc."""
import tree_sitter as TS
import tree_sitter_python, tree_sitter_java, tree_sitter_javascript, tree_sitter_php

_LANG = {"Python": TS.Language(tree_sitter_python.language()), "Java": TS.Language(tree_sitter_java.language()),
         "JavaScript": TS.Language(tree_sitter_javascript.language()), "PHP": TS.Language(tree_sitter_php.language_php())}
_PARSER = {k: TS.Parser(v) for k, v in _LANG.items()}
FN_TYPES = {"Python": {"function_definition"},
            "Java": {"method_declaration", "constructor_declaration"},
            "JavaScript": {"function_declaration", "method_definition", "function_expression", "arrow_function",
                           "generator_function_declaration"},   # KHÔNG dùng "function": đó là loại nút của TỪ KHÓA
            "PHP": {"function_definition", "method_declaration", "anonymous_function", "arrow_function"}}

def _wraps(code, lang):
    ind = len(code) - len(code.lstrip(" \t"))
    if lang == "Python":
        return [("", "")] + ([("class _W:\n", "")] if ind else [])
    if lang == "Java":
        return [("class _W {\n", "\n}"), ("", "")]
    if lang == "JavaScript":
        return [("", ""), ("class _W {\n", "\n}"), ("_w = ", ""), ("_w = {\n", "\n}")]   # cuối: method dạng thuộc tính object (a: function(){})
    return [("<?php\n", ""), ("<?php\nclass _W {\n", "\n}")]           # PHP

def _n_err(node):
    n, st = 0, [node]
    while st:
        x = st.pop()
        if x.type == "ERROR" or x.is_missing:
            n += 1
        if x.has_error:
            st.extend(x.children)
    return n

def _is_decl(st, lang):
    t = st.type
    if t == "comment":
        return "skip"
    kids = [c.type for c in st.named_children]
    if lang == "Python":
        if t == "expression_statement" and kids and kids[0] == "string":
            return "skip"                                         # docstring
        return t == "global_statement" or (t == "expression_statement" and kids and kids[0] in ("assignment", "augmented_assignment"))
    if lang == "Java":
        return t == "local_variable_declaration"
    if lang == "JavaScript":
        return t in ("lexical_declaration", "variable_declaration") or (t == "expression_statement" and kids and kids[0] == "assignment_expression")
    return t in ("global_declaration", "static_variable_declaration") or (t == "expression_statement" and kids and kids[0] in ("assignment_expression", "reference_assignment_expression"))

# Loại nút "gọi" theo ngôn ngữ -> field chứa tên (None = lấy nút con đặt tên đầu tiên).
#  Java: object_creation_expression (new X(...)) field "type".  JS: new_expression field "constructor".
#  PHP: object_creation_expression KHÔNG có field (tên là nút con name/qualified_name; grammar PHP không có new_expression),
#       nullsafe_member_call_expression ($o?->m()) field "name".
CALL_NODES = {
    "Python": {"call": "function"},
    "Java": {"method_invocation": "name", "object_creation_expression": "type"},
    "JavaScript": {"call_expression": "function", "new_expression": "constructor"},
    "PHP": {"function_call_expression": "function", "member_call_expression": "name", "scoped_call_expression": "name",
            "nullsafe_member_call_expression": "name", "object_creation_expression": None},
}
_NAME_KIDS = ("name", "qualified_name", "type_identifier", "identifier")


def _short(t):
    """'java.io.File' -> 'File'; 'SecretKeySpec<X>' -> 'SecretKeySpec'; '\\App\\Db' -> 'Db'; 'a.b.Bar' -> 'Bar'."""
    t = t.split("<", 1)[0].strip()
    for sep in ("->", "::", "\\", ".", "?->"):
        t = t.split(sep)[-1]
    return t.strip("()$ \n\t")[:60]


def _call_name(x, lang, src):
    if x.type not in CALL_NODES[lang]:
        return None
    fld = CALL_NODES[lang][x.type]
    f = x.child_by_field_name(fld) if fld else None
    if f is None:
        f = next((c for c in x.named_children if c.type in _NAME_KIDS), None)
    if f is None or f.type in ("parenthesized_expression", "variable_name", "subscript_expression"):
        return None                                # new $cls(), new (g())(), new class {} -> không có tên tĩnh
    n = _short(src[f.start_byte:f.end_byte].decode("utf-8", errors="ignore"))
    return n or None



def analyze(code, language):
    lang = language if language in _PARSER else None
    out = dict(ok=False, n_err=None, wrap=None, header_end=None, header_kind=None, calls=[], fn_found=False)
    if lang is None or not code:
        return out
    best = None
    for pre, suf in _wraps(code, lang):
        src = (pre + code + suf).encode("utf-8")
        tree = _PARSER[lang].parse(src)
        ne = _n_err(tree.root_node)
        if best is None or ne < best[0]:
            best = (ne, pre, tree, src)
        if ne == 0:
            break
    ne, pre, tree, src = best
    pb = len(pre.encode("utf-8")); cb = len(code.encode("utf-8"))
    b2c = lambda b: len(src[pb:pb + max(0, min(b - pb, cb))].decode("utf-8", errors="ignore"))
    out.update(ok=ne == 0, n_err=ne, wrap=pre.replace("\n", "\\n"))
    # hàm đầu tiên nằm trong vùng code gốc
    fn, st = None, [tree.root_node]
    while st and fn is None:
        x = st.pop(0)
        if x.type in FN_TYPES[lang] and x.end_byte > pb:
            fn = x; break
        st.extend(x.children)
    if fn is not None:
        out["fn_found"] = True
        body = fn.child_by_field_name("body")
        if body is not None and body.type not in ("expression",):
            end = body.start_byte + (1 if src[body.start_byte:body.start_byte + 1] in (b"{", b":") else 0)
            kind = "sig"
            for s in body.named_children:
                d = _is_decl(s, lang)
                if d == "skip":
                    continue
                if not d:
                    break
                end, kind = s.end_byte, "decl"
            out["header_end"], out["header_kind"] = b2c(end), kind
    # lời gọi hàm + khởi tạo đối tượng (tên, dòng gốc 1-based)
    st = [tree.root_node]
    while st:
        x = st.pop()
        if x.end_byte <= pb:
            continue
        if x.start_byte >= pb:
            name = _call_name(x, lang, src)
            if name:
                out["calls"].append((name, src[pb:x.start_byte].count(b"\n") + 1))
        st.extend(x.children)
    return out


# ----------------------------------------------------------------------------- V16: tra cứu toàn file
def _def_name(node, lang, src):
    """Tên của một nút định nghĩa hàm; với hàm vô danh gán vào biến/thuộc tính (JS/PHP) lấy tên biến/khóa."""
    f = node.child_by_field_name("name")
    if f is not None:
        return src[f.start_byte:f.end_byte].decode("utf-8", errors="ignore")
    p = node.parent
    if p is not None:
        for fld in ("name", "key", "left"):                # JS: const f = () => {}, {f: function(){}}, a.f = function(){}
            g = p.child_by_field_name(fld)
            if g is not None and g.id != node.id:
                return _short(src[g.start_byte:g.end_byte].decode("utf-8", errors="ignore"))
    return None


def extract_file_defs(file_code, language):
    """Parse TOÀN BỘ file gốc (vd. từ CVEfixes.db) -> {tên_hàm: [ {code, start_line, end_line}, ... ]}.
    Giá trị là DANH SÁCH vì một tên có thể có nhiều định nghĩa (overload Java, cùng tên method ở nhiều class).
    Dòng 1-based theo file gốc. PHP thiếu '<?php' thì tự thêm (đã trừ lại số dòng). Ngôn ngữ lạ -> {}."""
    lang = language if language in _PARSER else None
    if lang is None or not file_code:
        return {}
    pre = "<?php\n" if lang == "PHP" and "<?php" not in file_code[:200] else ""
    src = (pre + file_code).encode("utf-8")
    pb, pl = len(pre.encode("utf-8")), pre.count("\n")
    tree = _PARSER[lang].parse(src)
    out, st = {}, [tree.root_node]
    while st:
        x = st.pop()
        if x.type in FN_TYPES[lang]:
            name = _def_name(x, lang, src)
            if name and x.start_byte >= pb:
                out.setdefault(name, []).append({
                    "code": src[x.start_byte:x.end_byte].decode("utf-8", errors="ignore"),
                    "start_line": x.start_point[0] + 1 - pl, "end_line": x.end_point[0] + 1 - pl})
        st.extend(x.children)
    for v in out.values():
        v.sort(key=lambda d: d["start_line"])
    return out
