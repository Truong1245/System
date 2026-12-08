"""V22 – 2 nguồn ngữ cảnh CÙNG FILE bổ sung cho hàm con (V19). Chỉ phân tích tĩnh tree-sitter, không nhãn, không API.
  decl_index(p)              -> {tên: (loại, node câu khai báo)}   loại ∈ import | module | class (cấp file / thân class)
  used_first_line(p, tg, a, b) -> {tên: dòng dùng đầu tiên}          tên hàm đích dùng trong dòng [a, b], đã trừ tham số,
                                                                       biến cục bộ; PHP chỉ truy cập tường minh
  caller_calls(p, tg, defs)  -> [(Def caller, Call)]                  lời gọi trong hàm khác của file phân giải tới tg
Quy tắc giống do_phu_nguon_moi.py bản 2 (sha d0d46fcf, đã đo độ phủ + kiểm tay 20 mẫu 22/11)."""
from __future__ import annotations

import ts_ngu_canh as T
import ngu_canh_v19b as N

VERSION = "v22a-2026-11-22"
same = lambda a, b: a is not None and b is not None and a.start_byte == b.start_byte and a.end_byte == b.end_byte


def _ids(p, n, types=("identifier",)):
    return [T._t(p, i) for i in T._walk(n) if i.type in types] if n is not None else []


def decl_index(p):
    lang, out = p.lang, {}
    fn = T._tp.FN_TYPES[lang]

    def add(name, kind, node):
        if name and name not in out:
            out[name] = (kind, node)

    st = [(p.tree.root_node, False)]
    while st:
        x, in_cls = st.pop()
        if x.type in fn:
            continue
        t = x.type
        kind = "class" if in_cls else "module"
        if lang == "Python":
            if t == "import_statement":
                for c in x.named_children:
                    if c.type == "aliased_import":
                        add(T._t(p, c.child_by_field_name("alias")), "import", x)
                    elif c.type == "dotted_name":
                        add(T._t(p, c).split(".")[0], "import", x)
                continue
            if t == "import_from_statement":
                mod = x.child_by_field_name("module_name")
                for c in x.named_children:
                    if same(c, mod):
                        continue
                    if c.type == "aliased_import":
                        add(T._t(p, c.child_by_field_name("alias")), "import", x)
                    elif c.type == "dotted_name":
                        add(T._t(p, c).split(".")[-1], "import", x)
                continue
            if t == "expression_statement":
                a = x.named_children[0] if x.named_children else None
                if a is not None and a.type in ("assignment", "augmented_assignment"):
                    left = a.child_by_field_name("left")
                    if left is not None and left.type in ("identifier", "pattern_list", "tuple_pattern"):
                        for s in _ids(p, left):
                            add(s, kind, x)
                continue
        elif lang == "Java":
            if t == "import_declaration":
                ids = _ids(p, x)
                if ids:
                    add(ids[-1], "import", x)
                continue
            if t in ("field_declaration", "constant_declaration"):
                for d in x.named_children:
                    if d.type == "variable_declarator":
                        add(T._t(p, d.child_by_field_name("name")), "class", x)
                continue
        elif lang == "JavaScript":
            if t == "import_statement":
                for i in T._walk(x):
                    if i.type == "identifier" and i.parent is not None and i.parent.type in (
                            "import_clause", "import_specifier", "namespace_import"):
                        nm = i.parent.child_by_field_name("alias") if i.parent.type == "import_specifier" else None
                        if nm is None or same(nm, i):
                            add(T._t(p, i), "import", x)
                continue
            if t in ("lexical_declaration", "variable_declaration"):
                for d in x.named_children:
                    if d.type != "variable_declarator":
                        continue
                    v = d.child_by_field_name("value")
                    # require('x') và require('x').y đều là import
                    is_req = v is not None and "require(" in T._t(p, v)[:60] and \
                        v.type in ("call_expression", "member_expression")
                    for s in _ids(p, d.child_by_field_name("name"), ("identifier", "shorthand_property_identifier_pattern")):
                        add(s, "import" if is_req else kind, x)
                continue
            if t == "field_definition":
                pr = x.child_by_field_name("property")
                if pr is not None:
                    add(T._t(p, pr), "class", x)
                continue
        elif lang == "PHP":
            if t == "namespace_use_declaration":
                for c in T._walk(x):
                    if c.type == "namespace_use_clause":
                        al = c.child_by_field_name("alias")
                        nm = [T._t(p, i) for i in T._walk(c) if i.type == "name"]
                        add(T._t(p, al) if al is not None else (nm[-1] if nm else ""), "import", x)
                continue
            if t == "const_declaration":
                for c in x.named_children:
                    if c.type == "const_element":
                        nm = [i for i in c.named_children if i.type == "name"]
                        if nm:
                            add(T._t(p, nm[0]), kind, x)
                continue
            if t == "property_declaration":
                for c in T._walk(x):
                    if c.type == "property_element":
                        v = [i for i in c.named_children if i.type == "variable_name"]
                        if v:
                            add(T._norm_ident(T._t(p, v[0]), "PHP"), "class", x)
                continue
            if t == "expression_statement" and not in_cls:
                a = x.named_children[0] if x.named_children else None
                if a is not None and a.type == "function_call_expression" and \
                        T._t(p, a.child_by_field_name("function") or a) == "define":
                    sv = [i for i in T._walk(a) if i.type in ("string_content", "string_value")]
                    if sv:
                        add(T._t(p, sv[0]), "module", x)
                elif a is not None and a.type == "assignment_expression":
                    left = a.child_by_field_name("left")
                    if left is not None and left.type == "variable_name":
                        add("$" + T._norm_ident(T._t(p, left), "PHP"), "module", x)   # $ = biến file, cần `global`
                continue
        nxt = in_cls or t in ("class_body", "declaration_list", "class_definition", "class_declaration")
        st.extend((c, nxt) for c in x.children)
    return out


def used_first_line(p, tg, a, b):
    lang = p.lang
    body = tg.node.child_by_field_name("body") or tg.node
    used, local, glob = {}, set(), set()

    def use(name, node):
        ln = node.start_point[0] + 1
        if name and a <= ln <= b and (name not in used or ln < used[name]):
            used[name] = ln

    for x in T._walk(body):
        t, par = x.type, x.parent
        if lang != "PHP" and t in T.IDENT_TYPES[lang]:
            use(T._norm_ident(T._t(p, x), lang), x)
        if lang == "Python":
            if t in ("assignment", "augmented_assignment", "for_statement"):
                left = x.child_by_field_name("left")
                if left is not None and left.type in ("identifier", "pattern_list", "tuple_pattern"):
                    local |= set(_ids(p, left))
            elif t == "as_pattern_target":
                local |= set(_ids(p, x))
            elif t in ("global_statement", "nonlocal_statement"):
                glob |= set(_ids(p, x))
        elif lang == "Java":
            if t == "variable_declarator" and par is not None and par.type == "local_variable_declaration":
                local.add(T._t(p, x.child_by_field_name("name")))
            elif t in ("enhanced_for_statement", "catch_formal_parameter"):
                nm = x.child_by_field_name("name")
                if nm is not None:
                    local.add(T._t(p, nm))
        elif lang == "JavaScript":
            if t == "variable_declarator":
                local |= set(_ids(p, x.child_by_field_name("name"), ("identifier", "shorthand_property_identifier_pattern")))
            elif t == "property_identifier" and par is not None and par.type == "member_expression":
                obj = par.child_by_field_name("object")
                if obj is not None and obj.type == "this":
                    use(T._t(p, x), x)
        elif lang == "PHP":
            if t == "variable_name" and par is not None and par.type == "scoped_property_access_expression":
                use(T._norm_ident(T._t(p, x), "PHP"), x)
            elif t == "global_declaration":
                for v in x.named_children:
                    if v.type == "variable_name":
                        glob.add("$" + T._norm_ident(T._t(p, v), "PHP"))
                        use("$" + T._norm_ident(T._t(p, v), "PHP"), v)
            elif t == "name" and par is not None and par.type != "variable_name":
                pt = par.type
                if pt == "namespace_name":
                    continue
                if pt == "function_call_expression" and same(par.child_by_field_name("function"), x):
                    continue
                if pt in ("member_call_expression", "nullsafe_member_call_expression", "scoped_call_expression") \
                        and same(par.child_by_field_name("name"), x):
                    continue
                if pt in ("member_access_expression", "nullsafe_member_access_expression"):
                    obj = par.child_by_field_name("object")
                    if obj is None or T._t(p, obj) != "$this":
                        continue
                use(T._t(p, x), x)
    drop = set(tg.params) | (local - glob)
    return {k: v for k, v in used.items() if k not in drop}


def caller_calls(p, tg, defs):
    out = []
    for d in defs:
        if d.start_byte == tg.start_byte or (d.start_byte >= tg.start_byte and d.end_byte <= tg.end_byte):
            continue                                       # chính nó / hàm lồng trong hàm đích
        for c in T.calls_v2(p, d):
            r, _, _ = N.resolve(p, c, d, defs)
            if r is not None and r.start_byte == tg.start_byte:
                out.append((d, c))
    return out


def caller_index(p, defs):
    """{start_byte hàm được gọi: [(Def caller, Call)]} – tính 1 lần / file."""
    idx = {}
    for d in defs:
        for c in T.calls_v2(p, d):
            r, _, _ = N.resolve(p, c, d, defs)
            if r is not None and r.start_byte != d.start_byte:
                idx.setdefault(r.start_byte, []).append((d, c))
    return idx
