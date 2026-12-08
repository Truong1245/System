import ast, json, sys
from pathlib import Path
units = []
for f in sorted(Path(sys.argv[1]).rglob("*.py")):
    if "__pycache__" in f.parts:
        continue
    text = f.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    try:
        tree = ast.parse(text)
    except SyntaxError:
        continue
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.end_lineno - n.lineno >= 2:
            u = {"id": f"{f.name}::{n.name}@L{n.lineno}", "file": f.name, "function": n.name, "start": n.lineno,
                 "end": n.end_lineno, "language": "Python", "unit": "function",
                 "code": "\n".join(lines[n.lineno - 1:n.end_lineno])}
            if len(units) % 3 == 0:
                u["context"] = ["def helper(x):\n    return x"]
            units.append(u)
units = units[:60]
units.append({"id": "t::sql@L1", "file": "t.py", "function": "q", "start": 1, "end": 3, "language": "Python",
              "unit": "function", "code": "def q(c, u):\n    c.execute(\"select * from t where u='\" + u + \"'\")\n    return c.fetchall()"})
units.append({"id": "t::cmd@L1", "file": "t.py", "function": "r", "start": 1, "end": 3, "language": "Python",
              "unit": "function", "code": "def r(x):\n    import os\n    os.system('ping ' + x)"})
units.append({"id": "t::pw@L1", "file": "t.py", "function": "p", "start": 1, "end": 3, "language": "Python",
              "unit": "function", "code": "def p(u, pw):\n    password = 'admin123'\n    return u == 'root' and pw == password"})
print(json.dumps({"job_id": "slim-test", "units": units}))
