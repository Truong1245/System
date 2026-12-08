import json, sys
a = json.load(open(sys.argv[1])); b = json.load(open(sys.argv[2]))
for d in (a, b):
    d.pop("timing_seconds", None)
    for k in ("scanner_version", "load_seconds"):
        d["model"].pop(k, None)
bad = []
if a["model"] != b["model"]:
    bad.append("model/info khac: " + str({k for k in set(a["model"]) | set(b["model"]) if a["model"].get(k) != b["model"].get(k)}))
if a["summary"] != b["summary"]:
    bad.append(f"summary khac: {a['summary']} vs {b['summary']}")
dp = 0.0
for x, y in zip(a["results"], b["results"]):
    for k in x:
        if k == "probabilities":
            dp = max(dp, max(abs(x[k][c] - y[k][c]) for c in x[k]))
        elif k == "prob":
            dp = max(dp, abs(x[k] - y[k]))
        elif x[k] != y.get(k):
            bad.append(f"{x['id']}: truong {k} khac")
    if set(x) != set(y):
        bad.append(f"{x['id']}: tap truong khac")
if len(a["results"]) != len(b["results"]):
    bad.append("so ket qua khac")
if dp > 1e-4:
    bad.append(f"xac suat lech toi da {dp}")
print(f"{len(a['results'])} ham, AI bao {a['summary']['flagged']}, lech xac suat toi da {dp:.2e}")
print("\n".join(bad[:10]) if bad else "GIONG (cung co, cung nhom, cung vung dong)")
sys.exit(1 if bad else 0)
