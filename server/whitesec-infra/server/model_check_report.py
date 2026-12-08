#!/usr/bin/env python3
"""In ket qua cac lan KIEM TRA MODEL gan nhat (Load Model Artifacts tren tap validation) - chay tren Server.
   python3 ~/whitesec-infra/server/model_check_report.py [so_lan=1]"""
import json
import sys
import urllib.request

n = int(sys.argv[1]) if len(sys.argv) > 1 else 1
src = sys.argv[2] if len(sys.argv) > 2 else f"http://192.168.12.200/api/model-checks?limit={n}"
data = json.load(open(src)) if not src.startswith("http") else json.load(urllib.request.urlopen(src, timeout=20))
for c in data["model_checks"]:
    rep = c.get("report") or {}
    ev = rep.get("evaluation") or {}
    r = ev.get("codebert_reproduction") or {}
    print(f"\n=== Kiem tra model {c['model_name']} ({c['checkpoint_sha256'][:12]}) - dataset {c['dataset_version']}"
          f" - {c['status'].upper()} | dang dung: {c['activated']} | {c.get('finished_at')}")
    if rep.get("error"):
        print("Loi:", rep["error"])
    if not ev:
        continue
    print(f"Tap validation: {ev.get('samples')} mau {ev.get('samples_by_language')}")
    print(f"Macro-F1: ha tang {r.get('infra_val_macro_f1')} / luc train {r.get('expected_val_macro_f1')} "
          f"(lech {r.get('abs_diff')}, cho phep {r.get('tolerance')}) | cung du lieu val: {r.get('same_validation_data')}"
          f" | TAI TAO DUOC: {r.get('reproduced')}")
    m = ev.get("metrics") or {}
    if m:
        print(f"Bao nham tren mau am: ha tang {r.get('infra_false_alarm')} / luc train {r.get('expected_false_alarm')}")
        print(f"Cap truoc/sau sua: {m.get('pairwise')}")
        th = ev.get("thresholds") or {}
        print(f"\n{'Nhom':<26}{'Nguong':>8}{'P':>8}{'R':>8}{'F1':>8}{'Ho tro':>8}{'FP':>6}")
        for g, v in m["per_group"].items():
            t = th.get(g, th.get("INSECURE_AUTHENTICATION") if g == "AUTHENTICATION_WEAKNESS" else "")
            print(f"{g:<26}{t:>8}{v['precision']:>8}{v['recall']:>8}{v['f1']:>8}{v['support']:>8}{v['fp']:>6}")
        print("\nTheo ngon ngu (macro tren nhom co mau duong):")
        for lang, b in (m.get("by_language") or {}).items():
            print(f"  {lang:<12} macro-F1 {b['macro_f1']}  bao nham {b['false_alarm_on_negatives']}  ({b['n']} mau)")
        print("Theo don vi:", {u: b["macro_f1"] for u, b in (m.get("by_unit") or {}).items()})
    t = ev.get("timing_seconds") or {}
    print(f"Thoi gian CodeBERT tren val (CPU): {t.get('codebert_s')} giay ({t.get('per_sample_s')} giay/mau)")
