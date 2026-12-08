# Deploy V27b to infrastructure (08/12/2026)

V27b = V27 checkpoint + T1 thresholds (test scored once 07/12: macro-F1 0.453), 1 threshold per group, no pass-2,
5-line region hints. Only change vs V27: adapter infer-v27b-1 (fixes OOM on 2 GB GPU). verify_V27b --pkg: ALL PASS
(val probs identical to V27 scoring, VRAM peak 760 MB at batch 8, flat in number of windows). Rollback target: V25b.
Worker check: val in-sample macro-F1 0.501 (tolerance 0.01).

| Folder | Goes to | Content |
|---|---|---|
| to_dataset/ | Dataset 125.212.251.36 | patch_V27b/ (4 files), SHA256SUMS_V27b.txt, BASE_FROM_V27.txt, SHA256SUMS_patch.txt, publish_V27b_dataset.sh |
| to_pipeline/ | Pipeline 125.212.251.108 | app/aiws_infer.py 440ba5e9, locks/V27b.json cb1ef127, config/gate_5x5.json 128ed46a, switch / rollback |

## 1. Windows - upload (small, no checkpoint)
    scp -r D:\DATASET\work\v26_full\release\V27b_infra\to_dataset dataset@125.212.251.36:~/to_dataset_v27b
    scp -r D:\DATASET\work\v26_full\release\V27b_infra\to_pipeline pipeline@125.212.251.108:~/to_pipeline_v27b

## 2. Dataset - build from published V27, check, publish
    bash ~/to_dataset_v27b/publish_V27b_dataset.sh
    Expect: Patch OK 4, Base from V27 OK 17, Integrity OK 21, V27b in 'whitesec-model list'.

## 3. Dashboard - run ONE scan (worker downloads store/V27b; "chua kiem tra duoc tren GPU" is expected)

## 4. Pipeline - switch GPU service to V27b (stops autoload timer, backs up to ~/bak_v27b)
    bash ~/to_pipeline_v27b/switch_gpu_V27b_pipeline.sh
    Expect: "Da nap V27b ...", self_test, "GPU CHUNG: ... V27b", no "out of memory", no pass-2/xacminh line.

## 5. Dashboard - run ONE more scan -> worker checks V27b on val via GPU (0.501 +- 0.01) -> active.json = V27b

## 6. Check one scan result (repo with a long function)
    - codebert: flagged_classes + probabilities; NO "levels", NO "verify"
    - suspect_lines: 5 consecutive lines per flagged group
    - journalctl: no OOM; "giam lo" (batch reduce) should not appear

## Rollback (Pipeline, then Dataset)
    bash ~/to_pipeline_v27b/rollback_to_V25b.sh
    whitesec-model use V25b          (on Dataset)
