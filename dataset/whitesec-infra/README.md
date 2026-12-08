# WhiteSec infra v2 - AI-Assisted White-Box Web Security Testing (FA26IA18)

Ha tang 3 may Ubuntu theo flowchart nhom da chot (10/2026):

| Flowchart | May | IP | Thanh phan |
|---|---|---|---|
| Server - Dashboard & Orchestrator | server | 192.168.12.200 | Nginx, Web Dashboard (giu nguyen), Backend API + Status & Results API (FastAPI), Scan Job Orchestrator, NAT |
| Dataset - Data Server | dataset | 192.168.12.202 | PostgreSQL `whitesec` (ket qua), Centralized Log Storage (`whitesec_logs`), CodeBERT Dataset Storage, Model Artifact Storage |
| Pipeline - Security Worker | pipeline | 192.168.12.201 | Job Receiver, Security Worker (Python), Docker: Semgrep CE 1.181.0 (rule nhom v4.1.0), CodeBERT (c03_v51 + verifier) |

## Luong chay

```
User -> Web Dashboard (dang nhap; link GitHub/GitLab hoac file ZIP) -> Backend API -> Orchestrator: Create job (PostgreSQL)
     (e2e-test.sh dung admin token cho kiem thu)
Orchestrator: chon job + cap lease (PostgreSQL) --ssh gioi han: run-job < job.json--> Job Receiver (Pipeline): kiem tra job -> inbox -> Security Worker
Security Worker: Authorized Source Snapshot (GitLab/GitHub dung commit, deploy key chi doc | ZIP tu PostgreSQL, giai nen an toan)
               : Load Model Artifacts <- Model Artifact Storage (rsync chi doc, SHA-256)
                   model moi -> chay tren tap validation <- CodeBERT Dataset Storage; chi dung neu khop run_info.json
               : Semgrep SAST + CodeBERT Inference (container, image ghim phien ban)
               : Normalize & Merge Findings (6 lop + compare_gate.py -> BLOCK / REVIEW / PASS)
               : Persist Results -> PostgreSQL (1 transaction, tai khoan whitesec_worker)
PostgreSQL -> Status & Results API (chi doc ket qua) -> Web Dashboard
API / Orchestrator / Worker -> Centralized Log Storage (chi ghi; quan tri xem bang server/logs.sh)
```

## v2.4 - GitLab CI kich hoat quet (tuy chon, `WHITESEC_SOURCE_MODE`)

- `direct` (mac dinh, nhu tren): Pipeline tu tai repo / file ZIP.
- `gitlab`: Orchestrator day ma len GitLab `truong-group2/whitesec-intake` (nhanh `scan/<job>` giu commit goc | `zip/<job>`),
  GitLab CI (file o nhanh `ci-config`) -> runner trong LAN (`server/gitlab-runner/`) -> `/api/ci/jobs/<job>/start`
  -> Orchestrator giao job -> worker lay ma TU GitLab (deploy key chi doc, kiem tra dung commit) -> ket qua ve dashboard
  va pipeline GitLab (PASS xanh; BLOCK/REVIEW/loi do).
- Cai: `server/upgrade-v2.4.sh`, roi `HUONG-DAN-GITLAB-v2.4.md`. Doi che do: `server/source-mode.sh direct|gitlab|status`.

## v2.6 - Model nhieu nhan cua nhom (v22_sel_e8, dataset v2.2)

- Dataset .202: `dataset/nap-handoff.sh` nap 2 goi ban giao (make_handoff.py); tap test KHONG vao kho Pipeline doc duoc.
- Pipeline .201: 6 diem sigmoid + nguong tung nhom; tach ham lizard 1.24.2 (>= 4 dong) + doan cap module; kiem tra model
  tren tap validation (so metrics_val.json, +-0.01) truoc khi dung; Gate TAM `security-config/gate/gate_v22_tam.json`.
- Cai: `server/upgrade-v2.6.sh` + `HUONG-DAN-MODEL-v2.6.md`. Ket qua kiem tra: `server/model_check_report.py`.
  Quay lai model cu: `whitesec-model use c03_v51` (tren Dataset).

## Thu muc

- `server/` - API (`api/`), Orchestrator (`orchestrator/`), dashboard (`dashboard/`, khong doi), `setup-all.sh`, `e2e-test.sh`, `ws`.
- `dataset/` - `setup-data.sh`, `whitesec-dataset` (kho dataset), `whitesec-model` (kho model), agent.
- `pipeline/` - `setup-pipeline.sh`, worker, Job Receiver (agent), Dockerfile Semgrep, CodeBERT (code nhom, nguyen ban), `eval/03_run_sast.py` (ham P/R/F1 cua nhom).
- `db/whitesec/`, `db/logs/` - migration 2 database.
- `security-config/semgrep/` - bo rule nhom v4.1.0.

Cai dat va van hanh: `RUNBOOK.md`.
