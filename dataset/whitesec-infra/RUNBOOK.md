# RUNBOOK - WhiteSec infra v2

Moi lenh ghi ro chay o **may nao**. Khong in / gui token, mat khau, khoa SSH.

| May | Tai khoan | IP |
|---|---|---|
| Server (server) | `truong1237` | 192.168.12.200 |
| Pipeline (pipeline) | `pipeline` | 192.168.12.201 |
| Dataset (dataset) | `dataset` | 192.168.12.202 |

## 1. Dua bo cai len Server

Windows (PowerShell):
```powershell
scp D:\Downloads\security-config\whitesec-infra-v2.tar.gz truong1237@192.168.12.200:~/
```
Server:
```bash
mkdir -p ~/whitesec-infra && tar -xzf ~/whitesec-infra-v2.tar.gz -C ~/whitesec-infra
ls ~/whitesec-infra
```

## 2. Cai toan bo (Server)

```bash
bash ~/whitesec-infra/server/setup-all.sh
```
Script hoi mat khau SSH/sudo cua `pipeline` va `dataset` vai lan. Ket qua cuoi: `SETUP ALL: PASSED`.

| Buoc | Viec |
|---|---|
| 0-2 | Kiem tra mang, khoa SSH cua Server, chep bo cai sang 2 may |
| 3 | Dataset: PostgreSQL (TLS, chi .200 va .201), 2 database, kho dataset + model |
| 4 | Server: API + Nginx (dashboard giu nguyen) |
| 5 | Pipeline: Docker, image Semgrep + CodeBERT, worker, Job Receiver, in **deploy key** |
| 6 | Noi may: mat khau DB cua worker, khoa Orchestrator, khoa rsync chi doc |
| 7 | Dich vu Scan Job Orchestrator |

## 3. GitLab

- **Deploy key (chi doc) cho worker**: buoc 5 in ra dong `ssh-ed25519 ... pipeline-gitlab-deploy-readonly`.
  Repo can quet > Settings > Repository > Deploy keys > Add new key, **khong** tick "Grant write permissions".
- **Day code ha tang len `truong-group2/whitesec-infra-v2` tu Server**:
  ```bash
  [ -f ~/.ssh/id_ed25519_gitlab ] || ssh-keygen -q -t ed25519 -N "" -f ~/.ssh/id_ed25519_gitlab -C whitesec-server-gitlab
  cat ~/.ssh/id_ed25519_gitlab.pub      # dan vao GitLab: Preferences > SSH Keys (tai khoan Maintainer cua group)
  grep -q 'Host gitlab.com' ~/.ssh/config || printf 'Host gitlab.com\n  IdentityFile ~/.ssh/id_ed25519_gitlab\n  IdentitiesOnly yes\n' >> ~/.ssh/config
  cd ~/whitesec-infra && git init -b main && git add -A && git commit -m "WhiteSec infra v2"
  git remote add origin git@gitlab.com:truong-group2/whitesec-infra-v2.git && git push -u origin main
  ```

## 4. Phat hanh dataset + model (Dataset)

Windows (PowerShell) - chep tu goi cua nhom:
```powershell
scp -r D:\Downloads\aiws-goi-bo-sung\bo_sung_ha_tang\2_dataset\release_v5_1_e03 dataset@192.168.12.202:~/whitesec-data/incoming/
scp -r D:\Downloads\aiws-goi-bo-sung\bo_sung_ha_tang\1_codebert\checkpoints dataset@192.168.12.202:~/whitesec-data/incoming/
```
Dataset:
```bash
whitesec-dataset release v5_1_e03 ~/whitesec-data/incoming/release_v5_1_e03/csv --note "goi nhom v5.1 e03"
whitesec-model publish c03_v51 ~/whitesec-data/incoming/checkpoints --dataset v5_1_e03 --note "c03_v51 + verifier"
whitesec-dataset list; whitesec-model list
```
Ca hai la ban phat hanh CHI DOC + SHA-256; muon doi => ten moi (vd `c03_v52`). Khong tron `candidates/` vao v5_1_e03.

## 5. Chay thu toan luong (Server)

```bash
bash ~/whitesec-infra/server/e2e-test.sh                 # pygoat (cong khai)
bash ~/whitesec-infra/server/e2e-test.sh https://gitlab.com/<nhom>/<repo>   # repo GitLab (can deploy key)
```
Lan dau, job kiem tra ha tang se **nap model va chay kiem tra tren tap validation** (CPU, co the 20-60 phut).
Dat khi: `Kiem tra model c03_v51: passed, dang dung=True | val macro-F1 0.7345 / mong doi 0.7345` va `E2E: PASSED`.
Model chi duoc dung khi khop `run_info.json` (sai lech <= 0.01, cung file val.csv). Tap test KHONG chay tu dong.

## 6. Doi model

Dataset: `whitesec-model publish <ten_moi> <thu_muc_checkpoints> --dataset v5_1_e03`.
Job tiep theo tren Pipeline tu phat hien, kiem tra tren tap validation:
- dat -> dung model moi; khong dat -> giu model cu, ghi ly do vao `GET /api/model-checks` va log.

## 7. Van hanh

| Viec | Lenh |
|---|---|
| Trang thai ha tang | `curl -s http://192.168.12.200/api/infrastructure \| python3 -m json.tool` (Server) |
| Log Orchestrator | `sudo journalctl -u whitesec-orchestrator -n 30 --no-pager` (Server) |
| Log worker | `ws pipeline 'journalctl -u whitesec-worker -n 80 --no-pager'` (Server) |
| Log tap trung | `bash ~/whitesec-infra/server/logs.sh 50` (Server; hoi mat khau sudo cua dataset) |
| Container CodeBERT | `ws pipeline 'docker ps; docker logs --tail 30 aiws-codebert'` |
| Ket qua kiem tra model | `curl -s http://192.168.12.200/api/model-checks` |

| Trieu chung | Kiem tra |
|---|---|
| Job dung o `queued` | `journalctl -u whitesec-orchestrator`; `ssh whitesec-pipeline health` |
| Job `failed` "Commit ... khong ton tai" | Deploy key chua dan vao repo / sai URL |
| Gate `REVIEW` + `degraded_sast_only` | CodeBERT khong chay duoc hoac chua co model dat kiem tra - xem `/api/model-checks` |
| `API chua ket noi duoc database` | Dataset tat, hoac `ws dataset 'systemctl status postgresql'` |

## 8. Nang cap v2 -> v2.1 (giao thang job, API khong doc log)

Windows: `scp D:\Downloads\security-config\whitesec-infra-v2.1.tar.gz truong1237@192.168.12.200:~/`
Server:
```bash
cp -a ~/whitesec-infra ~/whitesec-infra.bak-$(date +%Y%m%d%H%M)
tar -xzf ~/whitesec-infra-v2.1.tar.gz -C ~/whitesec-infra
bash ~/whitesec-infra/server/upgrade-v2.1.sh
bash ~/whitesec-infra/server/e2e-test.sh
```

## 9. Nang cap v2.1 -> v2.2 (gui yeu cau quet tu dashboard)

Windows: `scp D:\Downloads\security-config\whitesec-infra-v2.2.tar.gz truong1237@192.168.12.200:~/`
Server:
```bash
cp -a ~/whitesec-infra ~/whitesec-infra.bak-$(date +%Y%m%d%H%M)
tar -xzf ~/whitesec-infra-v2.2.tar.gz -C ~/whitesec-infra
bash ~/whitesec-infra/server/upgrade-v2.2.sh
bash ~/whitesec-infra/server/scan-request-test.sh     # thu link pygoat + 1 file ZIP nho
```

## 10. Gui yeu cau quet tren dashboard (v2.3)

Nang cap: giai nen whitesec-infra-v2.3.tar.gz de len ~/whitesec-infra roi `bash ~/whitesec-infra/server/upgrade-v2.3.sh`.

- Mo http://192.168.12.200 > **Giam sat CI/CD**: goc phai la khung **Gui yeu cau quet**; cot trai muc **DANG CHAY** hien % va buoc dang lam
  (Lay ma -> Nap model -> Semgrep -> CodeBERT x/y ham -> Merge + Gate -> Ghi ket qua); xong tu mo run do. Mac dinh KHONG can dang nhap: may trong LAN gui duoc,
  moi IP toi da 20 yeu cau/gio, moi yeu cau ghi IP nguoi gui (link ngrok chia se chi cho xem - chi GET).
- Tab **Link GitHub / GitLab**: dan link `https://github.com/<chu>/<repo>`, nhanh de trong = nhanh mac dinh.
  API tu tim commit moi nhat (`git ls-remote`, khong tai ma). Repo private tren GitLab: them deploy key (chi doc) cua Pipeline.
- (v2.6.4) Chi keo tha / chon **thu muc** ma nguon da giai nen (trinh duyet tu nen ZIP, bo .git, node_modules, venv..., bo anh/video/font/file nen/nhi phan/file > 2 MB), toi da 500 MB sau khi nen; khong con chon file .zip hay nhap link GitHub; tu choi ZIP co symlink, `../`, duong dan tuyet doi, file dat mat khau, giai nen > 2 GB.
  ZIP luu trong PostgreSQL (SHA-256); Pipeline giai nen chi doc, khong chay code trong file.
- Thu bang lenh: `bash ~/whitesec-infra/server/scan-request-test.sh`.
- Bat dang nhap (tuy chon): them dong `WHITESEC_DASHBOARD_LOGIN=on` vao `/etc/whitesec/api.env`,
  `sudo systemctl restart whitesec-api`, tao tai khoan `bash ~/whitesec-infra/server/dashboard-user.sh add <ten>`.

## 11. Bao mat

- PostgreSQL: chi nhan TLS (`hostssl`, scram-sha-256) tu .200 (`whitesec_app`) va .201 (`whitesec_worker`);
  client kiem chung chi `verify-full` (CN/SAN = dataset).
- `whitesec_worker`: doc project/job, cap nhat trang thai job, THEM ket qua; khong sua/xoa ket qua cu,
  khong doc log. Khong tai khoan nao co DELETE/TRUNCATE.
- Orchestrator -> may con: khoa rieng `restrict,from=192.168.12.200,command=whitesec-agent` (Pipeline: `health`, `run-job`; Dataset: `health`, `storage-status`).
- Job Receiver (`whitesec-job-receiver`) kiem tra tung truong job (id, loai, commit 40 hex, nhanh, repo chi github.com/gitlab.com, lease) truoc khi nhan; sai -> tu choi (exit 3), job bi danh `failed`.
- Status & Results API chi doc ket qua; log chi duoc GHI (khong tai khoan ung dung nao doc duoc log).
- Worker -> Dataset: khoa rieng `rrsync -ro ~/whitesec-data` (chi doc dataset + model).
- Container quet: `--network none --read-only`, ma nguon mount chi doc; CodeBERT chi nghe 127.0.0.1:8090 + token.

Bi mat (khong dua len Git): Server `/etc/whitesec/api.env`, `~/.config/whitesec/`, `~/.pgpass`;
Dataset `~/.config/whitesec/db-*-password`; Pipeline `~/.pgpass`, `~/.config/whitesec/aiws-token`; khoa `~/.ssh/id_ed25519_*`.
