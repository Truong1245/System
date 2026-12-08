# AI-WhiteSec-CI — Hạ tầng triển khai

Mã nguồn và cấu hình của hạ tầng đang chạy cho đồ án tốt nghiệp **AI-WhiteSec-CI** (phát hiện lỗ hổng bằng CodeBERT kết hợp Semgrep, quyết định bằng Gate 5x5). Repo này **không chứa model, dữ liệu, token hay khóa**; chỉ chứa mã, cấu hình, script triển khai và tài liệu.

## 1. Tổng quan hệ thống

Hạ tầng gồm 3 máy:

| Máy | Vai trò | Thư mục trong repo |
|---|---|---|
| **Server** | Dashboard/FE, API, orchestrator, nhận upload mã nguồn, nginx | `server/` |
| **Pipeline** | Worker quét (Semgrep + tách hàm), dịch vụ GPU chấm điểm CodeBERT, Gate 5x5 | `pipeline/` |
| **Dataset** | Kho model (CLI `whitesec-model`), phát hành và tải model theo SHA-256 | `dataset/` |

Mô hình đang dùng: **V27b** (CodeBERT + BiGRU + Gated Attention MIL, đọc hàm dài không giới hạn cửa sổ, **một ngưỡng** cho mỗi nhóm lỗ hổng, gợi ý vùng 5 dòng nghi ngờ). Sáu nhóm lỗ hổng: PATH_TRAVERSAL, XSS, OS_COMMAND_INJECTION, SQL_INJECTION, INSECURE_AUTHENTICATION, HARDCODED_CREDENTIALS.

## 2. Luồng quét

1. Người dùng tải mã nguồn lên Dashboard (Server).
2. Worker (Pipeline) tách mã thành các hàm bằng `lizard`, chạy trong container cô lập (`aiws-codebert:cpu`, không mạng, chỉ đọc).
3. Các hàm được gửi tới dịch vụ GPU (`aiws_gpu_chung.py`, cổng 8090 chấm điểm và 8091 giải thích) để CodeBERT chấm điểm 6 nhóm.
4. Semgrep quét song song; kết quả hai bên được gộp bằng **Gate 5x5** (`pipeline/config/gate_5x5.json`).
5. Khi Dataset có model mới (`LATEST`), worker tải về, chấm lại toàn bộ tập validation qua dịch vụ GPU và chỉ kích hoạt nếu macro-F1 lệch không quá 0,01 so với giá trị trong lock; ngược lại ghi `rejected.json` và giữ model cũ.

## 3. Cấu trúc repo

```
dataset/    Script và CLI quản lý model trên máy Dataset
pipeline/   Worker, dịch vụ GPU (aiws_*), Dockerfile codebert, cấu hình Gate, lock model
server/     API, orchestrator, nginx, unit systemd
release/    Gói triển khai V27b: to_dataset, to_pipeline, to_pipeline_lazy,
            docker_cleanup, gpu_slim, script kiểm chứng verify_V27b.py
```

Thư mục `cfg_export/` trong mỗi máy chứa bản sao cấu hình systemd và nginx. Giá trị bí mật trong đó đã được thay bằng `<DAT_O_DAY>`.

## 4. Giới hạn của hạ tầng (độc lập với model)

- Upload tối đa qua nginx: `client_max_body_size 520m`.
- Mỗi file nguồn đưa vào CodeBERT tối đa 1 MB (`AI_MAX_FILE_BYTES`); file lớn hơn chỉ do Semgrep quét.
- Tối đa 4000 hàm mỗi lần quét đưa vào AI (`AI_MAX_UNITS`, đổi bằng biến môi trường `WHITESEC_AI_MAX_UNITS`).
- GPU 2 GB (GRID P40-2Q): V27b đã sửa lỗi hết bộ nhớ của V27 (xem mục 6).

## 5. Triển khai V27b (đã chạy)

Các script nằm trong `release/`. Thứ tự đã áp dụng:

1. **Dataset:** `to_dataset/publish_V27b_dataset.sh` — phát hành bản vá 4 file; 17 file còn lại kế thừa từ V27.
2. **Pipeline:** chạy một lần quét để worker tải model, rồi `to_pipeline/switch_gpu_V27b_pipeline.sh` đổi dịch vụ GPU sang V27b.
3. **Pipeline:** `to_pipeline_lazy/apply_lazy_aiws_infer.sh` — bỏ phụ thuộc `code_preprocess.py`/`func_extract.py` ở dịch vụ GPU.
4. **Pipeline:** `docker_cleanup/apply_docker_cleanup.sh` — thay `aiws_infer.py` bản gọn cho image `aiws-codebert:cpu`.
5. **Pipeline (tùy chọn):** `gpu_slim/apply_gpu_slim.sh` — bản gọn của `aiws_infer.py` phía GPU.

Mọi script đều kiểm tra SHA-256 trước khi thay, sao lưu bản cũ, và có script `rollback_*.sh` đi kèm.

**Thứ tự rollback về V25b:** `rollback_gpu_slim.sh` → `rollback_lazy_aiws_infer.sh` → `rollback_to_V25b.sh`. Rollback của Docker (`rollback_docker_cleanup.sh`) độc lập.

## 6. Sự cố OOM của V27 và cách khắc phục

V27 đạt macro-F1 45,3 % trên tập test nhưng hết bộ nhớ trên GPU 2 GB. Nguyên nhân nằm ở lớp adapter, không phải mô hình: (1) ép attention `eager`, (2) lấy attention của cả 12 lớp, (3) bỏ qua tham số `chunk` của hạ tầng, (4) rò VRAM do vector `<s>` là view chứ không phải bản sao. V27b sửa cả bốn điểm (attention mặc định `sdpa`, tự tính hàng `<s>` của lớp cuối, gắn lô cửa sổ với `batch_size` hạ tầng, `.clone()` tường minh). Checkpoint và ngưỡng giữ nguyên, nên điểm test của V27 vẫn áp dụng. `release/verify_V27b.py` kiểm chứng bốn điều kiện: xác suất khớp, vùng dòng khớp, VRAM không tăng theo số cửa sổ, quyết định ổn định khi hạ tầng giảm lô.

## 7. Quy tắc về bí mật

- Không commit token (`AIWS_API_TOKEN`), khóa SSH, file `.env`, model (`*.safetensors`, `*.pt`, `*.npy`) hay cơ sở dữ liệu. Đã chặn bằng `.gitignore`.
- Trước khi commit, quét: `git --no-pager grep --no-index -n -i -E "token|password|secret|api[_-]?key|BEGIN (RSA|OPENSSH)"` và đọc kỹ từng dòng.
- Nếu lỡ commit một giá trị thật, **đổi giá trị đó trên máy chủ ngay**; xóa file rồi commit lại không đủ vì giá trị vẫn nằm trong lịch sử.

## 8. Cách dùng repo này

Repo là **bản sao để tham khảo và đối chiếu**, không phải nơi triển khai tự động. Để triển khai một thay đổi: chép thư mục `release/` tương ứng lên máy đích, kiểm tra SHA-256, chạy `apply_*.sh`, kiểm tra kết quả, và giữ sẵn `rollback_*.sh`.
