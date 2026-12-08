# Dich vu suy luan CodeBERT cho Pipeline (dua tren Dockerfile.team cua do an FCA26IA18).
# Khac ban goc: checkpoint KHONG nam trong anh ma mount chi doc luc chay tu
#   ~/whitesec-work/models/codebert/current  ->  /opt/aiws/checkpoints
# (setup-codebert.sh kiem sha256sum -c truoc khi bat dich vu). Doi checkpoint khong can build lai anh.
# v2.6: them lizard (tach ham cho model nhieu nhan v22_sel_e8) - can build lai anh mot lan.
FROM python:3.11-slim
ARG TORCH_INDEX=https://download.pytorch.org/whl/cpu
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /opt/aiws
COPY requirements.txt .
RUN pip install --no-cache-dir torch==2.14.1 --index-url ${TORCH_INDEX} \
    && pip install --no-cache-dir -r requirements.txt \
    && pip freeze > /opt/installed-packages.txt
# git: aiws_infer.diff_units va test_diff_units_from_git cua nhom can git (giong Dockerfile.team).
# Dat sau lop pip de build lai khong phai tai torch lan nua.
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
COPY aiws_infer.py ./
# v25: bo tao khoi ngu canh (tree-sitter, cung file, khong mang) - kiem sha bang tao_khoi/MANIFEST.json khi chay
COPY tao_khoi/ ./tao_khoi/
COPY examples/ ./examples/
ENV HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 PYTHONUTF8=1 HOME=/tmp
RUN useradd -r -u 10001 aiws && mkdir -p /opt/aiws/checkpoints && chown -R aiws /opt/aiws
USER aiws
EXPOSE 8090
HEALTHCHECK --interval=30s --timeout=5s --start-period=120s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8090/health')"
ENTRYPOINT ["python", "aiws_infer.py"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8090"]
