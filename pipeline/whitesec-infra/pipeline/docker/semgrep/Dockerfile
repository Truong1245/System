# Semgrep CE dung phien ban nhom ghim (ruleset-manifest.json). PyYAML de chay tools/ruleset.py.
FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0
RUN python -m pip install --no-cache-dir semgrep==1.181.0 PyYAML==6.0.3 \
    && python -m pip freeze > /opt/installed-packages.txt
WORKDIR /src
