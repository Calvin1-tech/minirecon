# ---- MiniRecon 容器镜像 ----
# 只在容器内运行工具层；报告/资产库/缓存写到 /data（挂载卷）。
FROM python:3.12-slim

LABEL org.opencontainers.image.title="MiniRecon" \
      org.opencontainers.image.description="Authorized recon console: port scan, web probing, SQLi verification, local lab" \
      org.opencontainers.image.licenses="GPL-3.0-only" \
      org.opencontainers.image.source="https://github.com/Calvin1-tech/minirecon"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MINIRECON_HOME=/data

WORKDIR /app

COPY minirecon.py web.py i18n.py selftest.py ./
COPY web ./web
COPY docs ./docs
COPY data ./data
COPY lab ./lab
COPY README.md CHANGELOG.md LICENSE ./

RUN useradd --system --uid 10001 --create-home minirecon \
 && mkdir -p /data \
 && chown -R minirecon:minirecon /app /data

USER minirecon
VOLUME ["/data"]
EXPOSE 8764

ENTRYPOINT ["python3", "minirecon.py"]
CMD ["web", "--host", "0.0.0.0", "--port", "8764", "--no-open"]
