# Cloud-Native Production Dockerfile for MeowFlow (:8010)
# Build from MeowAI root: docker build -f MeowFlow/Dockerfile -t meowai/meowflow:latest .

FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_LINK_MODE=copy \
    UV_NO_DEV=1 \
    MEOWFLOW_SQLITE_PATH=/data/meowflow.db \
    PATH="/workspace/MeowFlow/.venv/bin:$PATH"

RUN groupadd -g 10001 meowflow && useradd -u 10001 -g 10001 -m meowflow \
    && mkdir -p /data && chown 10001:10001 /data \
    && pip install --no-cache-dir uv

WORKDIR /workspace/MeowFlow
COPY MeowCore /workspace/MeowCore
COPY MeowFlow/pyproject.toml MeowFlow/uv.lock MeowFlow/README.md ./
COPY MeowFlow/src ./src
COPY MeowFlow/.agents ./.agents

RUN uv sync --locked --no-dev --extra server --extra security --extra durable --extra observability \
    && chown -R 10001:10001 /workspace

USER 10001:10001
EXPOSE 8010

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8010/healthz')" || exit 1

ENTRYPOINT ["meowflow"]
CMD ["serve", "0.0.0.0", "8010"]
