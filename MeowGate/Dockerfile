# Cloud-Native Production Dockerfile for MeowGate (:8095)
# Build from MeowAI root: docker build -f MeowGate/Dockerfile -t meowai/meowgate:latest .

FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    OPENBLAS_NUM_THREADS=1 \
    UV_LINK_MODE=copy \
    UV_NO_DEV=1 \
    MEOWGATE_SQLITE_PATH=/data/meowgate.db \
    PATH="/workspace/MeowGate/.venv/bin:$PATH"

RUN groupadd -g 10001 meowgate && useradd -u 10001 -g 10001 -m meowgate \
    && mkdir -p /data && chown 10001:10001 /data \
    && pip install --no-cache-dir uv

WORKDIR /workspace/MeowGate
COPY MeowCore /workspace/MeowCore
COPY MeowGate/pyproject.toml MeowGate/uv.lock MeowGate/README.md ./
COPY MeowGate/src ./src

RUN uv sync --locked --no-dev --extra server --extra security --extra observability \
    && chown -R 10001:10001 /workspace

USER 10001:10001
EXPOSE 8095

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8095/healthz')" || exit 1

ENTRYPOINT ["meowgate"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8095"]
