# Cloud-Native Production Dockerfile for MeowHub (:8040 Control Plane / :8041 Zero-Credential Egress Proxy)
# Build from MeowAI root: docker build -f MeowHub/Dockerfile -t meowai/meowhub:latest .

FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_LINK_MODE=copy \
    UV_NO_DEV=1 \
    PATH="/workspace/MeowHub/.venv/bin:$PATH"

RUN groupadd -g 10001 meowhub && useradd -u 10001 -g 10001 -m meowhub && pip install --no-cache-dir uv

WORKDIR /workspace/MeowHub
COPY MeowCore /workspace/MeowCore
COPY MeowHub/pyproject.toml MeowHub/uv.lock MeowHub/README.md ./
COPY MeowHub/src ./src

RUN uv sync --locked --no-dev --extra mcp --extra production \
    && chown -R 10001:10001 /workspace

USER 10001:10001
EXPOSE 8040 8041

ENV MEOWHUB_HEALTH_PORT=8040
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; p = os.environ.get('MEOWHUB_HEALTH_PORT', '8040'); urllib.request.urlopen(f'http://127.0.0.1:{p}/healthz')" || exit 1

ENTRYPOINT ["meowhub"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8040"]
