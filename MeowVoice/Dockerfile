# Cloud-Native Production Dockerfile for MeowVoice (:8030)
# Build from MeowAI root: docker build -f MeowVoice/Dockerfile -t meowai/meowvoice:latest .

FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_LINK_MODE=copy \
    UV_NO_DEV=1 \
    PATH="/workspace/MeowVoice/.venv/bin:$PATH"

RUN groupadd -g 10001 meowvoice && useradd -u 10001 -g 10001 -m meowvoice && pip install --no-cache-dir uv

WORKDIR /workspace/MeowVoice
COPY MeowCore /workspace/MeowCore
COPY MeowVoice/pyproject.toml MeowVoice/uv.lock MeowVoice/README.md ./
COPY MeowVoice/src ./src

RUN uv sync --locked --no-dev --extra mcp --extra production \
    && chown -R 10001:10001 /workspace

USER 10001:10001
EXPOSE 8030

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8030/healthz')" || exit 1

ENTRYPOINT ["meowvoice"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8030"]
