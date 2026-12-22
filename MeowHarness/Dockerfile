# Cloud-Native Production Dockerfile for MeowHarness (:8090)
# Build from MeowAI root: docker build -f MeowHarness/Dockerfile -t meowai/meowharness:latest .

FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_LINK_MODE=copy \
    UV_NO_DEV=1 \
    PATH="/workspace/MeowHarness/.venv/bin:$PATH"

RUN groupadd -g 10001 meowharness && useradd -u 10001 -g 10001 -m meowharness && pip install --no-cache-dir uv

WORKDIR /workspace/MeowHarness
COPY MeowCore /workspace/MeowCore
COPY MeowHarness/pyproject.toml MeowHarness/uv.lock MeowHarness/README.md ./
COPY MeowHarness/src ./src
COPY MeowHarness/.agents ./.agents

RUN uv sync --locked --no-dev --extra server --extra security --extra observability \
    && mkdir -p /data \
    && chown -R 10001:10001 /workspace /data

USER 10001:10001
EXPOSE 8090

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8090/healthz')" || exit 1

ENTRYPOINT ["meowharness"]
CMD ["serve", "0.0.0.0", "8090"]
