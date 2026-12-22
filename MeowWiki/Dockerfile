# Cloud-Native Production Dockerfile for MeowWiki (:8020)
# Build from MeowAI root: docker build -f MeowWiki/Dockerfile -t meowai/meowwiki:latest .

FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    OPENBLAS_NUM_THREADS=1 \
    UV_LINK_MODE=copy \
    UV_NO_DEV=1 \
    MEOWWIKI_SQLITE_PATH=/data/meowwiki.db \
    PATH="/workspace/MeowWiki/.venv/bin:$PATH"

RUN groupadd -g 10001 meowwiki && useradd -u 10001 -g 10001 -m meowwiki \
    && mkdir -p /data && chown 10001:10001 /data \
    && pip install --no-cache-dir uv

WORKDIR /workspace/MeowWiki
COPY MeowCore /workspace/MeowCore
COPY MeowWiki/pyproject.toml MeowWiki/uv.lock MeowWiki/README.md ./
COPY MeowWiki/src ./src

RUN uv sync --locked --no-dev --extra server --extra security --extra storage --extra observability \
    && chown -R 10001:10001 /workspace /data

USER 10001:10001
EXPOSE 8020

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8020/healthz')" || exit 1

ENTRYPOINT ["meowwiki"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8020"]
