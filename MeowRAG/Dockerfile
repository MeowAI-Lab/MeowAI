# Cloud-Native Production Dockerfile for MeowRAG (:8000)
# Build from MeowAI root: docker build -f MeowRAG/Dockerfile -t meowai/meowrag:latest .

FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_LINK_MODE=copy \
    UV_NO_DEV=1 \
    MEOWRAG_SQLITE_PATH=/data/meowrag.db \
    PATH="/workspace/MeowRAG/.venv/bin:$PATH"

RUN groupadd -g 10001 meowrag && useradd -u 10001 -g 10001 -m meowrag \
    && mkdir -p /data && chown 10001:10001 /data \
    && pip install --no-cache-dir uv

WORKDIR /workspace/MeowRAG
COPY MeowCore /workspace/MeowCore
COPY MeowRAG/pyproject.toml MeowRAG/uv.lock MeowRAG/README.md ./
COPY MeowRAG/src ./src
COPY MeowRAG/config ./config
COPY MeowRAG/.agents ./.agents

RUN uv sync --locked --no-dev --extra security --extra server --extra storage --extra pdf --extra observability \
    && chown -R 10001:10001 /workspace /data

USER 10001:10001
EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz')" || exit 1

ENTRYPOINT ["meowrag"]
CMD ["serve", "0.0.0.0", "8000"]
