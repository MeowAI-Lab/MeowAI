"""Local filesystem TTL BlobSpillStore (zero-Docker persistent substitute for S3/MinIO)."""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path


class LocalFileBlobSpillStore:
    """Stores >30KB tool outputs on local disk with sidecar TTL metadata (path-traversal safe)."""

    def __init__(self, root_dir: str | Path) -> None:
        self._root = Path(root_dir).resolve()
        self._root.mkdir(parents=True, exist_ok=True)

    def _safe_path(self, key: str) -> Path:
        if "/" in key or "\\" in key or ".." in key or not key:
            raise ValueError(f"Unsafe single-segment spill key: {key!r}")
        target = (self._root / key).resolve()
        if target.parent != self._root:
            raise ValueError(f"Path traversal blocked for key: {key!r}")
        return target

    def _meta_path(self, target: Path) -> Path:
        return Path(f"{target}.meta.json")

    def _put_sync(self, target: Path, content: str, ttl_seconds: int) -> None:
        import os
        import secrets

        meta = self._meta_path(target)
        nonce = f"{os.getpid()}.{secrets.token_hex(6)}"
        tmp_data = Path(f"{target}.tmp.{nonce}")
        tmp_meta = Path(f"{meta}.tmp.{nonce}")
        tmp_data.write_text(content, encoding="utf-8")
        os.replace(tmp_data, target)
        tmp_meta.write_text(json.dumps({"expires_at": time.time() + ttl_seconds}), encoding="utf-8")
        os.replace(tmp_meta, meta)

    def _get_sync(self, target: Path) -> str | None:
        meta = self._meta_path(target)
        if not target.exists():
            return None
        if meta.exists():
            info = json.loads(meta.read_text(encoding="utf-8"))
            if time.time() > float(info.get("expires_at", 0)):
                target.unlink(missing_ok=True)
                meta.unlink(missing_ok=True)
                return None
        return target.read_text(encoding="utf-8")

    def _cleanup_sync(self) -> int:
        removed = 0
        now = time.time()
        for meta in self._root.glob("*.meta.json"):
            try:
                info = json.loads(meta.read_text(encoding="utf-8"))
                if now > float(info.get("expires_at", 0)):
                    data_path = Path(str(meta).removesuffix(".meta.json"))
                    data_path.unlink(missing_ok=True)
                    meta.unlink(missing_ok=True)
                    removed += 1
            except Exception:
                continue
        return removed

    async def put_spill(self, key: str, content: str, *, ttl_seconds: int = 604800) -> str:
        target = self._safe_path(key)
        await asyncio.to_thread(self._put_sync, target, content, ttl_seconds)
        return f"spill://file/{key}"

    async def get_spill(self, spill_uri: str) -> str | None:
        prefix = "spill://file/"
        if not spill_uri.startswith(prefix):
            return None
        key = spill_uri[len(prefix) :]
        target = self._safe_path(key)
        return await asyncio.to_thread(self._get_sync, target)

    async def cleanup_expired(self) -> int:
        return await asyncio.to_thread(self._cleanup_sync)
