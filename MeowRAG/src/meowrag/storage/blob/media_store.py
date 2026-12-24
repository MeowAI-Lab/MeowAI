"""Phase D2: Tenant-Scoped Binary Media Asset Stores (InMemory & LocalFile, path-traversal safe)."""

from __future__ import annotations

import asyncio
import json
import os
import re
from pathlib import Path
from typing import Any

_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")


def _validate_segment(label: str, value: str) -> str:
    if not _SAFE_SEGMENT_RE.match(value) or value in {".", ".."} or ".." in value:
        raise ValueError(f"Unsafe {label}: {value!r}")
    return value


class InMemoryMediaAssetStore:
    """Zero-Docker in-memory `MediaAssetStore` for offline dev and CI."""

    def __init__(self, *, public_base_url: str | None = None) -> None:
        self._base_url = public_base_url.rstrip("/") if public_base_url else None
        self._assets: dict[tuple[str, str], tuple[bytes, str, dict[str, Any]]] = {}

    async def put_asset(
        self,
        tenant_id: str,
        asset_id: str,
        data: bytes,
        *,
        mime_type: str = "image/png",
        metadata: dict[str, Any] | None = None,
    ) -> tuple[str, str | None]:
        t = _validate_segment("tenant_id", tenant_id)
        a = _validate_segment("asset_id", asset_id)
        self._assets[(t, a)] = (bytes(data), mime_type, dict(metadata or {}))
        asset_uri = f"media://memory/{t}/{a}"
        image_url = f"{self._base_url}/{t}/{a}" if self._base_url else None
        return asset_uri, image_url

    async def get_asset(self, tenant_id: str, asset_id: str) -> tuple[bytes, str] | None:
        t = _validate_segment("tenant_id", tenant_id)
        a = _validate_segment("asset_id", asset_id)
        entry = self._assets.get((t, a))
        if entry is None:
            return None
        return entry[0], entry[1]

    async def delete_asset(self, tenant_id: str, asset_id: str) -> bool:
        t = _validate_segment("tenant_id", tenant_id)
        a = _validate_segment("asset_id", asset_id)
        return self._assets.pop((t, a), None) is not None


class LocalFileMediaAssetStore:
    """Path-traversal-safe local disk `MediaAssetStore` (persistent substitute for S3/MinIO)."""

    def __init__(self, root_dir: str | Path, *, public_base_url: str | None = None) -> None:
        self._root = Path(root_dir).resolve()
        self._root.mkdir(parents=True, exist_ok=True)
        self._base_url = public_base_url.rstrip("/") if public_base_url else None

    def _resolve_target(self, tenant_id: str, asset_id: str) -> tuple[Path, Path]:
        t = _validate_segment("tenant_id", tenant_id)
        a = _validate_segment("asset_id", asset_id)
        tenant_dir = (self._root / t).resolve()
        if tenant_dir.parent != self._root:
            raise ValueError(f"Path traversal blocked for tenant_id={tenant_id!r}")
        data_path = (tenant_dir / a).resolve()
        if data_path.parent != tenant_dir:
            raise ValueError(f"Path traversal blocked for asset_id={asset_id!r}")
        meta_path = Path(f"{data_path}.meta.json")
        return data_path, meta_path

    def _put_sync(
        self,
        data_path: Path,
        meta_path: Path,
        data: bytes,
        mime_type: str,
        metadata: dict[str, Any],
    ) -> None:
        data_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_data = Path(f"{data_path}.tmp.{os.getpid()}")
        tmp_meta = Path(f"{meta_path}.tmp.{os.getpid()}")
        tmp_data.write_bytes(data)
        os.replace(tmp_data, data_path)
        tmp_meta.write_text(
            json.dumps({"mime_type": mime_type, "metadata": metadata}, ensure_ascii=False),
            encoding="utf-8",
        )
        os.replace(tmp_meta, meta_path)

    def _get_sync(self, data_path: Path, meta_path: Path) -> tuple[bytes, str] | None:
        if not data_path.exists():
            return None
        mime_type = "application/octet-stream"
        if meta_path.exists():
            info = json.loads(meta_path.read_text(encoding="utf-8"))
            mime_type = str(info.get("mime_type") or mime_type)
        return data_path.read_bytes(), mime_type

    def _delete_sync(self, data_path: Path, meta_path: Path) -> bool:
        existed = data_path.exists()
        data_path.unlink(missing_ok=True)
        meta_path.unlink(missing_ok=True)
        return existed

    async def put_asset(
        self,
        tenant_id: str,
        asset_id: str,
        data: bytes,
        *,
        mime_type: str = "image/png",
        metadata: dict[str, Any] | None = None,
    ) -> tuple[str, str | None]:
        data_path, meta_path = self._resolve_target(tenant_id, asset_id)
        await asyncio.to_thread(self._put_sync, data_path, meta_path, data, mime_type, dict(metadata or {}))
        asset_uri = f"media://file/{tenant_id}/{asset_id}"
        image_url = f"{self._base_url}/{tenant_id}/{asset_id}" if self._base_url else None
        return asset_uri, image_url

    async def get_asset(self, tenant_id: str, asset_id: str) -> tuple[bytes, str] | None:
        data_path, meta_path = self._resolve_target(tenant_id, asset_id)
        return await asyncio.to_thread(self._get_sync, data_path, meta_path)

    async def delete_asset(self, tenant_id: str, asset_id: str) -> bool:
        data_path, meta_path = self._resolve_target(tenant_id, asset_id)
        return await asyncio.to_thread(self._delete_sync, data_path, meta_path)
