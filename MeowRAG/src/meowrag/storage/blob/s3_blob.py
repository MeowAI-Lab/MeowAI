"""Stage 3C: S3 / MinIO Object Storage Adapters for `BlobSpillStore` and `MediaAssetStore`.

Zero mandatory core dependencies:
- Accepts any boto3-compatible S3 client (sync or async) for dependency injection & offline testing.
- `from_boto3(...)` lazily imports optional `boto3` and fails closed with a clear install hint if absent.
"""

from __future__ import annotations

import asyncio
import contextlib
import importlib
import json
import re
import time
from typing import Any

from meowrag.ingestion.security import IngestionSecurityError

_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")


def _assert_safe_segment(label: str, value: str) -> str:
    if not value or not _SAFE_SEGMENT_RE.match(value) or value in {".", ".."} or ".." in value:
        raise IngestionSecurityError(
            f"Invalid {label} segment {value!r}: must match {_SAFE_SEGMENT_RE.pattern} without '..'."
        )
    return value


async def _invoke_s3(fn: Any, **kwargs: Any) -> Any:
    res = fn(**kwargs)
    if hasattr(res, "__await__"):
        return await res
    return res


async def _read_body_bytes(body: Any) -> bytes:
    if isinstance(body, (bytes, bytearray)):
        return bytes(body)
    if isinstance(body, str):
        return body.encode("utf-8")
    read_fn = getattr(body, "read", None)
    if callable(read_fn):
        data = read_fn()
        if hasattr(data, "__await__"):
            data = await data
        if isinstance(data, (bytes, bytearray)):
            return bytes(data)
        if isinstance(data, str):
            return data.encode("utf-8")
    return b""


def _create_boto3_client(
    *,
    endpoint_url: str | None = None,
    region_name: str = "us-east-1",
    access_key_id: str | None = None,
    secret_access_key: str | None = None,
) -> Any:
    try:
        boto3 = importlib.import_module("boto3")
    except ImportError as exc:
        raise RuntimeError(
            "boto3 is required for S3/MinIO object storage adapters. "
            "Install via `uv sync --extra storage` or `pip install boto3`."
        ) from exc
    return boto3.client(
        "s3",
        endpoint_url=endpoint_url,
        region_name=region_name,
        aws_access_key_id=access_key_id,
        aws_secret_access_key=secret_access_key,
    )


class S3BlobSpillStore:
    """S3 / MinIO implementation of `BlobSpillStore` with embedded TTL metadata."""

    def __init__(
        self,
        s3_client: Any,
        *,
        bucket: str,
        key_prefix: str = "spills/",
    ) -> None:
        self._client = s3_client
        self._bucket = bucket
        self._prefix = key_prefix.strip("/") + "/" if key_prefix.strip("/") else ""

    @classmethod
    def from_boto3(
        cls,
        *,
        bucket: str,
        endpoint_url: str | None = None,
        region_name: str = "us-east-1",
        access_key_id: str | None = None,
        secret_access_key: str | None = None,
        key_prefix: str = "spills/",
    ) -> S3BlobSpillStore:
        client = _create_boto3_client(
            endpoint_url=endpoint_url,
            region_name=region_name,
            access_key_id=access_key_id,
            secret_access_key=secret_access_key,
        )
        return cls(client, bucket=bucket, key_prefix=key_prefix)

    def _object_key(self, key: str) -> str:
        safe = _assert_safe_segment("spill_key", key)
        return f"{self._prefix}{safe}"

    async def put_spill(self, key: str, content: str, *, ttl_seconds: int = 604800) -> str:
        obj_key = self._object_key(key)
        payload = json.dumps(
            {"expires_at": time.time() + max(1, int(ttl_seconds)), "content": content},
            ensure_ascii=False,
        ).encode("utf-8")
        await _invoke_s3(
            self._client.put_object,
            Bucket=self._bucket,
            Key=obj_key,
            Body=payload,
            ContentType="application/json",
        )
        return f"spill://s3/{self._bucket}/{obj_key}"

    async def get_spill(self, spill_uri: str) -> str | None:
        prefix = f"spill://s3/{self._bucket}/"
        if not spill_uri.startswith(prefix):
            return None
        obj_key = spill_uri[len(prefix) :]
        try:
            resp = await _invoke_s3(self._client.get_object, Bucket=self._bucket, Key=obj_key)
        except Exception:
            return None
        raw = await _read_body_bytes(resp.get("Body") if isinstance(resp, dict) else resp)
        if not raw:
            return None
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception:
            return None
        if time.time() > float(data.get("expires_at", 0)):
            with contextlib.suppress(Exception):
                await _invoke_s3(self._client.delete_object, Bucket=self._bucket, Key=obj_key)
            return None
        content = data.get("content")
        return str(content) if isinstance(content, str) else None


class S3MediaAssetStore:
    """S3 / MinIO implementation of `MediaAssetStore` with strict tenant isolation & path safety."""

    def __init__(
        self,
        s3_client: Any,
        *,
        bucket: str,
        key_prefix: str = "media/",
        public_base_url: str | None = None,
    ) -> None:
        self._client = s3_client
        self._bucket = bucket
        self._prefix = key_prefix.strip("/") + "/" if key_prefix.strip("/") else ""
        self._public_base_url = public_base_url.rstrip("/") if public_base_url else None

    @classmethod
    def from_boto3(
        cls,
        *,
        bucket: str,
        endpoint_url: str | None = None,
        region_name: str = "us-east-1",
        access_key_id: str | None = None,
        secret_access_key: str | None = None,
        key_prefix: str = "media/",
        public_base_url: str | None = None,
    ) -> S3MediaAssetStore:
        client = _create_boto3_client(
            endpoint_url=endpoint_url,
            region_name=region_name,
            access_key_id=access_key_id,
            secret_access_key=secret_access_key,
        )
        return cls(
            client,
            bucket=bucket,
            key_prefix=key_prefix,
            public_base_url=public_base_url,
        )

    def _object_key(self, tenant_id: str, asset_id: str) -> tuple[str, str, str]:
        safe_tenant = _assert_safe_segment("tenant_id", tenant_id)
        safe_asset = _assert_safe_segment("asset_id", asset_id)
        return safe_tenant, safe_asset, f"{self._prefix}{safe_tenant}/{safe_asset}"

    async def put_asset(
        self,
        tenant_id: str,
        asset_id: str,
        data: bytes,
        *,
        mime_type: str = "image/png",
        metadata: dict[str, Any] | None = None,
    ) -> tuple[str, str | None]:
        safe_tenant, safe_asset, obj_key = self._object_key(tenant_id, asset_id)
        str_meta = {str(k): str(v) for k, v in (metadata or {}).items()}
        await _invoke_s3(
            self._client.put_object,
            Bucket=self._bucket,
            Key=obj_key,
            Body=bytes(data),
            ContentType=mime_type,
            Metadata=str_meta,
        )
        asset_uri = f"media://s3/{self._bucket}/{obj_key}"
        public_url = (
            f"{self._public_base_url}/{safe_tenant}/{safe_asset}"
            if self._public_base_url
            else None
        )
        return asset_uri, public_url

    async def get_asset(self, tenant_id: str, asset_id: str) -> tuple[bytes, str] | None:
        _t, _a, obj_key = self._object_key(tenant_id, asset_id)
        try:
            resp = await _invoke_s3(self._client.get_object, Bucket=self._bucket, Key=obj_key)
        except Exception:
            return None
        raw = await _read_body_bytes(resp.get("Body") if isinstance(resp, dict) else resp)
        if not raw:
            return None
        mime = str(resp.get("ContentType", "application/octet-stream")) if isinstance(resp, dict) else "application/octet-stream"
        return raw, mime

    async def delete_asset(self, tenant_id: str, asset_id: str) -> bool:
        _t, _a, obj_key = self._object_key(tenant_id, asset_id)
        try:
            await _invoke_s3(self._client.delete_object, Bucket=self._bucket, Key=obj_key)
            return True
        except Exception:
            return False


# Keep `asyncio` referenced cleanly for future async extensions
_ = asyncio
