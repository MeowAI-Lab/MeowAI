"""Wave 4 (P1): External Heavy Document Parsers (Docling local optional extra + Remote MinerU HTTP client).

Keeps core MeowRAG lightweight and zero-GPU while allowing any downstream project to activate:
- `MEOWRAG_PARSER_MODE=hybrid` (default): PyMuPDF + python-docx + Markdown/HTML/CSV
- `MEOWRAG_PARSER_MODE=docling`: Local IBM Docling layout/table converter (`uv sync --extra docling`)
- `MEOWRAG_PARSER_MODE=mineru` + `MEOWRAG_MINERU_URL`: Remote MinerU OCR/layout HTTP microservice
"""

from __future__ import annotations

import asyncio
import importlib
import os
import tempfile
from pathlib import Path
from typing import Any

import httpx

from meowrag.domain.models import ContentStatus
from meowrag.domain.protocols import DocumentParserProtocol
from meowrag.ingestion.parsers.hybrid_parser import HybridDocumentParser
from meowrag.ingestion.security import strip_document_metadata, validate_url_ssrf


class DoclingDocumentParser:
    """Optional Module #3B: IBM Docling complex-layout PDF/Office parser (`uv sync --extra docling`)."""

    def __init__(self, *, parser_name: str = "docling_v2") -> None:
        self.parser_name = parser_name

    async def parse_bytes(
        self,
        raw_bytes: bytes,
        *,
        filename: str,
        strip_metadata: bool = True,
    ) -> tuple[str, dict[str, Any]]:
        payload = raw_bytes
        stripped = False
        if strip_metadata:
            payload, info = strip_document_metadata(raw_bytes, filename=filename)
            stripped = bool(info.get("stripped", False))

        try:
            document_converter_cls = importlib.import_module("docling.document_converter").DocumentConverter
        except ImportError as exc:
            raise ValueError(
                "DOCLING_PARSER_UNAVAILABLE: Install optional extra via `uv sync --extra docling`."
            ) from exc

        suffix = Path(filename).suffix or ".pdf"

        def _convert_sync() -> str:
            with tempfile.NamedTemporaryFile(suffix=suffix, delete=True) as tmp:
                tmp.write(payload)
                tmp.flush()
                converter = document_converter_cls()
                result = converter.convert(tmp.name)
                return str(result.document.export_to_markdown()).strip()

        markdown = await asyncio.to_thread(_convert_sync)

        return markdown, {
            "parser": self.parser_name,
            "filename": filename,
            "metadata_stripped": stripped,
            "status": ContentStatus.READY.value,
            "route": "docling_local",
        }


class RemoteMinerUHttpParser:
    """Optional Module #3C: Remote MinerU HTTP OCR/Table Parser Client (zero GPU weights in MeowRAG)."""

    def __init__(
        self,
        base_url: str,
        *,
        api_key: str | None = None,
        endpoint_path: str = "/file_parse",
        timeout_seconds: float = 120.0,
        allow_private_endpoint: bool = False,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.parser_name = "mineru_remote_http_v1"
        self._base_url = base_url.rstrip("/")
        self._endpoint_path = "/" + endpoint_path.lstrip("/")
        self._api_key = api_key
        self._timeout = timeout_seconds
        self._allow_private = allow_private_endpoint
        self._transport = transport

    async def parse_bytes(
        self,
        raw_bytes: bytes,
        *,
        filename: str,
        strip_metadata: bool = True,
    ) -> tuple[str, dict[str, Any]]:
        target_url = f"{self._base_url}{self._endpoint_path}"
        if not self._allow_private and self._transport is None:
            validate_url_ssrf(target_url)

        payload = raw_bytes
        stripped = False
        if strip_metadata:
            payload, info = strip_document_metadata(raw_bytes, filename=filename)
            stripped = bool(info.get("stripped", False))

        headers: dict[str, str] = {"Accept": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"

        async with httpx.AsyncClient(
            timeout=self._timeout,
            transport=self._transport,
            follow_redirects=False,
        ) as client:
            resp = await client.post(
                target_url,
                files={"file": (filename, payload, "application/octet-stream")},
                data={"parse_method": "auto", "return_md": "true"},
                headers=headers,
            )
            resp.raise_for_status()
            data = resp.json()

        markdown = ""
        if isinstance(data, dict):
            if isinstance(data.get("markdown"), str):
                markdown = data["markdown"]
            elif isinstance(data.get("md_content"), str):
                markdown = data["md_content"]
            elif isinstance(data.get("results"), dict):
                parts = [
                    str(v.get("md_content") or v.get("markdown") or "")
                    for v in data["results"].values()
                    if isinstance(v, dict)
                ]
                markdown = "\n\n".join(p for p in parts if p.strip())

        if not markdown.strip():
            raise ValueError(f"MINERU_EMPTY_RESPONSE: Remote parser at {target_url} returned empty markdown.")

        return markdown.strip(), {
            "parser": self.parser_name,
            "filename": filename,
            "metadata_stripped": stripped,
            "status": ContentStatus.READY.value,
            "route": "mineru_remote_http",
            "page_count": int(data.get("page_count", 0)) if isinstance(data, dict) else 0,
        }


def build_document_parser_from_env() -> DocumentParserProtocol:
    """Select active DocumentParserProtocol via `MEOWRAG_PARSER_MODE=hybrid|docling|mineru`."""
    mode = os.environ.get("MEOWRAG_PARSER_MODE", "hybrid").strip().lower()
    mineru_url = os.environ.get("MEOWRAG_MINERU_URL", "").strip()
    if mode == "mineru" or (mode == "auto" and mineru_url):
        if not mineru_url:
            raise ValueError("MEOWRAG_MINERU_URL must be set when MEOWRAG_PARSER_MODE=mineru")
        allow_priv = os.environ.get("MEOWRAG_MINERU_ALLOW_PRIVATE", "false").strip().lower() in {
            "1",
            "true",
            "yes",
        }
        return RemoteMinerUHttpParser(
            mineru_url,
            api_key=os.environ.get("MEOWRAG_MINERU_API_KEY") or None,
            allow_private_endpoint=allow_priv,
        )
    if mode == "docling":
        return DoclingDocumentParser()
    return HybridDocumentParser()
