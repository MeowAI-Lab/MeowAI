"""MeowHarness CLI: info, headless `-p`, unified HTTP server & pure-stderr MCP Stdio."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections.abc import Sequence

from meowharness import __version__
from meowharness.domain import PermissionMode, Principal
from meowharness.surfaces import MeowHarnessService


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="meowharness", description="MeowHarness: Pure Harness Service Template")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("info", help="Print MeowHarness architecture summary")

    run_p = sub.add_parser("run", help="Headless single-shot CLI (-p, never reads stdin)")
    run_p.add_argument("-p", "--prompt", required=True)
    run_p.add_argument("--output-format", choices=["json", "text"], default="json")
    run_p.add_argument("--permission-mode", choices=[m.value for m in PermissionMode], default="dontAsk")

    serve_p = sub.add_parser("serve", help="Start unified REST+SSE/AG-UI + ACP + FastMCP HTTP server (:8090)")
    serve_p.add_argument("host", nargs="?", default="127.0.0.1")
    serve_p.add_argument("port", nargs="?", type=int, default=8090)

    sub.add_parser("mcp-stdio", help="Start FastMCP over Stdio (all logs strictly on stderr)")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "info":
        payload = {
            "name": "MeowHarness",
            "version": __version__,
            "mode": "pure_template",
            "architecture": "0-Graph-Framework Minimal While Loop + 8 Heavy Outer Vehicles",
            "surfaces": ["CLI/Headless -p", "REST+SSE/AG-UI", "ACP", "FastMCP HTTP/Stdio", "Optional Daemon"],
        }
        sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
        return 0

    if args.command == "run":
        svc = MeowHarnessService()
        principal = Principal(tenant_id="tenant_default", user_id="headless_ci", roles=("engineer",), scopes=("read",))
        rv = svc.start_run(
            principal=principal,
            prompt=str(args.prompt),
            mode=PermissionMode(str(args.permission_mode)),
        )
        if args.output_format == "json":
            sys.stdout.write(json.dumps(rv.model_dump(mode="json"), ensure_ascii=False, indent=2) + "\n")
        else:
            sys.stdout.write(rv.answer + "\n")
        return 0

    if args.command == "serve":
        import uvicorn

        from meowharness.surfaces import create_app

        uvicorn.run(create_app(MeowHarnessService()), host=str(args.host), port=int(args.port))
        return 0

    if args.command == "mcp-stdio":
        logging.basicConfig(stream=sys.stderr, level=logging.INFO)
        from meowharness.surfaces import build_mcp_server

        build_mcp_server(MeowHarnessService()).run(transport="stdio")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
