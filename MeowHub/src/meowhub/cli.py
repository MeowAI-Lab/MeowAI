"""MeowHub CLI: `meowhub serve | serve-proxy | eval | info | mcp`."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys

from meowhub import __version__
from meowhub.config import HubSettings, ProxySettings
from meowhub.evaluation import CrossHarnessBenchmarkRunner
from meowhub.models import HarnessKind, SandboxBackendKind


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="meowhub",
        description="MeowHub Multi-Harness Unified Hosting Gateway CLI (:8040 control + :8041 egress proxy)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    serve_p = sub.add_parser("serve", help="Run MeowHub Control Plane (:8040)")
    serve_p.add_argument("--host", default=None)
    serve_p.add_argument("--port", type=int, default=None)

    proxy_p = sub.add_parser("serve-proxy", help="Run MeowHub Zero-Credential Egress Proxy (:8041)")
    proxy_p.add_argument("--host", default=None)
    proxy_p.add_argument("--port", type=int, default=None)

    eval_p = sub.add_parser("eval", help="Run cross-(Model, Harness) pass^k benchmark gate")
    eval_p.add_argument("--trials", type=int, default=3)

    sub.add_parser("info", help="Print gateway configuration, Managed Hard Locks & sibling URLs")
    sub.add_parser("mcp", help="Run FastMCP 2.x platform control plane over stdio")

    args = parser.parse_args(argv)

    # Dispatch `serve-proxy` BEFORE instantiating control-plane HubSettings() so :8041
    # never requires control-plane admin/SCIM/vault secrets in production!
    if args.command == "serve-proxy":
        import uvicorn
        from meowcore.http_ops import configure_runtime_logging

        from meowhub.proxy import create_egress_proxy_app

        proxy_settings = ProxySettings()
        configure_runtime_logging("MeowHubProxy", stream=sys.stderr)
        uvicorn.run(
            create_egress_proxy_app(settings=proxy_settings),
            host=args.host or proxy_settings.egress_proxy_host,
            port=args.port or proxy_settings.egress_proxy_port,
        )
        return 0

    settings = HubSettings()

    if args.command == "info":
        payload = {
            "service": settings.service_name,
            "version": __version__,
            "mode": "pure_template",
            "control_port": settings.control_port,
            "egress_proxy_port": settings.egress_proxy_port,
            "profile": settings.profile.value,
            "managed_hard_locks": settings.managed_locks.model_dump(),
            "zero_data_retention": settings.zero_data_retention,
            "inference_geo": settings.inference_geo,
            "supported_harnesses": [h.value for h in HarnessKind],
            "supported_sandbox_backends": [s.value for s in SandboxBackendKind],
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    if args.command == "eval":
        report = asyncio.run(CrossHarnessBenchmarkRunner(settings).run_matrix(trials=args.trials))
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report["all_passed"] else 1

    if args.command == "serve":
        import uvicorn
        from meowcore.http_ops import configure_runtime_logging

        from meowhub.api import create_control_app

        configure_runtime_logging("MeowHub", stream=sys.stderr)
        uvicorn.run(
            create_control_app(),
            host=args.host or settings.control_host,
            port=args.port or settings.control_port,
        )
        return 0

    if args.command == "mcp":
        from meowcore.http_ops import configure_runtime_logging

        from meowhub.api import build_mcp_server

        configure_runtime_logging("MeowHub", stream=sys.stderr, force=True)
        build_mcp_server(stdio_mode=True).run()
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
