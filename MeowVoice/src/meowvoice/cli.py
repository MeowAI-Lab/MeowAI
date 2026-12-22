"""MeowVoice CLI: `meowvoice serve | eval | info | mcp`."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys

from meowvoice import __version__
from meowvoice.config import VoiceSettings
from meowvoice.evaluation.runner import VoiceEvalHarness


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="meowvoice",
        description="MeowVoice Enterprise Realtime Full-Duplex Voice & Audio/Video Service CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    serve_p = sub.add_parser("serve", help="Run FastAPI + WebSocket + WebRTC + SIP gateway (:8030)")
    serve_p.add_argument("--host", default=None)
    serve_p.add_argument("--port", type=int, default=None)

    eval_p = sub.add_parser("eval", help="Run Crawl -> Walk -> Run voice eval harness")
    eval_p.add_argument("--runs", type=int, default=3, help="Trials per stage for pass^k")

    sub.add_parser("info", help="Print service configuration, SLA invariants & sibling endpoints")
    sub.add_parser("mcp", help="Run FastMCP 2.x voice control plane server over stdio")

    args = parser.parse_args(argv)
    settings = VoiceSettings()

    if args.command == "info":
        payload = {
            "service": settings.service_name,
            "version": __version__,
            "mode": "pure_template",
            "port": settings.port,
            "profile": settings.profile.value,
            "default_engine_mode": settings.default_engine_mode.value,
            "target_e2e_latency_ms": settings.target_e2e_latency_ms,
            "first_turn_heavy_prefetch": settings.enable_first_turn_heavy_prefetch,
            "llm_max_retries": settings.llm_max_retries,
            "allow_silent_local_to_cloud_stt_fallback": settings.allow_silent_local_to_cloud_stt_fallback,
            "telemetry_privacy_mode": settings.telemetry_privacy_mode,
            "zero_data_retention": settings.zero_data_retention,
            "inference_geo": settings.inference_geo,
            "siblings": {
                "meowwiki": settings.meowwiki_url,
                "meowrag": settings.meowrag_url,
                "meowgate": settings.meowgate_url,
                "meowflow": settings.meowflow_url,
                "meowharness": settings.meowharness_url,
                "meowconsole": settings.meowconsole_url,
            },
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    if args.command == "eval":
        report = asyncio.run(VoiceEvalHarness(settings).run_full_suite(runs_per_case=args.runs))
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report["all_passed"] else 1

    if args.command == "serve":
        import uvicorn
        from meowcore.http_ops import configure_runtime_logging

        from meowvoice.api.app import create_app

        configure_runtime_logging("MeowVoice", stream=sys.stderr)
        app = create_app()
        uvicorn.run(
            app,
            host=args.host or settings.host,
            port=args.port or settings.port,
        )
        return 0

    if args.command == "mcp":
        from meowcore.http_ops import configure_runtime_logging

        from meowvoice.api.mcp_server import build_mcp_server

        configure_runtime_logging("MeowVoice", stream=sys.stderr, force=True)
        server = build_mcp_server(stdio_mode=True)
        server.run()
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
