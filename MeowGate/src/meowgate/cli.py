"""MeowGate CLI: info, pipeline, route, extract, guard, judge, decide, batch, serve & mcp-stdio."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from meowgate.domain.models import FailMode, Principal, RiskTier
from meowgate.surfaces import build_default_sidecar, create_app, create_stateless_mcp_server


def _read_text_or_file(val: str) -> str:
    if val.startswith("@"):
        return Path(val[1:]).read_text(encoding="utf-8")
    return val


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="meowgate", description="MeowGate System-1 Decision & Batch Service CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("info", help="Show MeowGate architecture and surfaces.")

    p_pipe = sub.add_parser("pipeline", help="Run end-to-end System-1 pipeline (guard -> route -> extract/decide -> judge).")
    p_pipe.add_argument("text", help="Input query text (prefix @path to read from file).")
    p_pipe.add_argument("--document", default=None, help="Optional document text (or @path) for 0-LLM compliance.")
    p_pipe.add_argument("--options", default=None, help="Optional comma-separated labels for System-1 decision.")
    p_pipe.add_argument("--rubric", default=None, help="Optional rubric for calibrated cheap judge.")
    p_pipe.add_argument("--tenant-id", default="tenant_default")

    p_route = sub.add_parser("route", help="Route a single query through the 7-stage Pre-Router.")
    p_route.add_argument("text", help="Input ticket or query text.")
    p_route.add_argument("--tenant-id", default="tenant_default")

    p_ext = sub.add_parser("extract", help="Run 0-LLM invoice/contract extraction & compliance evaluation.")
    p_ext.add_argument("document", help="Document text (prefix @path to read from file).")
    p_ext.add_argument("--tenant-id", default="tenant_default")

    p_guard = sub.add_parser("guard", help="Run ingress guardrail or blind action gatekeeper.")
    g_sub = p_guard.add_subparsers(dest="guard_cmd", required=True)
    p_gi = g_sub.add_parser("ingress", help="Inspect untrusted text ingress.")
    p_gi.add_argument("text")
    p_gi.add_argument("--tenant-id", default="tenant_default")
    p_ga = g_sub.add_parser("action", help="Blind-to-tool-output review of a proposed action.")
    p_ga.add_argument("--intent", required=True)
    p_ga.add_argument("--action", required=True)
    p_ga.add_argument("--args", default="{}")
    p_ga.add_argument("--risk-tier", choices=["low", "medium", "high"], default="medium")
    p_ga.add_argument("--tenant-id", default="tenant_default")

    p_judge = sub.add_parser("judge", help="Evaluate candidate output via Calibrated Cheap Judge.")
    p_judge.add_argument("--rubric", required=True)
    p_judge.add_argument("--candidate", required=True)
    p_judge.add_argument("--reference", default=None)
    p_judge.add_argument("--stop-gate", action="store_true")
    p_judge.add_argument("--tenant-id", default="tenant_default")

    p_dec = sub.add_parser("decide", help="Single-pass First-Token logprobs Verbalizer decision.")
    p_dec.add_argument("text")
    p_dec.add_argument("--options", required=True, help="Comma-separated option labels.")
    p_dec.add_argument("--rubric", default="Classify strictly into one option letter.")
    p_dec.add_argument("--tenant-id", default="tenant_default")

    p_batch = sub.add_parser("batch", help="Batch cost advisor & offline batch utilities.")
    b_sub = p_batch.add_subparsers(dest="batch_cmd", required=True)
    p_adv = b_sub.add_parser("advise", help="Compare 50%-discount Offline Batch vs Prompt-Cached Online cost.")
    p_adv.add_argument("--items", type=int, required=True)
    p_adv.add_argument("--shared-prefix-tokens", type=int, default=2000)
    p_adv.add_argument("--dynamic-tokens", type=int, default=400)
    p_adv.add_argument("--output-tokens", type=int, default=200)
    p_adv.add_argument("--sla-hours", type=float, default=24.0)

    p_serve = sub.add_parser("serve", help="Start REST + SSE/JSONL + A2A + Stateless MCP server.")
    p_serve.add_argument("--host", default=None)
    p_serve.add_argument("--port", type=int, default=None)
    p_serve.add_argument("--sqlite-path", default=None, help="Disk SQLite WAL persistence path")

    p_mcp = sub.add_parser("mcp-stdio", help="Run Stateless MCP server over stdio (zero stdout log pollution).")
    p_mcp.add_argument("--sqlite-path", default=None)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)

    if args.cmd == "info":
        sc_info = build_default_sidecar()
        print(
            json.dumps(
                {
                    "name": "MeowGate",
                    "version": "0.1.0",
                    "mode": "pure_template",
                    "architecture": "Loop-Free System-1 Decision, Extraction & 50% Batch Engine + Pre-Router / Gatekeeper / Cheap Judge Sidecar",
                    "surfaces": ["Python Sidecar SDK", "REST+SSE/JSONL", "Stateless MCP (2026-07-28 HTTP & Stdio)", "A2A v1.0", "CLI"],
                    "release_bundle": sc_info.release_bundle().model_dump(mode="json"),
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0

    if args.cmd == "pipeline":
        sc = build_default_sidecar()
        principal = Principal(tenant_id=args.tenant_id, user_id="cli_user", roles=("engineer",), scopes=("read", "write"))
        opts = [x.strip() for x in args.options.split(",") if x.strip()] if args.options else None
        out, tp = asyncio.run(
            sc.run_pipeline(
                text=_read_text_or_file(args.text),
                principal=principal,
                document_text=_read_text_or_file(args.document) if args.document else None,
                decision_options=opts,
                rubric=args.rubric,
            )
        )
        sc.telemetry.flush()
        print(json.dumps({"traceparent": tp, **out}, ensure_ascii=False, indent=2))
        return 0 if out.get("status") == "completed" else 1

    if args.cmd == "route":
        sc = build_default_sidecar()
        principal = Principal(tenant_id=args.tenant_id, user_id="cli_user", roles=("engineer",), scopes=("read", "write"))
        dec, tp = asyncio.run(sc.pre_route(text=_read_text_or_file(args.text), principal=principal))
        sc.telemetry.flush()
        print(json.dumps({"traceparent": tp, "decision": dec.model_dump(mode="json")}, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "extract":
        sc = build_default_sidecar()
        principal = Principal(tenant_id=args.tenant_id, user_id="cli_user", roles=("engineer",), scopes=("read", "write"))
        out, tp = asyncio.run(
            sc.extract_and_check_compliance(document_text=_read_text_or_file(args.document), principal=principal)
        )
        sc.telemetry.flush()
        print(json.dumps({"traceparent": tp, **out}, ensure_ascii=False, indent=2))
        return 0 if out.get("verdict") != "reject" else 1

    if args.cmd == "guard":
        sc = build_default_sidecar()
        principal = Principal(tenant_id=args.tenant_id, user_id="cli_user", roles=("engineer",), scopes=("read", "write"))
        if args.guard_cmd == "ingress":
            gv, tp = asyncio.run(sc.guard_ingress(text=_read_text_or_file(args.text), principal=principal, fail_mode=FailMode.CLOSED))
        else:
            parsed_args = json.loads(args.args)
            gv, tp = asyncio.run(
                sc.guard_action_blind(
                    trusted_user_intent=args.intent,
                    proposed_action=args.action,
                    proposed_args=parsed_args if isinstance(parsed_args, dict) else {},
                    principal=principal,
                    risk_tier=RiskTier(args.risk_tier),
                    fail_mode=FailMode.CLOSED,
                )
            )
        sc.telemetry.flush()
        print(json.dumps({"traceparent": tp, "verdict": gv.model_dump(mode="json")}, ensure_ascii=False, indent=2))
        return 0 if gv.action == "allow" else 1

    if args.cmd == "judge":
        sc = build_default_sidecar()
        principal = Principal(tenant_id=args.tenant_id, user_id="cli_user", roles=("engineer",), scopes=("read", "write"))
        jv, tp = asyncio.run(
            sc.judge_output(
                rubric=args.rubric,
                candidate_output=_read_text_or_file(args.candidate),
                principal=principal,
                expected_reference=args.reference,
                stop_gate=bool(args.stop_gate),
            )
        )
        sc.telemetry.flush()
        print(json.dumps({"traceparent": tp, "verdict": jv.model_dump(mode="json")}, ensure_ascii=False, indent=2))
        return 0 if jv.passed else 1

    if args.cmd == "decide":
        sc = build_default_sidecar()
        principal = Principal(tenant_id=args.tenant_id, user_id="cli_user", roles=("engineer",), scopes=("read", "write"))
        opts = [x.strip() for x in args.options.split(",") if x.strip()]
        dv, tp = asyncio.run(
            sc.decide_system1(
                text=_read_text_or_file(args.text),
                options=opts,
                principal=principal,
                system_rubric=args.rubric,
            )
        )
        sc.telemetry.flush()
        print(json.dumps({"traceparent": tp, "verdict": dv.model_dump(mode="json")}, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "batch" and args.batch_cmd == "advise":
        rec = build_default_sidecar().advise_batch_vs_cached(
            item_count=args.items,
            shared_prefix_tokens=args.shared_prefix_tokens,
            per_item_dynamic_tokens=args.dynamic_tokens,
            per_item_output_tokens=args.output_tokens,
            sla_hours=args.sla_hours,
        )
        print(
            json.dumps(
                {
                    "recommended_track": rec.recommended_track,
                    "online_cached_usd": str(rec.online_cached_usd),
                    "offline_batch_usd": str(rec.offline_batch_usd),
                    "reason": rec.reason,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0

    if args.cmd == "serve":
        import uvicorn
        from meowcore.config_base import assert_single_worker_for_sqlite
        from meowcore.http_ops import configure_runtime_logging

        from meowgate.config import GateSettings

        configure_runtime_logging("MeowGate", stream=sys.stderr)
        settings = GateSettings()
        db_path = args.sqlite_path or settings.sqlite_path or ".meowgate_state.db"
        # MeowGate uses local SQLite WAL — always pass database_url=None so multi-worker guard stays active!
        assert_single_worker_for_sqlite(database_url=None, sqlite_path=db_path)
        uvicorn.run(
            create_app(
                build_default_sidecar(sqlite_path=db_path),
                auth_hmac_secret=settings.hmac_secret,
                admin_bearer_token=settings.admin_token,
                environment=settings.environment,
            ),
            host=args.host or settings.host,
            port=args.port or settings.port,
        )
        return 0

    if args.cmd == "mcp-stdio":
        from meowcore.config_base import assert_single_worker_for_sqlite
        from meowcore.http_ops import configure_runtime_logging

        from meowgate.config import GateSettings

        # CRITICAL INVARIANT: zero stdout pollution in stdio mode!
        configure_runtime_logging("MeowGate", stream=sys.stderr, force=True)
        print("Starting MeowGate Stateless MCP stdio server...", file=sys.stderr)
        settings = GateSettings()
        db_path = args.sqlite_path or settings.sqlite_path or ".meowgate_state.db"
        assert_single_worker_for_sqlite(database_url=None, sqlite_path=db_path)
        mcp = create_stateless_mcp_server(build_default_sidecar(sqlite_path=db_path), allow_stdio_default=True)
        mcp.run(transport="stdio")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
