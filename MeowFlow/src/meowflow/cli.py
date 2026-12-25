"""MeowFlow CLI: info, run, workflows, resume, sessions, component, serve & mcp-stdio."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from collections.abc import Sequence
from pathlib import Path

from meowflow import __version__
from meowflow.domain.models import PermissionTier, Principal


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="meowflow",
        description="MeowFlow: Enterprise Orchestration + Pluggable Harness Service Template",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("info", help="Print MeowFlow architecture info")

    run_p = sub.add_parser("run", help="Execute a single governed workflow run (headless CI friendly)")
    run_p.add_argument("-p", "--query", required=True, help="Workflow input query")
    run_p.add_argument("--workflow", default="default", help="Registered workflow name (default: default)")
    run_p.add_argument("--session-id", default=None)
    run_p.add_argument("--output-format", choices=["json", "text"], default="json")
    run_p.add_argument("--json-sentinel", action="store_true", help="Wrap JSON output in CI sentinel markers")
    run_p.add_argument("--sqlite-path", default=None)
    run_p.add_argument("--tenant-id", default="tenant_default")

    sub.add_parser("workflows", help="List registered workflows and active 7-slot CapabilityBus")

    res_p = sub.add_parser("resume", help="Resume an interrupted workflow run")
    res_p.add_argument("run_id")
    res_p.add_argument("--ticket-id", required=True)
    res_p.add_argument("--decision", choices=["approve", "approved", "reject", "rejected", "respond"], required=True)
    res_p.add_argument("--reason", default="")
    res_p.add_argument("--response-text", default=None)
    res_p.add_argument("--sqlite-path", default=None)
    res_p.add_argument("--tenant-id", default="tenant_default")

    sess_p = sub.add_parser("sessions", help="List tenant-scoped persisted workflow sessions")
    sess_p.add_argument("--sqlite-path", default=None)
    sess_p.add_argument("--tenant-id", default="tenant_default")

    comp_p = sub.add_parser("component", help="Invoke an individual CapabilityBus component atomically")
    c_sub = comp_p.add_subparsers(dest="component_cmd", required=True)

    c_guard = c_sub.add_parser("guard", help="Slot 3: PII/injection guardrail check")
    c_guard.add_argument("text")

    c_pol = c_sub.add_parser("policy-check", help="Slot 6: dry-run tool/shell policy evaluation")
    c_pol.add_argument("--tool", required=True)
    c_pol.add_argument("--args", default="{}")
    c_pol.add_argument("--tier", choices=[t.value for t in PermissionTier], default=PermissionTier.L0_READ.value)

    c_route = c_sub.add_parser("route", help="Slot 5: 7-tier model router preview")
    c_route.add_argument("query")

    c_bud = c_sub.add_parser("budget-estimate", help="Slot 2: exact Fraction USD worst-case cost")
    c_bud.add_argument("--model", default="frontier-default")
    c_bud.add_argument("--input-tokens", type=int, default=1000)
    c_bud.add_argument("--output-tokens", type=int, default=500)
    c_bud.add_argument("--batch", action="store_true")

    c_ver = c_sub.add_parser("verify", help="Slot 7: structured JSON/schema verifier")
    c_ver.add_argument("payload", help="JSON payload string (prefix @path to read file)")
    c_ver.add_argument("--required-fields", default="", help="Comma-separated required field names")

    c_cmp = c_sub.add_parser("compact", help="Slot 4: context compaction & token estimator")
    c_cmp.add_argument("messages_json", help="JSON array of {role, content} messages")
    c_cmp.add_argument("--force-summarize", action="store_true")

    serve_p = sub.add_parser("serve", help="Start unified REST+SSE/AG-UI + FastMCP HTTP server")
    serve_p.add_argument("pos_host", nargs="?", default=None)
    serve_p.add_argument("pos_port", nargs="?", type=int, default=None)
    serve_p.add_argument("--host", default=None)
    serve_p.add_argument("--port", type=int, default=None)
    serve_p.add_argument(
        "--sqlite-path",
        default=None,
        help="Disk SQLite WAL persistence path (default: $MEOWFLOW_SQLITE_PATH or .meowflow_state.db)",
    )

    mcp_p = sub.add_parser("mcp-stdio", help="Start FastMCP over Stdio (all logs strictly on stderr)")
    mcp_p.add_argument("--sqlite-path", default=None)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "info":
        from meowflow.transports.service import MeowFlowService

        svc_info = MeowFlowService()
        summary = {
            "name": "MeowFlow",
            "version": __version__,
            "mode": "pure_template",
            "layers": {
                "outer": "Deterministic State Graph + 3-Tier Durable Runtime (SQLite+Journal / DBOS-PG / Temporal)",
                "middle": "7-Slot Strict Onion CapabilityBus (OTel -> Budget -> PII/Security -> Compaction -> Router/Resilience -> OPA/Policy/HITL -> Verifier)",
                "bottom": "Optional Unified Workspace / 5-Tier Zero-Secret Sandbox",
            },
            "capability_slots": list(svc_info.capability_bus.capability_ids),
            "release_bundle": svc_info.release_bundle().model_dump(mode="json"),
        }
        sys.stdout.write(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
        return 0

    if args.command == "workflows":
        from meowflow.transports.service import MeowFlowService

        sys.stdout.write(json.dumps(MeowFlowService().list_capabilities(), ensure_ascii=False, indent=2) + "\n")
        return 0

    if args.command == "run":
        from meowflow.transports.service import MeowFlowService

        svc = MeowFlowService(sqlite_path=args.sqlite_path)
        principal = Principal(
            tenant_id=args.tenant_id,
            user_id="cli_user",
            roles=("engineer",),
            scopes=("read", "write"),
        )
        try:
            rec = asyncio.run(
                svc.astart_run(
                    principal=principal,
                    query=str(args.query),
                    session_id=args.session_id,
                    workflow_name=str(args.workflow),
                )
            )
        finally:
            svc.close()
        if args.output_format == "json":
            rendered = json.dumps(rec.model_dump(mode="json"), ensure_ascii=False, indent=2)
            if args.json_sentinel:
                rendered = f"=== BEGIN_JSON ===\n{rendered}\n=== END_JSON ==="
            sys.stdout.write(rendered + "\n")
        else:
            sys.stdout.write((rec.answer or rec.status) + "\n")
        return 0 if rec.status == "completed" else 1

    if args.command == "resume":
        from meowflow.transports.service import MeowFlowService

        svc = MeowFlowService(sqlite_path=args.sqlite_path)
        principal = Principal(
            tenant_id=args.tenant_id,
            user_id="cli_user",
            roles=("engineer",),
            scopes=("read", "write"),
        )
        try:
            rec = asyncio.run(
                svc.aresume_run(
                    principal=principal,
                    run_id=str(args.run_id),
                    ticket_id=str(args.ticket_id),
                    decision=args.decision,
                    reason=str(args.reason),
                    response_text=args.response_text,
                )
            )
        finally:
            svc.close()
        sys.stdout.write(json.dumps(rec.model_dump(mode="json"), ensure_ascii=False, indent=2) + "\n")
        return 0 if rec.status == "completed" else 1

    if args.command == "sessions":
        from meowflow.transports.service import MeowFlowService

        svc = MeowFlowService(sqlite_path=args.sqlite_path)
        principal = Principal(tenant_id=args.tenant_id, user_id="cli_user", roles=("engineer",), scopes=("read",))
        try:
            rows = [s.model_dump(mode="json") for s in svc.list_sessions(principal=principal)]
        finally:
            svc.close()
        sys.stdout.write(json.dumps(rows, ensure_ascii=False, indent=2) + "\n")
        return 0

    if args.command == "component":
        from meowflow.transports.service import MeowFlowService

        svc = MeowFlowService()
        principal = Principal(tenant_id="tenant_default", user_id="cli_user", roles=("engineer",), scopes=("read", "write"))
        if args.component_cmd == "guard":
            out = svc.component_guard(principal=principal, text=str(args.text))
            sys.stdout.write(json.dumps(out, ensure_ascii=False, indent=2) + "\n")
            return 0 if out["allowed"] else 1
        if args.component_cmd == "policy-check":
            parsed = json.loads(str(args.args))
            out = svc.component_policy_check(
                principal=principal,
                tool_name=str(args.tool),
                arguments=parsed if isinstance(parsed, dict) else {},
                permission_tier=PermissionTier(str(args.tier)),
            )
            sys.stdout.write(json.dumps(out, ensure_ascii=False, indent=2) + "\n")
            return 0 if out["action"] == "allow" else 1
        if args.component_cmd == "route":
            out = svc.component_route(principal=principal, query=str(args.query))
            sys.stdout.write(json.dumps(out, ensure_ascii=False, indent=2) + "\n")
            return 0
        if args.component_cmd == "budget-estimate":
            out = svc.component_budget_estimate(
                principal=principal,
                model=str(args.model),
                estimated_input_tokens=int(args.input_tokens),
                max_output_tokens=int(args.output_tokens),
                is_batch=bool(args.batch),
            )
            sys.stdout.write(json.dumps(out, ensure_ascii=False, indent=2) + "\n")
            return 0 if out["within_run_cap"] else 1
        if args.component_cmd == "verify":
            raw_p = str(args.payload)
            text_p = Path(raw_p[1:]).read_text(encoding="utf-8") if raw_p.startswith("@") else raw_p
            req_fields = [x.strip() for x in str(args.required_fields).split(",") if x.strip()]
            out = svc.component_verify(principal=principal, payload=text_p, required_fields=req_fields or None)
            sys.stdout.write(json.dumps(out, ensure_ascii=False, indent=2) + "\n")
            return 0 if out["passed"] else 1
        if args.component_cmd == "compact":
            raw_msgs = json.loads(str(args.messages_json))
            out = svc.component_compact(
                principal=principal,
                messages=raw_msgs if isinstance(raw_msgs, list) else [],
                force_summarize=bool(args.force_summarize),
            )
            sys.stdout.write(json.dumps(out, ensure_ascii=False, indent=2) + "\n")
            return 0

    if args.command == "serve":
        import uvicorn
        from meowcore.config_base import assert_single_worker_for_sqlite
        from meowcore.http_ops import configure_runtime_logging

        from meowflow.config import FlowSettings
        from meowflow.transports import MeowFlowService, create_app

        configure_runtime_logging("MeowFlow", level=logging.INFO, stream=sys.stderr)
        settings = FlowSettings()
        host = str(args.host or args.pos_host or settings.host)
        port = int(args.port if args.port is not None else (args.pos_port if args.pos_port is not None else settings.port))
        db_path = args.sqlite_path or settings.sqlite_path or ".meowflow_state.db"
        assert_single_worker_for_sqlite(database_url=None, sqlite_path=db_path)
        svc = MeowFlowService(
            sqlite_path=db_path,
            environment=settings.environment,
            hmac_secret=settings.hmac_secret,
        )
        app = create_app(svc, environment=settings.environment)
        uvicorn.run(app, host=host, port=port)
        return 0

    if args.command == "mcp-stdio":
        from meowcore.config_base import assert_single_worker_for_sqlite
        from meowcore.http_ops import configure_runtime_logging

        # Stdio zero-stdout-pollution invariant: route all logging strictly to stderr!
        configure_runtime_logging("MeowFlow", level=logging.INFO, stream=sys.stderr, force=True)
        from meowflow.config import FlowSettings
        from meowflow.transports import MeowFlowService, build_mcp_server

        settings = FlowSettings()
        db_path = args.sqlite_path or settings.sqlite_path or ".meowflow_state.db"
        assert_single_worker_for_sqlite(database_url=None, sqlite_path=db_path)
        mcp = build_mcp_server(
            MeowFlowService(
                sqlite_path=db_path,
                environment=settings.environment,
                hmac_secret=settings.hmac_secret,
            ),
            allow_stdio_default=True,
        )
        mcp.run(transport="stdio")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
