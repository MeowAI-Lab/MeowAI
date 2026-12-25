"""MeowHarness CLI: info, run (-p), chat (REPL), verify, policy-check, skills, repomap, scaffold, garden, sessions, serve & mcp-stdio."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from meowharness import __version__
from meowharness.domain import PermissionMode, PermissionTier, Principal
from meowharness.surfaces import MeowHarnessService
from meowharness.vehicles.extensibility.scaffolding import FeatureItem, LongHorizonScaffolder


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="meowharness", description="MeowHarness: Pure Harness Service Template")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("info", help="Print MeowHarness architecture summary")

    run_p = sub.add_parser("run", help="Headless single-shot CLI (-p, never reads stdin)")
    run_p.add_argument("-p", "--prompt", required=True)
    run_p.add_argument("--output-format", choices=["json", "text"], default="json")
    run_p.add_argument("--permission-mode", choices=[m.value for m in PermissionMode], default="dontAsk")
    run_p.add_argument("--config-dir", default=None, help="Isolated config/state directory for Headless CI")
    run_p.add_argument("--workspace", default=None, help="Mount workspace root for native ACI tools & Stop Verifier")
    run_p.add_argument("--skills-dir", default=None, help="Optional SKILL.md directory")
    run_p.add_argument("--session-id", default=None)
    run_p.add_argument("--max-steps", type=int, default=6)
    run_p.add_argument("--json-sentinel", action="store_true", help="Wrap JSON output in CI sentinel markers")

    chat_p = sub.add_parser("chat", help="Interactive terminal REPL (/plan, /act, /verify, /skills, /rewind, /fork, /exit)")
    chat_p.add_argument("--workspace", default=None)
    chat_p.add_argument("--skills-dir", default=None)
    chat_p.add_argument("--sqlite-path", default=None)
    chat_p.add_argument("--permission-mode", choices=["plan", "default", "acceptEdits"], default="plan")

    ver_p = sub.add_parser("verify", help="Run MultiStageStopVerifier atomically against workspace")
    ver_p.add_argument("--workspace", default=".")

    pol_p = sub.add_parser("policy-check", help="Dry-run GovernancePolicyEngine & ShellAstGuard check")
    pol_p.add_argument("--tool", required=True)
    pol_p.add_argument("--args", default="{}")
    pol_p.add_argument("--mode", choices=[m.value for m in PermissionMode], default="plan")
    pol_p.add_argument("--tier", choices=[t.value for t in PermissionTier], default=PermissionTier.L0_READ.value)
    pol_p.add_argument("--mutates", action="store_true")

    sk_p = sub.add_parser("skills", help="List or activate SKILL.md Level-1/Level-2 packages")
    sk_sub = sk_p.add_subparsers(dest="skills_cmd", required=True)
    sk_ls = sk_sub.add_parser("list", help="List discovered Level-1 SKILL.md entries")
    sk_ls.add_argument("--skills-dir", default=None)
    sk_ls.add_argument("--workspace", default=None)
    sk_act = sk_sub.add_parser("activate", help="Activate Level-2 instructions of a skill")
    sk_act.add_argument("name")
    sk_act.add_argument("--skills-dir", default=None)
    sk_act.add_argument("--workspace", default=None)

    rm_p = sub.add_parser("repomap", help="Build AST PageRank repository map snapshot")
    rm_p.add_argument("--workspace", default=".")
    rm_p.add_argument("--max-tokens", type=int, default=1024)

    sc_p = sub.add_parser("scaffold", help="Long-horizon Initializer (init.sh / features.json / progress.txt) & boot smoke")
    sc_sub = sc_p.add_subparsers(dest="scaffold_cmd", required=True)
    sc_init = sc_sub.add_parser("init", help="Create init.sh, features.json & progress.txt")
    sc_init.add_argument("--workspace", required=True)
    sc_init.add_argument("--features", default="F1:Core,F2:Verify", help="Comma-separated id:title pairs")
    sc_init.add_argument("--smoke-cmd", default="echo smoke-ok")
    sc_sm = sc_sub.add_parser("smoke", help="Run 5-15s startup boot smoke script")
    sc_sm.add_argument("--workspace", required=True)

    gd_p = sub.add_parser("garden", help="Run entropy doc-gardening audit (AGENTS.md <= 100L, GOALS.md, PROMPTS.md)")
    gd_p.add_argument("--workspace", default=".")

    sess_p = sub.add_parser("sessions", help="List tenant-scoped persisted harness sessions")
    sess_p.add_argument("--sqlite-path", default=None)

    serve_p = sub.add_parser("serve", help="Start unified REST+SSE/AG-UI + ACP + FastMCP HTTP server (:8090)")
    serve_p.add_argument("--host", dest="opt_host", default=None, help="Bind host (default 127.0.0.1)")
    serve_p.add_argument("--port", dest="opt_port", type=int, default=None, help="Bind port (default 8090)")
    serve_p.add_argument("--sqlite-path", default=None, help="Disk SQLite WAL persistence path")
    serve_p.add_argument("--workspace", default=None, help="Optional workspace root for ACI tools & Verifier")
    serve_p.add_argument("--skills-dir", default=None, help="Optional SKILL.md directory")
    serve_p.add_argument("pos_host", nargs="?", default=None)
    serve_p.add_argument("pos_port", nargs="?", type=int, default=None)

    mcp_p = sub.add_parser("mcp-stdio", help="Start FastMCP over Stdio (all logs strictly on stderr)")
    mcp_p.add_argument("--sqlite-path", default=None)
    mcp_p.add_argument("--workspace", default=None)
    mcp_p.add_argument("--skills-dir", default=None)
    return p


def _run_chat_repl(
    svc: MeowHarnessService,
    *,
    principal: Principal,
    initial_mode: PermissionMode,
    stdin: TextIO,
    stdout: TextIO,
) -> int:
    """Zero-dependency interactive terminal REPL supporting Plan/Act, /verify, /skills, /rewind & /fork."""
    mode = initial_mode
    session_id: str | None = None
    stdout.write(
        "MeowHarness Interactive REPL (commands: /plan, /act, /verify, /skills, /rewind, /fork, /status, /exit)\n"
    )
    stdout.flush()
    for raw_line in stdin:
        line = raw_line.strip()
        if not line:
            continue
        if line in ("/exit", "/quit"):
            stdout.write("Bye.\n")
            return 0
        if line == "/help":
            stdout.write("Commands: /plan, /act, /verify, /skills, /rewind, /fork, /status, /exit\n")
            continue
        if line == "/plan":
            mode = PermissionMode.PLAN
            stdout.write("[mode] switched to PLAN (read-only)\n")
            continue
        if line == "/act":
            mode = PermissionMode.ACCEPT_EDITS
            stdout.write("[mode] switched to ACCEPT_EDITS\n")
            continue
        if line == "/status":
            stdout.write(
                json.dumps(
                    {"session_id": session_id, "mode": mode.value, **svc.list_components()},
                    ensure_ascii=False,
                )
                + "\n"
            )
            continue
        if line == "/verify":
            res = asyncio.run(svc.component_verify(principal=principal, workspace_mutated=True))
            stdout.write(json.dumps(res, ensure_ascii=False) + "\n")
            continue
        if line == "/skills":
            stdout.write(json.dumps(svc.component_list_skills(principal=principal), ensure_ascii=False) + "\n")
            continue
        if line == "/fork":
            if not session_id:
                stdout.write("[fork] no active session yet.\n")
            else:
                forked = svc.fork_session(principal=principal, source_id=session_id)
                session_id = forked.session_id
                stdout.write(f"[fork] switched to forked session {session_id}\n")
            continue
        if line.startswith("/rewind"):
            if not session_id:
                stdout.write("[rewind] no active session yet.\n")
            else:
                parts = line.split(maxsplit=1)
                rw_mode = parts[1].strip() if len(parts) > 1 else "conversation_only"
                if rw_mode not in ("both", "conversation_only", "code_only", "summarize_from_here"):
                    stdout.write(f"[rewind] invalid mode '{rw_mode}'\n")
                else:
                    rw_res = asyncio.run(
                        svc.arewind_session(
                            principal=principal,
                            session_id=session_id,
                            mode=rw_mode,  # type: ignore[arg-type]
                        )
                    )
                    stdout.write(json.dumps(rw_res, ensure_ascii=False) + "\n")
            continue

        rv = svc.start_run(principal=principal, prompt=line, session_id=session_id, mode=mode)
        session_id = rv.session_id
        stdout.write(f"[{rv.status}] {rv.answer}\n")
        stdout.flush()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    import os

    args = build_parser().parse_args(argv)
    if args.command == "info":
        from meowcore.verifier_kit import ReleaseBundle

        bundle = ReleaseBundle(
            service="MeowHarness",
            code_version=__version__,
            model_snapshots={"plan": "plan-reasoner", "act": "act-coder"},
        )
        payload = {
            "name": "MeowHarness",
            "version": __version__,
            "mode": "pure_template",
            "architecture": "0-Graph-Framework Minimal While Loop + 8 Heavy Outer Vehicles",
            "surfaces": ["CLI/Headless -p/REPL", "REST+SSE/AG-UI", "ACP", "FastMCP HTTP/Stdio", "Optional Daemon"],
            "release_bundle": bundle.model_dump(mode="json"),
        }
        sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
        return 0

    if args.command == "run":
        sqlite_override = (
            str(Path(str(args.config_dir)).resolve() / "meowharness_ci.db")
            if args.config_dir
            else None
        )
        if args.config_dir:
            Path(str(args.config_dir)).mkdir(parents=True, exist_ok=True)
        svc = MeowHarnessService(
            sqlite_path=sqlite_override,
            workspace_root=Path(str(args.workspace)).resolve() if args.workspace else None,
            skills_root=Path(str(args.skills_dir)).resolve() if args.skills_dir else None,
        )
        principal = Principal(
            tenant_id="tenant_default",
            user_id="headless_ci",
            roles=("engineer",),
            scopes=("read", "write"),
        )
        try:
            rv = svc.start_run(
                principal=principal,
                prompt=str(args.prompt),
                session_id=args.session_id,
                mode=PermissionMode(str(args.permission_mode)),
                max_steps=int(args.max_steps),
            )
        finally:
            svc.close()
        if args.output_format == "json":
            rendered = json.dumps(rv.model_dump(mode="json"), ensure_ascii=False, indent=2)
            if args.json_sentinel:
                rendered = f"=== BEGIN_JSON ===\n{rendered}\n=== END_JSON ==="
            sys.stdout.write(rendered + "\n")
        else:
            sys.stdout.write(rv.answer + "\n")
        ok_statuses = {"completed", "achieved", "allow"}
        return 0 if str(rv.status).lower() in ok_statuses else 1

    if args.command == "chat":
        svc = MeowHarnessService(
            sqlite_path=args.sqlite_path,
            workspace_root=Path(str(args.workspace)).resolve() if args.workspace else None,
            skills_root=Path(str(args.skills_dir)).resolve() if args.skills_dir else None,
        )
        principal = Principal(
            tenant_id="tenant_default",
            user_id="cli_repl",
            roles=("engineer",),
            scopes=("read", "write"),
        )
        try:
            return _run_chat_repl(
                svc,
                principal=principal,
                initial_mode=PermissionMode(str(args.permission_mode)),
                stdin=sys.stdin,
                stdout=sys.stdout,
            )
        finally:
            svc.close()

    if args.command == "verify":
        svc = MeowHarnessService(workspace_root=Path(str(args.workspace)).resolve())
        principal = Principal(tenant_id="tenant_default", user_id="cli_verify", roles=("engineer",), scopes=("read",))
        try:
            res = asyncio.run(svc.component_verify(principal=principal, workspace_mutated=True))
        finally:
            svc.close()
        sys.stdout.write(json.dumps(res, ensure_ascii=False, indent=2) + "\n")
        return 0 if bool(res.get("passed")) else 1

    if args.command == "policy-check":
        svc = MeowHarnessService()
        principal = Principal(
            tenant_id="tenant_default", user_id="cli_policy", roles=("engineer",), scopes=("read", "write")
        )
        parsed_args = json.loads(str(args.args))
        try:
            res = asyncio.run(
                svc.component_policy_check(
                    principal=principal,
                    tool_name=str(args.tool),
                    arguments=parsed_args if isinstance(parsed_args, dict) else {},
                    mode=PermissionMode(str(args.mode)),
                    permission_tier=PermissionTier(str(args.tier)),
                    mutates_workspace=bool(args.mutates),
                )
            )
        finally:
            svc.close()
        sys.stdout.write(json.dumps(res, ensure_ascii=False, indent=2) + "\n")
        return 0 if res.get("action") == "allow" else 1

    if args.command == "skills":
        ws = Path(str(args.workspace)).resolve() if args.workspace else None
        sk = Path(str(args.skills_dir)).resolve() if args.skills_dir else None
        svc = MeowHarnessService(workspace_root=ws, skills_root=sk)
        principal = Principal(tenant_id="tenant_default", user_id="cli_skills", roles=("engineer",), scopes=("read",))
        try:
            if args.skills_cmd == "list":
                out = svc.component_list_skills(principal=principal)
            else:
                out = svc.component_activate_skill(principal=principal, name=str(args.name))
        finally:
            svc.close()
        sys.stdout.write(json.dumps(out, ensure_ascii=False, indent=2) + "\n")
        return 0

    if args.command == "repomap":
        svc = MeowHarnessService(workspace_root=Path(str(args.workspace)).resolve())
        principal = Principal(tenant_id="tenant_default", user_id="cli_repomap", roles=("engineer",), scopes=("read",))
        try:
            out = asyncio.run(svc.component_repo_map(principal=principal, max_map_tokens=int(args.max_tokens)))
        finally:
            svc.close()
        sys.stdout.write(json.dumps(out, ensure_ascii=False, indent=2) + "\n")
        return 0

    if args.command == "scaffold":
        scaff = LongHorizonScaffolder(Path(str(args.workspace)).resolve())
        if args.scaffold_cmd == "init":
            feats: list[FeatureItem] = []
            for raw_item in str(args.features).split(","):
                item = raw_item.strip()
                if not item:
                    continue
                if ":" in item:
                    fid, ftitle = item.split(":", 1)
                else:
                    fid, ftitle = item, item
                feats.append(FeatureItem(feature_id=fid.strip(), title=ftitle.strip()))
            created = scaff.initialize(features=feats, smoke_command=str(args.smoke_cmd))
            sys.stdout.write(
                json.dumps({k: str(v) for k, v in created.items()}, ensure_ascii=False, indent=2) + "\n"
            )
            return 0
        ok_sm, out_sm = scaff.run_boot_smoke()
        sys.stdout.write(json.dumps({"ok": ok_sm, "output": out_sm}, ensure_ascii=False, indent=2) + "\n")
        return 0 if ok_sm else 1

    if args.command == "garden":
        svc = MeowHarnessService(workspace_root=Path(str(args.workspace)).resolve())
        principal = Principal(tenant_id="tenant_default", user_id="cli_garden", roles=("engineer",), scopes=("read",))
        try:
            out = svc.component_doc_gardening(principal=principal)
        finally:
            svc.close()
        sys.stdout.write(json.dumps(out, ensure_ascii=False, indent=2) + "\n")
        return 0 if bool(out.get("healthy")) else 1

    if args.command == "sessions":
        svc = MeowHarnessService(sqlite_path=args.sqlite_path)
        principal = Principal(tenant_id="tenant_default", user_id="cli_sess", roles=("engineer",), scopes=("read",))
        try:
            rows = [s.model_dump(mode="json") for s in svc.list_sessions(principal=principal)]
        finally:
            svc.close()
        sys.stdout.write(json.dumps(rows, ensure_ascii=False, indent=2) + "\n")
        return 0

    if args.command == "serve":
        import uvicorn
        from meowcore.config_base import assert_single_worker_for_sqlite
        from meowcore.http_ops import configure_runtime_logging

        from meowharness.config import HarnessSettings
        from meowharness.surfaces import create_app

        settings = HarnessSettings()
        configure_runtime_logging("MeowHarness", level=logging.INFO, stream=sys.stderr)
        host = str(args.opt_host or args.pos_host or settings.host or "127.0.0.1")
        port = int(args.opt_port if args.opt_port is not None else (args.pos_port if args.pos_port is not None else settings.port))
        db_path = args.sqlite_path or settings.sqlite_path or os.environ.get("MEOWHARNESS_SQLITE_PATH") or ".meowharness_state.db"
        assert_single_worker_for_sqlite(database_url=None, sqlite_path=db_path)
        svc = MeowHarnessService(
            sqlite_path=db_path,
            settings=settings,
            workspace_root=Path(str(args.workspace)).resolve() if args.workspace else None,
            skills_root=Path(str(args.skills_dir)).resolve() if args.skills_dir else None,
        )
        uvicorn.run(create_app(svc, settings=settings), host=host, port=port)
        return 0

    if args.command == "mcp-stdio":
        from meowcore.config_base import assert_single_worker_for_sqlite
        from meowcore.http_ops import configure_runtime_logging

        from meowharness.config import HarnessSettings
        from meowharness.surfaces import build_mcp_server

        settings = HarnessSettings()
        configure_runtime_logging("MeowHarness", level=logging.INFO, stream=sys.stderr, force=True)
        db_path = args.sqlite_path or settings.sqlite_path or os.environ.get("MEOWHARNESS_SQLITE_PATH") or ".meowharness_state.db"
        assert_single_worker_for_sqlite(database_url=None, sqlite_path=db_path)
        svc = MeowHarnessService(
            sqlite_path=db_path,
            settings=settings,
            workspace_root=Path(str(args.workspace)).resolve() if args.workspace else None,
            skills_root=Path(str(args.skills_dir)).resolve() if args.skills_dir else None,
        )
        build_mcp_server(svc, stdio_mode=True).run(transport="stdio")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
