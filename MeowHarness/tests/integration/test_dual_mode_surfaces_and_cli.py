"""Dual-mode (End-to-End + Atomic Vehicle) contract tests across MeowHarness SDK, REST, MCP & CLI."""

from __future__ import annotations

import io
import json
from pathlib import Path

import httpx
import pytest
from meowcore.http_ops import MCP_PRINCIPAL_CTX
from meowcore.verifier_kit import extract_sentinel_json

import meowharness
from meowharness import (
    ContextCompactionEngine,
    FourModeRewindController,
    GovernancePolicyEngine,
    HarborIsolatedVerifier,
    InProcessPTCSandbox,
    LiveTurnControl,
    MeowHarnessService,
    MultiStageStopVerifier,
    PermissionMode,
    PermissionTier,
    Principal,
    PureHarnessLoop,
    RepoMapBuilder,
    SkillCatalog,
    SubagentRunner,
    build_builtin_aci_tools,
    build_mcp_server,
    create_app,
)
from meowharness.cli import main as cli_main

_HARNESS_REPO_ROOT = Path(__file__).resolve().parents[2]


def _principal() -> Principal:
    return Principal(tenant_id="tenant_default", user_id="u_h", roles=("engineer",), scopes=("read", "write"))


def _make_sample_workspace(tmp_path: Path) -> Path:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "app.py").write_text("def greet(name: str) -> str:\n    return f'hi {name}'\n", encoding="utf-8")
    sk_dir = ws / "skills" / "code_audit"
    sk_dir.mkdir(parents=True)
    (sk_dir / "SKILL.md").write_text(
        "---\n"
        "name: code_audit\n"
        'description: "USE FOR: auditing code. DO NOT USE FOR: deploys."\n'
        "---\n"
        "Inspect code carefully.\n",
        encoding="utf-8",
    )
    return ws


@pytest.mark.asyncio
async def test_meowharness_sdk_exports_and_inprocess_codeact(tmp_path: Path) -> None:
    assert meowharness.__version__ == "0.1.0"
    assert all(
        cls is not None
        for cls in (
            MeowHarnessService,
            PureHarnessLoop,
            LiveTurnControl,
            FourModeRewindController,
            ContextCompactionEngine,
            GovernancePolicyEngine,
            MultiStageStopVerifier,
            HarborIsolatedVerifier,
            SkillCatalog,
            SubagentRunner,
            RepoMapBuilder,
            InProcessPTCSandbox,
            build_builtin_aci_tools,
        )
    )
    ws = _make_sample_workspace(tmp_path)
    svc = MeowHarnessService(workspace_root=ws)
    p = _principal()
    assert svc.list_components()["workspace_mounted"] is True
    assert svc.list_components()["skills_mounted"] is True
    rm = await svc.component_repo_map(principal=p)
    assert "greet" in rm["repo_map"]
    sk_ls = svc.component_list_skills(principal=p)
    assert len(sk_ls["skills"]) == 1
    sk_act = svc.component_activate_skill(principal=p, name="code_audit")
    assert "Inspect code carefully." in sk_act["body"]
    await svc.aclose()


@pytest.mark.asyncio
async def test_meowharness_rest_dual_mode_security_and_no_http_codeact(tmp_path: Path) -> None:
    ws = _make_sample_workspace(tmp_path)
    svc = MeowHarnessService(workspace_root=ws)
    app = create_app(svc, max_body_bytes=4096)
    headers = {"Authorization": "Bearer dev-eng-token"}

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://localhost") as client:
        # Unauthenticated fails closed with 401
        assert (await client.get("/v1/components")).status_code == 401

        # StreamingBodyLimitMiddleware rejects oversized payload with 413
        r_big = await client.post("/v1/runs", headers=headers, json={"prompt": "x" * 5000})
        assert r_big.status_code == 413

        # Security boundary: CodeAct MUST NOT be exposed over HTTP!
        r_codeact = await client.post("/v1/components/codeact", headers=headers, json={"code": "result = 1"})
        assert r_codeact.status_code == 404

        # End-to-end run + GET /v1/runs/{run_id} + POST /v1/sessions/{session_id}/rewind
        rr = await client.post("/v1/runs", headers=headers, json={"prompt": "Check workspace status", "mode": "plan"})
        assert rr.status_code == 200
        run_data = rr.json()
        rg = await client.get(f"/v1/runs/{run_data['run_id']}", headers=headers)
        assert rg.status_code == 200 and rg.json()["run_id"] == run_data["run_id"]

        rw = await client.post(
            f"/v1/sessions/{run_data['session_id']}/rewind",
            headers=headers,
            json={"mode": "summarize_from_here", "summary_text": "Checkpoint summary"},
        )
        assert rw.status_code == 200 and rw.json()["summary_boundary_written"] is True

        # Atomic /v1/components/*
        rc = await client.get("/v1/components", headers=headers)
        assert rc.status_code == 200 and rc.json()["workspace_mounted"] is True

        rp = await client.post(
            "/v1/components/policy-check",
            headers=headers,
            json={
                "tool_name": "run_shell",
                "arguments": {"command": "git reset --hard HEAD~1"},
                "mode": "default",
                "permission_tier": "L2_HIGH_RISK_WRITE",
            },
        )
        assert rp.status_code == 200 and rp.json()["action"] == "deny"

        rv = await client.post("/v1/components/verify", headers=headers, json={"workspace_mutated": True})
        assert rv.status_code == 200 and rv.json()["passed"] is True

        rcmp = await client.post(
            "/v1/components/compact",
            headers=headers,
            json={"messages": [{"role": "user", "content": "Inspect app.py"}]},
        )
        assert rcmp.status_code == 200 and rcmp.json()["after_count"] == 1

        rsk = await client.get("/v1/components/skills", headers=headers)
        assert rsk.status_code == 200 and len(rsk.json()["skills"]) == 1
        ract = await client.post("/v1/components/skills/code_audit/activate", headers=headers)
        assert ract.status_code == 200 and ract.json()["name"] == "code_audit"

        rrm = await client.get("/v1/components/repomap", headers=headers)
        assert rrm.status_code == 200 and "greet" in rrm.json()["repo_map"]

        rgd = await client.get("/v1/components/garden", headers=headers)
        assert rgd.status_code == 200 and rgd.json()["workspace_mounted"] is True
    await svc.aclose()


@pytest.mark.asyncio
async def test_meowharness_mcp_dual_mode_and_forbidden_tool_guard(tmp_path: Path) -> None:
    ws = _make_sample_workspace(tmp_path)
    svc = MeowHarnessService(workspace_root=ws)
    mcp = build_mcp_server(svc, stdio_mode=False)
    tools = await mcp.list_tools()
    names = {t.name for t in tools}

    expected = {
        "harness_list_sessions",
        "harness_start_run",
        "harness_get_run",
        "harness_resume_run",
        "harness_steer_run",
        "harness_abort_run",
        "harness_rewind_session",
        "harness_list_components",
        "harness_policy_check",
        "harness_verify_workspace",
        "harness_compact_context",
        "harness_list_skills",
        "harness_activate_skill",
        "harness_repo_map",
    }
    assert expected.issubset(names)
    # Security invariants: NEVER expose check_inbox, remove_worktree, or remote codeact via MCP!
    for forbidden in ("check_inbox", "remove_worktree", "codeact", "harness_run_codeact"):
        assert forbidden not in names

    tok = MCP_PRINCIPAL_CTX.set(_principal())
    try:
        r_start = await mcp.call_tool("harness_start_run", {"prompt": "Check status", "mode": "plan"})
        run_id = json.loads(str(r_start.content[0].text))["run_id"]  # type: ignore[union-attr]
        r_get = await mcp.call_tool("harness_get_run", {"run_id": run_id})
        assert json.loads(str(r_get.content[0].text))["run"]["run_id"] == run_id  # type: ignore[union-attr]

        r_pol = await mcp.call_tool(
            "harness_policy_check",
            {
                "tool_name": "edit_file",
                "mode": "plan",
                "permission_tier": "L1_REVERSIBLE_WRITE",
                "mutates_workspace": True,
            },
        )
        assert json.loads(str(r_pol.content[0].text))["action"] == "deny"  # type: ignore[union-attr]

        r_ver = await mcp.call_tool("harness_verify_workspace", {"workspace_mutated": True})
        assert json.loads(str(r_ver.content[0].text))["passed"] is True  # type: ignore[union-attr]

        r_sk = await mcp.call_tool("harness_activate_skill", {"name": "code_audit"})
        assert json.loads(str(r_sk.content[0].text))["name"] == "code_audit"  # type: ignore[union-attr]

        r_rm = await mcp.call_tool("harness_repo_map", {"max_tokens": 512})
        assert "greet" in json.loads(str(r_rm.content[0].text))["repo_map"]  # type: ignore[union-attr]
    finally:
        MCP_PRINCIPAL_CTX.reset(tok)
        await svc.aclose()


def test_meowharness_cli_dual_mode_and_chat_repl(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ws = _make_sample_workspace(tmp_path)
    cfg = tmp_path / "ci_cfg"

    # Headless run with --workspace & --json-sentinel
    rc = cli_main(
        [
            "run",
            "-p",
            "Inspect workspace",
            "--workspace",
            str(ws),
            "--config-dir",
            str(cfg),
            "--json-sentinel",
            "--max-steps",
            "4",
        ]
    )
    assert rc == 0
    parsed = extract_sentinel_json(capsys.readouterr().out)
    assert parsed["status"] == "completed"

    # Atomic CLI subcommands
    assert cli_main(["verify", "--workspace", str(ws)]) == 0
    assert json.loads(capsys.readouterr().out)["passed"] is True

    assert (
        cli_main(
            [
                "policy-check",
                "--tool",
                "run_shell",
                "--args",
                '{"command": "git reset --hard HEAD~1"}',
                "--mode",
                "default",
                "--tier",
                PermissionTier.L2_HIGH_RISK_WRITE.value,
            ]
        )
        == 1
    )
    assert json.loads(capsys.readouterr().out)["action"] == "deny"

    assert cli_main(["skills", "list", "--workspace", str(ws)]) == 0
    assert len(json.loads(capsys.readouterr().out)["skills"]) == 1
    assert cli_main(["skills", "activate", "code_audit", "--workspace", str(ws)]) == 0
    assert json.loads(capsys.readouterr().out)["name"] == "code_audit"

    assert cli_main(["repomap", "--workspace", str(ws)]) == 0
    assert "greet" in json.loads(capsys.readouterr().out)["repo_map"]

    sc_dir = tmp_path / "scaff_ws"
    assert cli_main(["scaffold", "init", "--workspace", str(sc_dir), "--features", "F1:Init,F2:Test"]) == 0
    capsys.readouterr()
    assert cli_main(["scaffold", "smoke", "--workspace", str(sc_dir)]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True

    # Garden check against MeowHarness repo itself passes
    assert cli_main(["garden", "--workspace", str(_HARNESS_REPO_ROOT)]) == 0
    assert json.loads(capsys.readouterr().out)["healthy"] is True

    assert cli_main(["sessions", "--sqlite-path", str(cfg / "meowharness_ci.db")]) == 0
    assert len(json.loads(capsys.readouterr().out)) >= 1

    # Interactive chat REPL driven via stdin script
    script = io.StringIO(
        "/status\n"
        "/act\n"
        "Inspect workspace status\n"
        "/verify\n"
        "/skills\n"
        "/rewind summarize_from_here\n"
        "/fork\n"
        "/plan\n"
        "/exit\n"
    )
    monkeypatch.setattr("sys.stdin", script)
    assert cli_main(["chat", "--workspace", str(ws), "--permission-mode", PermissionMode.PLAN.value]) == 0
    repl_out = capsys.readouterr().out
    assert "switched to ACCEPT_EDITS" in repl_out
    assert "summary_boundary_written" in repl_out
    assert "switched to forked session" in repl_out
    assert "Bye." in repl_out
