"""H5 & H6 tests: OTel 7 invariants, Daemon/ToolOffload, REST/SSE/ACP/FastMCP, Browser, Eval Flywheel & PlanMode/Verifier E2E."""

from __future__ import annotations

import asyncio
import json
from fractions import Fraction
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastmcp import Client as FastMCPClient

from meowharness.cli import main as cli_main
from meowharness.core import (
    AlwaysOnDaemon,
    AsyncDaemonInbox,
    EventSourcedTranscriptStore,
    PureHarnessLoop,
    ToolOffloadManager,
)
from meowharness.domain import (
    DeterministicEnv,
    Message,
    ModelResponse,
    PermissionMode,
    PermissionTier,
    PolicyDeniedError,
    Principal,
    StopReason,
    ToolCall,
    ToolResultEnvelope,
    ToolSpec,
    UsageMetrics,
)
from meowharness.evals import (
    DualPerspectiveJudge,
    cohens_kappa,
    honesty_gap,
    macro_suspect_score,
    pass_at_k,
    pass_pow_k,
    ratchet_keep_or_revert,
    run_bounded_eval,
)
from meowharness.surfaces import (
    DualCdpDomainGuard,
    MeowHarnessService,
    build_mcp_server,
    create_app,
    crop_absolute_pixel_box,
    is_real_browser_success,
    truncate_ax_tree_80_20,
)
from meowharness.testing import ScriptedLLM
from meowharness.vehicles.extensibility import (
    EvidenceItem,
    MeowRagEvidenceTool,
    ModelContextHandleRegistry,
)
from meowharness.vehicles.governance import PlanModeController
from meowharness.vehicles.observability import (
    GenAISpan,
    OTelGenAIRecorder,
    TailSampler,
    active_span_id,
    per_anext_span,
    redact_telemetry,
    sanitize_metric_label,
    should_alert_span,
)
from meowharness.vehicles.verifier import MandatoryVerifierGate
from meowharness.vehicles.workspace import LocalWorkspaceFS, RepoMapBuilder, WorkspaceCheckpointer

REPO_ROOT = Path(__file__).resolve().parents[2]


class _FixtureReadTool:
    def __init__(self, fs: LocalWorkspaceFS) -> None:
        self._fs = fs
        self._spec = ToolSpec(
            name="read_file",
            description="Read a workspace file.",
            input_schema={
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
                "additionalProperties": False,
            },
            permission_tier=PermissionTier.L0_READ,
        )

    @property
    def spec(self) -> ToolSpec:
        return self._spec

    async def execute(
        self, *, arguments: dict[str, Any], principal: Principal, idempotency_key: str | None = None
    ) -> ToolResultEnvelope:
        del principal, idempotency_key
        return ToolResultEnvelope.success({"content": await self._fs.read_file(str(arguments["path"]))})


class _FixtureEditTool:
    def __init__(self, fs: LocalWorkspaceFS) -> None:
        self._fs = fs
        self._spec = ToolSpec(
            name="edit_file",
            description="Exact unique search/replace edit on a previously read file.",
            input_schema={
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "old_text": {"type": "string"},
                    "new_text": {"type": "string"},
                },
                "required": ["path", "old_text", "new_text"],
                "additionalProperties": False,
            },
            permission_tier=PermissionTier.L2_HIGH_RISK_WRITE,
            mutates_workspace=True,
        )

    @property
    def spec(self) -> ToolSpec:
        return self._spec

    async def execute(
        self, *, arguments: dict[str, Any], principal: Principal, idempotency_key: str | None = None
    ) -> ToolResultEnvelope:
        del principal, idempotency_key
        out = await self._fs.edit_file(
            str(arguments["path"]),
            str(arguments["old_text"]),
            str(arguments["new_text"]),
        )
        return ToolResultEnvelope.success(out)


def _verify_quota_module(workspace_root: Path) -> tuple[bool, str, str]:
    target = workspace_root / "quota_guard.py"
    ns: dict[str, Any] = {}
    exec(compile(target.read_text(encoding="utf-8"), str(target), "exec"), ns)  # noqa: S102
    fn = ns.get("clamp_quota")
    if not callable(fn):
        return False, "clamp_quota missing", "Define clamp_quota(value: int) -> int."
    if fn(-5) != 0:
        return False, f"clamp_quota(-5)={fn(-5)}, expected 0", "Clamp negatives to 0."
    if fn(150) != 100:
        return False, f"clamp_quota(150)={fn(150)}, expected 100", "Set upper bound to 100."
    if fn(42) != 42:
        return False, f"clamp_quota(42)={fn(42)}, expected 42", "Preserve in-range values."
    return True, "All 3 quota clamp assertions passed.", ""


@pytest.mark.integration
async def test_otel_seven_invariants_daemon_tool_offload_and_browser_slot() -> None:
    # 1. OTel GenAI 7 invariants
    assert sanitize_metric_label("invented_tool", allowlist=frozenset({"read_file"})) == "unknown_hallucinated"
    stream_sp = GenAISpan(
        trace_id="t", span_id="s", operation_name="chat", status="UNSET", is_streaming=True,
        attributes={"gen_ai.response.finish_reason": StopReason.COMPLETED.value},
    )
    assert should_alert_span(stream_sp) is False
    assert should_alert_span(stream_sp.model_copy(update={"attributes": {"gen_ai.response.finish_reason": StopReason.MAX_TOKENS.value}})) is True

    otel = OTelGenAIRecorder(billing_side="SERVER", sampler=TailSampler(normal_rate=0.0))
    assert otel.record(GenAISpan(trace_id="t", span_id="s1", operation_name="chat", billing_side="SERVER", cost_usd="1/10"), replay_key="rk1") is True
    assert otel.record(GenAISpan(trace_id="t", span_id="s1", operation_name="chat", billing_side="SERVER", cost_usd="1/10"), replay_key="rk1") is False
    otel.record(GenAISpan(trace_id="t", span_id="s2", operation_name="chat", billing_side="CLIENT", cost_usd="1/10"))
    otel.completed_tasks = 2
    assert otel.total_billed_usd == Fraction(1, 10) and otel.usd_per_completed_task == Fraction(1, 20)
    assert "AAAA" not in redact_telemetry("data:image/png;base64," + ("A" * 160), content_mode="metadata_only")

    async def _span_worker(sid: str) -> str | None:
        async with per_anext_span(sid):
            await asyncio.sleep(0.01)
            return active_span_id()

    assert await asyncio.gather(_span_worker("sA"), _span_worker("sB")) == ["sA", "sB"]

    # 2. Optional Always-On Daemon + ToolOffloadManager (<task_notification>, never reuses tool_use_id)
    daemon = AlwaysOnDaemon(server_credentials_configured=False)
    assert daemon.tick_heartbeat()["tick"] == 1
    assert daemon.trigger_cron_job(job_id="lint", tier=PermissionTier.L0_READ)["dry_run"] is True
    with pytest.raises(PolicyDeniedError, match="CRON_MISSING_CREDS|credentials"):
        daemon.trigger_cron_job(job_id="lint", tier=PermissionTier.L0_READ, dry_run=False)
    with pytest.raises(PolicyDeniedError, match="L2_HIGH_RISK_WRITE"):
        daemon.trigger_cron_job(job_id="bad", tier=PermissionTier.L2_HIGH_RISK_WRITE)

    inbox = AsyncDaemonInbox()
    offloader = ToolOffloadManager(inbox=inbox, offload_threshold_seconds=0.02)

    async def _slow_job() -> str:
        await asyncio.sleep(0.06)
        return "slow_done"

    off_res = await offloader.run_or_offload(task_id="bg_1", tool_name="run_suite", coro_fn=_slow_job)
    assert off_res["offloaded"] is True
    notifs = await inbox.wait_and_drain(timeout_seconds=1.0)
    assert len(notifs) == 1 and "<task_notification" in notifs[0]["notification"]

    # 3. Optional Browser/Vision slot
    ax = truncate_ax_tree_80_20([f"node_{i}" for i in range(100)], max_lines=10)
    assert ax[0] == "node_0" and ax[-1] == "node_99"
    assert is_real_browser_success(html_or_text="Please verify you are human (Cloudflare)") is False
    assert crop_absolute_pixel_box(image_width=1000, image_height=800, x1=10, y1=10, x2=200, y2=200) == (10, 10, 200, 200)
    with pytest.raises(PolicyDeniedError):
        DualCdpDomainGuard(frozenset({"docs.example.org"})).assert_navigation_allowed("evil.example")


@pytest.mark.integration
async def test_surfaces_rest_sse_acp_oauth_dns_rebinding_fastmcp_and_headless_cli(
    capsys: pytest.CaptureFixture[str],
) -> None:
    svc = MeowHarnessService()
    app = create_app(svc)
    eng_h = {"Authorization": "Bearer dev-eng-token"}
    adm_h = {"Authorization": "Bearer dev-admin-token"}

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as c:
        assert (await c.get("/.well-known/oauth-protected-resource")).status_code == 200
        assert (await c.get("/acp/manifest")).json()["protocol"] == "acp/1.0"
        assert (await c.get("/health", headers={"Host": "evil.rebind"})).status_code == 403
        assert (await c.get("/v1/sessions", headers={"Authorization": "Bearer bad-aud-token"})).status_code == 403

        r = await c.post("/v1/runs", headers=eng_h, json={"prompt": "Audit policy module", "mode": "plan"})
        assert r.status_code == 200
        rid, sid = r.json()["run_id"], r.json()["session_id"]

        sse = await c.get(f"/v1/runs/{rid}/stream", headers={**eng_h, "Last-Event-ID": "1"})
        assert sse.headers["x-accel-buffering"] == "no" and ": ping" in sse.text and "event: completed" in sse.text

        assert (await c.post(f"/v1/runs/{rid}/steer", headers=eng_h, json={"instruction": "Focus on quota limit"})).status_code == 200
        assert (await c.post(f"/v1/sessions/{sid}/fork", headers=eng_h)).json()["session_id"] != sid
        assert (await c.post("/v1/admin/kill-switch", headers=eng_h, json={"level": "global_kill"})).status_code == 403
        assert (await c.post("/v1/admin/kill-switch", headers=adm_h, json={"level": "global_kill"})).status_code == 200
        assert (await c.post("/v1/runs", headers=eng_h, json={"prompt": "blocked"})).status_code == 403
        await c.post("/v1/admin/kill-switch", headers=adm_h, json={"level": "normal"})

    async with FastMCPClient(build_mcp_server(svc, stdio_mode=True)) as mc:
        out = await mc.call_tool("harness_list_sessions", {})
        assert len(json.loads(out.content[0].text)) >= 2  # type: ignore[union-attr]

    # Headless CLI `-p` runs cleanly with zero stdin read!
    assert cli_main(["run", "-p", "Check workspace status", "--output-format", "json", "--permission-mode", "dontAsk"]) == 0
    cli_json = json.loads(capsys.readouterr().out)
    assert cli_json["status"] == "completed"


@pytest.mark.eval_gate
async def test_e2e_plan_mode_verifier_self_heal_eval_flywheel_and_deploy_bundle(tmp_path: Path) -> None:
    # 1. Abstract PlanMode -> ActMode -> MandatoryVerifierGate self-healing loop (99 blocked -> 100 achieved)
    (tmp_path / "quota_guard.py").write_text(
        "def clamp_quota(value: int) -> int:\n"
        "    if value < 0:\n"
        "        return 0\n"
        "    if value > 105:\n"
        "        return 105\n"
        "    return value\n",
        encoding="utf-8",
    )
    fs = LocalWorkspaceFS(tmp_path)
    repo_map = RepoMapBuilder(tmp_path).build_map(
        chat_files=["quota_guard.py"], mentioned_identifiers=["clamp_quota"]
    )
    assert "quota_guard.py:" in repo_map
    checkpointer = WorkspaceCheckpointer(tmp_path)
    assert len(await checkpointer.capture("pre_fix")) >= 16

    principal = Principal(tenant_id="tenant_default", user_id="eng_1", roles=("engineer",), scopes=("read", "write"))
    evidence_reg = ModelContextHandleRegistry()

    async def _mock_rag(query: str, p: Principal, top_k: int) -> list[EvidenceItem]:
        del query, top_k
        return [
            EvidenceItem(
                evidence_id="kb-quota-spec-01",
                tenant_id=p.tenant_id,
                acl_roles=("public",),
                source_uri="raw/quota_policy.md",
                locator="L12",
                verbatim_text="Quota policy: valid integer range is [0, 100].",
                score=0.98,
            )
        ]

    read_tool = _FixtureReadTool(fs)
    edit_tool = _FixtureEditTool(fs)
    rag_tool = MeowRagEvidenceTool(backend=_mock_rag, registry=evidence_reg)
    env = DeterministicEnv.deterministic(namespace="quota_e2e")
    transcript = EventSourcedTranscriptStore(tmp_path / ".transcripts", env=env)

    plan_ctrl = PlanModeController(mode=PermissionMode.PLAN)
    plan_llm = ScriptedLLM(
        [
            ModelResponse(
                response_id="p1",
                model="plan-reasoner",
                provider="scripted",
                message=Message(
                    message_id="pm1",
                    role="assistant",
                    tool_calls=(
                        ToolCall(call_id="pc1", name="read_file", arguments={"path": "quota_guard.py"}),
                        ToolCall(call_id="pc2", name="meowrag_retrieve_evidence", arguments={"query": "quota range", "top_k": 3}),
                    ),
                ),
                stop_reason=StopReason.TOOL_USE,
                usage=UsageMetrics(input_tokens=150, output_tokens=30, reasoning_tokens=10),
            ),
            ModelResponse(
                response_id="p2",
                model="plan-reasoner",
                provider="scripted",
                message=Message(
                    message_id="pm2",
                    role="assistant",
                    content="Plan: Clamp quota_guard.py upper bound to 100 per [chunk://1].",
                ),
                stop_reason=StopReason.COMPLETED,
                usage=UsageMetrics(input_tokens=200, output_tokens=30, cache_read_tokens=100),
            ),
        ]
    )
    plan_loop = PureHarnessLoop(
        llm=plan_llm,
        tools=[read_tool, edit_tool, rag_tool],
        plan_mode=plan_ctrl,
        evidence_registry=evidence_reg,
        transcript=transcript,
        env=env,
    )
    plan_res = await plan_loop.arun(user_input="Inspect quota_guard.py", principal=principal, session_id="s1")
    assert all("edit_file" not in {t.name for t in c.tools} for c in plan_llm.recorded_calls)

    draft = plan_ctrl.submit_plan_draft(plan_res.final_answer)
    plan_ctrl.approve_plan_and_enter_act(
        expected_plan_hash=draft.plan_hash,
        approver_id="lead_1",
        target_mode=PermissionMode.ACCEPT_EDITS,
    )

    verifier = MandatoryVerifierGate(check_fn=lambda _ctx: _verify_quota_module(tmp_path), max_reflections=3)
    act_llm = ScriptedLLM(
        [
            ModelResponse(
                response_id="a1",
                model="act-coder",
                provider="scripted",
                message=Message(
                    message_id="am1",
                    role="assistant",
                    tool_calls=(
                        ToolCall(
                            call_id="ac1",
                            name="edit_file",
                            arguments={
                                "path": "quota_guard.py",
                                "old_text": "    if value > 105:\n        return 105",
                                "new_text": "    if value > 99:\n        return 99",
                            },
                        ),
                    ),
                ),
                stop_reason=StopReason.TOOL_USE,
                usage=UsageMetrics(input_tokens=180, output_tokens=40),
            ),
            ModelResponse(
                response_id="a2",
                model="act-coder",
                provider="scripted",
                message=Message(message_id="am2", role="assistant", content="Fixed upper bound!"),
                stop_reason=StopReason.COMPLETED,
                usage=UsageMetrics(input_tokens=200, output_tokens=15, cache_read_tokens=150),
            ),
            ModelResponse(
                response_id="a3",
                model="act-coder",
                provider="scripted",
                message=Message(
                    message_id="am3",
                    role="assistant",
                    tool_calls=(
                        ToolCall(
                            call_id="ac2",
                            name="edit_file",
                            arguments={
                                "path": "quota_guard.py",
                                "old_text": "    if value > 99:\n        return 99",
                                "new_text": "    if value > 100:\n        return 100",
                            },
                        ),
                    ),
                ),
                stop_reason=StopReason.TOOL_USE,
                usage=UsageMetrics(input_tokens=240, output_tokens=40, cache_read_tokens=180),
            ),
            ModelResponse(
                response_id="a4",
                model="act-coder",
                provider="scripted",
                message=Message(
                    message_id="am4",
                    role="assistant",
                    content="Updated quota_guard.py upper bound to 100 per [chunk://1]; verifier passed.",
                ),
                stop_reason=StopReason.COMPLETED,
                usage=UsageMetrics(input_tokens=260, output_tokens=30, cache_read_tokens=200),
            ),
        ]
    )
    act_loop = PureHarnessLoop(
        llm=act_llm,
        tools=[read_tool, edit_tool, rag_tool],
        plan_mode=plan_ctrl,
        verifier=verifier,
        evidence_registry=evidence_reg,
        transcript=transcript,
        env=env,
    )
    act_res = await act_loop.arun(user_input="Execute approved plan.", principal=principal, session_id="s1")
    transcript.close()
    assert act_res.stop_reason == StopReason.COMPLETED
    assert act_res.verifier_status is not None and act_res.verifier_status.value == "achieved"
    assert verifier.attempts == 2
    assert act_res.workspace_mutated is True
    assert "[chunk://1]" in act_res.final_answer

    # 2. Eval Flywheel metrics
    assert round(pass_at_k(10, 5, 1), 4) == 0.5
    assert round(pass_pow_k(0.95, 5), 4) == 0.7738
    assert honesty_gap(self_reported_success=True, external_verifier_passed=False) == 1.0
    assert cohens_kappa([1, 0, 1, 0], [1, 0, 1, 0]) == 1.0
    assert DualPerspectiveJudge(lambda a, b: 4 if a == b else 2).score(candidate="x", reference="x") == 1.0
    rows = await run_bounded_eval(rows=[("a", 1), ("b", 0)], evaluator=lambda x: asyncio.sleep(0, result=(float(x), bool(x))))
    assert [r.row_id for r in rows] == ["a", "b"]
    assert macro_suspect_score(proximity=1.0, frequency=0.5, bridge=0.5, role=1.0) == 0.75
    assert ratchet_keep_or_revert(l1=0.95, l3=0.92, baseline_l3=0.90)["decision"] == "KEEP"

    # 3. Production delivery bundle invariants
    assert "USER 10001:10001" in (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "proxy_buffering off;" in (REPO_ROOT / "deploy" / "nginx.conf").read_text(encoding="utf-8")
    assert "containerPort: 8090" in (REPO_ROOT / "deploy" / "k8s.yaml").read_text(encoding="utf-8")
    ci = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert 'RUN_LIVE_API_CALLS: "false"' in ci and "offline-verify:" in ci and "publish-release:" in ci
    assert (REPO_ROOT / "evals" / "promptfooconfig.yaml").exists()
