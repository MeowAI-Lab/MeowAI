"""Wave 5: Complete MeowHarness P0/P1/P2 vehicles, slim loop, coding-agent ACI & security contracts."""

from __future__ import annotations

import json
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from meowcore.otel_exporter import OtlpHttpSpanExporter
from meowcore.sandbox_protocol import SandboxExecResult, SandboxProvider

from meowharness.cli import main as cli_main
from meowharness.core.loop import PureHarnessLoop
from meowharness.core.session import FourModeRewindController, LiveTurnControl
from meowharness.core.transcript import EventSourcedTranscriptStore
from meowharness.domain.errors import (
    HookBlockedError,
    LoopDetectedError,
    PolicyDeniedError,
    ReceiptVerificationError,
    ToolResultEnvelope,
)
from meowharness.domain.models import (
    Message,
    ModelResponse,
    PermissionMode,
    PermissionTier,
    Principal,
    StopReason,
    ToolCall,
    UsageMetrics,
    VerifierStatus,
)
from meowharness.domain.ports import FrozenClock, sha256_hex
from meowharness.domain.protocols import ToolSpec
from meowharness.evals.flywheel import (
    LessonPatternInstinctPromoter,
    cohens_kappa,
    compute_trajectory_metrics,
    pass_at_k,
)
from meowharness.surfaces import MeowHarnessService, create_app
from meowharness.vehicles.context.compaction import (
    CacheHealthMonitor,
    ContextCompactionEngine,
    GSSCContextBuilder,
    SpillStore,
)
from meowharness.vehicles.extensibility.scaffolding import (
    FeatureItem,
    LongHorizonScaffolder,
    run_entropy_doc_gardening_check,
)
from meowharness.vehicles.extensibility.skills_mcp_rag import SkillActivateTool, SkillCatalog
from meowharness.vehicles.governance.hooks_and_plan import (
    HookEngine,
    HookEvent,
    HookOutcome,
    PlanModeController,
)
from meowharness.vehicles.governance.policy_and_receipts import (
    DualAuthorityReceiptVerifier,
    GovernancePolicyEngine,
    PinnedKeyRegistry,
    PolicyAction,
    ShellAstGuard,
    sign_receipt,
)
from meowharness.vehicles.observability.otel import GenAISpan, OTelGenAIRecorder, TailSampler
from meowharness.vehicles.resilience.budget_and_gateway import (
    DoomLoopDetector,
    GatewayResilienceEngine,
    PerRunBudgetController,
)
from meowharness.vehicles.subagents.team_and_worktree import (
    DispatcherStateController,
    DynamicWorkflowRunner,
    FourPartSubagentBrief,
    SubagentLaunchContext,
    SubagentRunner,
)
from meowharness.vehicles.verifier.harbor_runner import (
    HarborIsolatedVerifier,
    MultiStageStopVerifier,
)
from meowharness.vehicles.workspace.aci_tools import (
    ApplyPatchTool,
    TodoWriteTool,
    build_builtin_aci_tools,
)
from meowharness.vehicles.workspace.fs_and_repomap import LocalWorkspaceFS, WorkspaceCheckpointer
from meowharness.vehicles.workspace.sandbox_and_proxy import (
    CloudSandboxAdapter,
    InProcessPTCSandbox,
    LocalOSSandboxBackend,
)

_REPO_ROOT = Path(__file__).resolve().parents[2]


class _DummyReadTool:
    def __init__(self, name: str = "read_probe") -> None:
        self.spec = ToolSpec(
            name=name,
            description="Deterministic read probe",
            input_schema={
                "type": "object",
                "properties": {"q": {"type": "string"}},
                "required": ["q"],
                "additionalProperties": False,
            },
            strict=True,
            permission_tier=PermissionTier.L0_READ,
        )

    async def execute(
        self,
        *,
        arguments: dict[str, Any],
        principal: Principal,
        idempotency_key: str | None = None,
    ) -> ToolResultEnvelope:
        del principal
        return ToolResultEnvelope.success({"echo": arguments["q"]}, idempotency_key=idempotency_key)


class _ScriptedLLM:
    provider_name = "scripted"

    def __init__(self, steps: Sequence[ModelResponse | Exception]) -> None:
        self._steps = list(steps)
        self.calls: list[dict[str, Any]] = []

    async def count_input_tokens(
        self,
        *,
        model: str,
        messages: Sequence[Message],
        tools: Sequence[ToolSpec] = (),
    ) -> int:
        del model, tools
        return max(10, sum(len(m.content) for m in messages) // 4)

    async def generate(
        self,
        *,
        model: str,
        messages: Sequence[Message],
        tools: Sequence[ToolSpec] = (),
        allowed_tools: Sequence[str] | None = None,
        tool_choice: str = "auto",
        max_tokens: int = 1024,
        temperature: float | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> ModelResponse:
        del allowed_tools, max_tokens, temperature, metadata
        self.calls.append(
            {
                "model": model,
                "tool_choice": tool_choice,
                "messages": list(messages),
                "tool_names": [t.name for t in tools],
            }
        )
        nxt = self._steps.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt


def _principal(*, scopes: tuple[str, ...] = ("read", "write")) -> Principal:
    return Principal(tenant_id="tenant_w5", user_id="eng_1", roles=("engineer",), scopes=scopes)


# ---------------------------------------------------------------------------
# 1. Core Loop: max_steps sync wrap-up, prompt_too_long reactive compact,
#    stage-2 CONTINUATION_PROMPT, general 5xx failover, A-B-A-B loop & hook injection
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_loop_max_steps_wrapup_hook_context_and_session_end() -> None:
    tool = _DummyReadTool()
    hooks = HookEngine()
    events_seen: list[HookEvent] = []

    async def _pre_hook(payload: dict[str, Any]) -> HookOutcome:
        del payload
        events_seen.append(HookEvent.PRE_TOOL_USE)
        return HookOutcome(exit_code=0, additional_context="Remember to cite line numbers.")

    async def _end_hook(payload: dict[str, Any]) -> HookOutcome:
        del payload
        events_seen.append(HookEvent.SESSION_END)
        return HookOutcome(exit_code=0)

    hooks.register(hook_id="h_pre", event=HookEvent.PRE_TOOL_USE, handler=_pre_hook)
    hooks.register(hook_id="h_end", event=HookEvent.SESSION_END, handler=_end_hook)

    llm = _ScriptedLLM(
        [
            ModelResponse(
                response_id="resp_1",
                provider="scripted",
                model="frontier-default",
                message=Message(
                    message_id="m1",
                    role="assistant",
                    tool_calls=(ToolCall(call_id="c1", name="read_probe", arguments={"q": "x"}),),
                ),
                stop_reason=StopReason.TOOL_USE,
                usage=UsageMetrics(input_tokens=20, output_tokens=10),
            ),
            ModelResponse(
                response_id="resp_2",
                provider="scripted",
                model="frontier-default",
                message=Message(message_id="m2", role="assistant", content="Final wrapped-up answer."),
                stop_reason=StopReason.COMPLETED,
                usage=UsageMetrics(input_tokens=30, output_tokens=12),
            ),
        ]
    )
    otel = OTelGenAIRecorder(sampler=TailSampler(normal_rate=1.0))
    loop = PureHarnessLoop(
        llm=llm,
        tools=[tool],
        hooks=hooks,
        otel=otel,
        budget=PerRunBudgetController(max_steps=100),
    )
    res = await loop.arun(
        session_id="s_wrap",
        principal=_principal(),
        user_input="Inspect target",
        max_steps=2,
    )
    assert res.stop_reason == StopReason.COMPLETED
    assert res.final_answer == "Final wrapped-up answer."
    # Step 2 (2/2 = 100% >= 90%) triggers wrap-up with tool_choice="none"
    assert llm.calls[1]["tool_choice"] == "none"
    # Hook additional_context was injected into conversation messages
    assert any("Remember to cite line numbers." in m.content for m in llm.calls[1]["messages"])
    assert HookEvent.PRE_TOOL_USE in events_seen
    assert HookEvent.SESSION_END in events_seen
    # Parent invoke_agent span + child execute_tool span emitted (flushed or pending)
    all_spans = [*otel.spans, *otel.flushed]
    ops = [s.operation_name for s in all_spans]
    assert "invoke_agent" in ops and "execute_tool" in ops


@pytest.mark.asyncio
async def test_gateway_prompt_too_long_continuation_and_5xx_failover() -> None:
    from meowharness.domain.errors import TransientInfraError

    compacted = False

    def _compact(msgs: list[Message]) -> list[Message]:
        nonlocal compacted
        compacted = True
        return msgs[-1:]

    responses_ptl: list[ModelResponse | Exception] = [
        TransientInfraError("HTTP 413 prompt_too_long: context_length_exceeded", status_code=413),
        ModelResponse(
            response_id="resp_ptl1",
            provider="scripted",
            model="frontier-default",
            message=Message(message_id="ok1", role="assistant", content="Part 1..."),
            stop_reason=StopReason.MAX_TOKENS,
        ),
        ModelResponse(
            response_id="resp_ptl2",
            provider="scripted",
            model="frontier-default",
            message=Message(message_id="ok2", role="assistant", content="Part 2 done."),
            stop_reason=StopReason.COMPLETED,
        ),
    ]

    async def _call_ptl(
        model: str, msgs: list[Message], opts: dict[str, Any], max_tok: int
    ) -> ModelResponse:
        del model, msgs, opts, max_tok
        nxt = responses_ptl.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt

    gw = GatewayResilienceEngine(fallback_model="fallback-frontier", max_continuations=2)
    resp = await gw.execute_with_recovery(
        model="frontier-default",
        messages=[
            Message(message_id="u0", role="user", content="Huge context"),
            Message(message_id="u1", role="user", content="Write report"),
        ],
        provider_options={},
        max_tokens=16_384,
        call_fn=_call_ptl,
        on_prompt_too_long=_compact,
    )
    assert compacted is True
    assert resp.stop_reason == StopReason.COMPLETED
    assert "Part 1..." in resp.message.content and "Part 2 done." in resp.message.content

    # Consecutive 5xx fails over to fallback model
    seen_models: list[str] = []
    responses_5xx: list[ModelResponse | Exception] = [
        TransientInfraError("HTTP 502 bad gateway", status_code=502),
        TransientInfraError("HTTP 503 service unavailable", status_code=503),
        ModelResponse(
            response_id="resp_fb1",
            provider="openai",
            model="fallback-frontier",
            message=Message(message_id="fb1", role="assistant", content="Recovered on fallback"),
            stop_reason=StopReason.COMPLETED,
        ),
    ]

    async def _call_5xx(
        model: str, msgs: list[Message], opts: dict[str, Any], max_tok: int
    ) -> ModelResponse:
        del msgs, opts, max_tok
        seen_models.append(model)
        nxt = responses_5xx.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt

    gw2 = GatewayResilienceEngine(fallback_model="fallback-frontier")
    resp2 = await gw2.execute_with_recovery(
        model="frontier-default",
        messages=[Message(message_id="u2", role="user", content="Ping")],
        provider_options={},
        max_tokens=1024,
        call_fn=_call_5xx,
    )
    assert resp2.message.content == "Recovered on fallback"
    assert seen_models[-1] == "fallback-frontier"


def test_doom_loop_alternating_abab_detection() -> None:
    det = DoomLoopDetector()
    # A-B-A-B triggers soft warning at call 4, hard loop at call 6
    assert det.observe_tool(tool_name="tool_a", arguments={"x": 1}, is_error=False) is None
    assert det.observe_tool(tool_name="tool_b", arguments={"y": 2}, is_error=False) is None
    assert det.observe_tool(tool_name="tool_a", arguments={"x": 1}, is_error=False) is None
    soft = det.observe_tool(tool_name="tool_b", arguments={"y": 2}, is_error=False)
    assert soft is not None and "loop" in soft.lower()
    soft2 = det.observe_tool(tool_name="tool_a", arguments={"x": 1}, is_error=False)
    assert soft2 is not None and "loop" in soft2.lower()
    with pytest.raises(LoopDetectedError):
        det.observe_tool(tool_name="tool_b", arguments={"y": 2}, is_error=False)


# ---------------------------------------------------------------------------
# 2. LiveTurnControl (interrupt vs queue) & FourModeRewindController
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_turn_control_and_four_mode_rewind(tmp_path: Path) -> None:
    ctl_int = LiveTurnControl(busy_input_mode="interrupt")
    assert ctl_int.submit_while_busy("focus on auth") == "steered"
    assert ctl_int.drain_steers() == ["focus on auth"]

    ctl_q = LiveTurnControl(busy_input_mode="queue")
    assert ctl_q.submit_while_busy("next task") == "queued"
    assert ctl_q.drain_queued_turns() == ["next task"]

    ws = tmp_path / "ws"
    ws.mkdir()
    target = ws / "app.py"
    target.write_text("x = 1\n", encoding="utf-8")

    transcript = EventSourcedTranscriptStore(tmp_path / "transcripts")
    transcript.append(
        session_id="s1", tenant_id="t1", kind="message", message=Message(message_id="m1", role="user", content="hello")
    )
    transcript.append(
        session_id="s1", tenant_id="t1", kind="message", message=Message(message_id="m2", role="assistant", content="v2")
    )
    cp = WorkspaceCheckpointer(ws)
    snap_id = "before_edit"
    await cp.capture(snap_id)
    target.write_text("x = 999\n", encoding="utf-8")

    rewinder = FourModeRewindController(transcript=transcript, checkpointer=cp)
    r_code = await rewinder.rewind(mode="code_only", session_id="s1", tenant_id="t1", checkpoint_id=snap_id)
    assert r_code["workspace_restored"] == snap_id
    assert target.read_text(encoding="utf-8") == "x = 1\n"

    r_conv = await rewinder.rewind(
        mode="conversation_only", session_id="s1", tenant_id="t1", up_to_message_id="m1"
    )
    assert "transcript" in r_conv

    target.write_text("x = 777\n", encoding="utf-8")
    r_both = await rewinder.rewind(
        mode="both", session_id="s1", tenant_id="t1", up_to_message_id="m1", checkpoint_id=snap_id
    )
    assert r_both["workspace_restored"] == snap_id
    assert target.read_text(encoding="utf-8") == "x = 1\n"

    r_sum = await rewinder.rewind(
        mode="summarize_from_here",
        session_id="s1",
        tenant_id="t1",
        checkpoint_id=snap_id,
        summary_text="Keep verified baseline.",
    )
    assert r_sum["summary_boundary_written"] is True


# ---------------------------------------------------------------------------
# 3. Native ACI Tools (apply_patch, TodoWrite, rg_search), CodeAct,
#    CloudSandboxAdapter & ZERO-CREDENTIAL Sandbox Negative Test
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_native_aci_apply_patch_todo_rg_and_service_mount(tmp_path: Path) -> None:
    ws = tmp_path / "repo"
    ws.mkdir()
    sample = ws / "calc.py"
    sample.write_text("def add(a: int, b: int) -> int:\n    return a - b\n", encoding="utf-8")

    fs = LocalWorkspaceFS(ws)
    await fs.read_file("calc.py")
    patch_tool = ApplyPatchTool(fs)
    diff_text = (
        "--- a/calc.py\n"
        "+++ b/calc.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def add(a: int, b: int) -> int:\n"
        "-    return a - b\n"
        "+    return a + b\n"
    )
    p_res = await patch_tool.execute(
        arguments={"path": "calc.py", "unified_diff": diff_text},
        principal=_principal(),
    )
    assert p_res.ok is True
    assert "return a + b" in sample.read_text(encoding="utf-8")

    hits = await fs.rg_search("return a \\+ b")
    assert len(hits) >= 1 and hits[0]["path"] == "calc.py"

    todo = TodoWriteTool()
    t_res = await todo.execute(
        arguments={"items": [{"id": "1", "content": "Fix add()", "status": "completed"}]},
        principal=_principal(),
    )
    assert t_res.ok is True
    assert "<todo_recap>" in todo.render_recap()

    # Model-aware mutual exclusion: gpt -> apply_patch, claude -> edit_file
    gpt_names = {t.spec.name for t in build_builtin_aci_tools(ws, model_name="gpt-4.1")}
    claude_names = {t.spec.name for t in build_builtin_aci_tools(ws, model_name="claude-sonnet")}
    assert "apply_patch" in gpt_names and "edit_file" not in gpt_names
    assert "edit_file" in claude_names and "apply_patch" not in claude_names
    assert "check_inbox" not in gpt_names and "check_inbox" not in claude_names

    # Service mounting workspace_root equips full native ACI tools + MultiStageStopVerifier
    svc = MeowHarnessService(workspace_root=ws)
    assert isinstance(svc._verifier, MultiStageStopVerifier)
    tool_names = {t.spec.name for t in svc._tools}
    assert "read_file" in tool_names and "todo_write" in tool_names
    assert "check_inbox" not in tool_names
    await svc.aclose()


class _MockCloudProvider:
    backend_name = "e2b_mock"

    def __init__(self) -> None:
        self._closed = False

    async def reset(self) -> dict[str, Any]:
        return {"status": "ready"}

    async def step(self, action: dict[str, Any]) -> tuple[dict[str, Any], float, bool]:
        return ({"echo": action}, 1.0, False)

    async def state(self) -> dict[str, Any]:
        return {"closed": self._closed}

    async def read_file(self, path: str) -> str:
        return f"content:{path}"

    async def write_file(self, path: str, content: str) -> None:
        del path, content

    async def apply_patch(self, unified_diff: str) -> dict[str, Any]:
        return {"diff_len": len(unified_diff)}

    async def exec(self, command: str, *, timeout_seconds: float = 30.0, workdir: str | None = None) -> SandboxExecResult:
        del timeout_seconds, workdir
        return SandboxExecResult(exit_code=0, stdout=f"ran:{command}", stderr="", timed_out=False)

    async def export_artifact(self, path: str, *, max_bytes: int = 10_000_000) -> bytes:
        del path, max_bytes
        return b"artifact"

    async def close(self) -> None:
        self._closed = True


@pytest.mark.asyncio
async def test_codeact_cloud_sandbox_and_zero_credential_leak(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def _noop_exec(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("not called")

    ptc = InProcessPTCSandbox(tools=[], governed_executor=_noop_exec)
    ok_res = ptc.run_codeact_snippet("import math\nresult = math.factorial(inputs['n'])", inputs={"n": 5})
    assert ok_res == {"ok": True, "result": 120}

    with pytest.raises(PolicyDeniedError) as e_imp:
        ptc.run_codeact_snippet("import os\nresult = os.getcwd()")
    assert e_imp.value.error_code == "CODEACT_IMPORT_DENY"

    with pytest.raises(PolicyDeniedError) as e_dunder:
        ptc.run_codeact_snippet("result = ().__class__.__bases__")
    assert e_dunder.value.error_code == "CODEACT_DUNDER_DENY"

    provider = _MockCloudProvider()
    assert isinstance(provider, SandboxProvider)
    cloud = CloudSandboxAdapter(provider)
    assert (await cloud.reset())["status"] == "ready"
    exec_out = await cloud.exec_shell(["echo", "hello"])
    assert exec_out["exit_code"] == 0 and "hello" in exec_out["stdout"]
    await cloud.close()

    # Negative security test: host secret env vars NEVER leak into sandbox subprocess
    monkeypatch.setenv("OPENAI_API_KEY", "sk-live-secret-must-not-leak-999")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-secret-must-not-leak")
    sb = LocalOSSandboxBackend(workspace_root=tmp_path, allow_unsandboxed_dev=True)
    probe = await sb.exec_shell(
        [
            sys.executable,
            "-c",
            "import os; print('OPENAI_API_KEY' in os.environ, 'AWS_SECRET_ACCESS_KEY' in os.environ)",
        ]
    )
    assert probe["exit_code"] == 0
    assert probe["stdout"].strip() == "False False"


# ---------------------------------------------------------------------------
# 4. Context: GSSC 6-Drawer, Disk SpillStore TTL, Exclusive Transcript Archive,
#    <original_question> Top-Pinning, Anti-Recursive Summary & Byte-Level Cache
# ---------------------------------------------------------------------------


def test_gssc_disk_spill_exclusive_archive_and_byte_cache_stability(tmp_path: Path) -> None:
    builder = GSSCContextBuilder(
        system_static="You are a concise harness.",
        tools_manifest="Tools: read_file, edit_file",
        repo_map_snapshot="src/app.py",
        rules_and_skills_l1="Skills: pytest_runner",
    )
    prefix = builder.build_static_prefix()
    tail = builder.build_dynamic_tail(
        user_turn="Fix bug",
        at_file_pointers=("src/app.py",),
        todo_recap="<todo_recap>- [in_progress] 1: Fix</todo_recap>",
    )
    assert "Tools: read_file, edit_file" in prefix
    assert "<system-reminder>Referenced file pointer: @src/app.py" in tail
    assert "<todo_recap>" in tail

    # Byte-level KV-cache monitor: 0 breaks across 5 identical-prefix turns; detects mutation
    mon = CacheHealthMonitor()
    for _ in range(5):
        broke, alert = mon.check_prefix_bytes(prefix)
        assert broke is False and alert is None
    assert mon.prefix_breaks == 0
    broke2, alert2 = mon.check_prefix_bytes(prefix + " MUTATED")
    assert broke2 is True and alert2 is not None
    assert mon.prefix_breaks == 1

    # Disk-backed SpillStore with TTL & integrity check
    spill = SpillStore(base_dir=tmp_path / ".task_outputs")
    big = "\n".join(f"line {i}" for i in range(400))
    ref = spill.spill(big)
    assert "persisted-output" in ref["persisted_output"]
    assert "disk_path" in ref and Path(ref["disk_path"]).exists()
    assert "line 0" in spill.read_range(ref["sha256"], start_line=1, limit_lines=5)

    # Exclusive 'x' .transcripts/*.jsonl archiving + <original_question> + anti-recursive summary
    archive_dir = tmp_path / ".transcripts"
    eng = ContextCompactionEngine(
        snip_trigger_messages=100,
        context_token_watermark=20,
        transcripts_archive_dir=archive_dir,
    )
    msgs = [
        Message(message_id="sys", role="system", content="static rules"),
        Message(message_id="u0", role="user", content="Primary root objective: verify ledger invariants"),
        Message(message_id="a1", role="assistant", content="word " * 80),
        Message(message_id="u1", role="user", content="details " * 80),
        Message(message_id="a2", role="assistant", content="analysis " * 80),
        Message(message_id="u2", role="user", content="continue now"),
    ]
    assert eng.will_compact(msgs) is True
    compacted_msgs = eng.prepare_messages(
        messages=msgs,
        step=1,
        sorted_tool_names=(),
        summary_id="s1",
    )
    summary = next(m for m in compacted_msgs if m.message_id.startswith("compact_summary_"))
    assert "<original_question>" in summary.content
    assert "Primary root objective" in summary.content
    assert list(archive_dir.glob("transcript_*.jsonl"))


# ---------------------------------------------------------------------------
# 5. Governance: JSON Hooks (command exit 0/2 + prompt), ShellAstGuard git deny,
#    Persistent SQLite DualAuthorityReceiptVerifier & PlanMode static prefix
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_hooks_json_shell_ast_git_deny_and_persistent_receipt_replay(tmp_path: Path) -> None:
    hooks_file = tmp_path / "hooks.json"
    hooks_file.write_text(
        json.dumps(
            {
                "hooks": [
                    {
                        "id": "cmd_block",
                        "event": "PreToolUse",
                        "type": "command",
                        "command": [sys.executable, "-c", "import sys; sys.stderr.write('blocked by hook'); sys.exit(2)"],
                    },
                    {
                        "id": "prompt_note",
                        "event": "Notification",
                        "type": "prompt",
                        "prompt": "Check notification rubric",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    engine = HookEngine()
    loaded = engine.load_from_json(
        hooks_file,
        prompt_evaluator=lambda rubric, payload: HookOutcome(exit_code=0, additional_context=f"evaluated:{rubric}"),
    )
    assert loaded == 2

    with pytest.raises(HookBlockedError) as exc_blk:
        await engine.dispatch(HookEvent.PRE_TOOL_USE, {"tool_name": "edit_file"})
    assert "blocked by hook" in str(exc_blk.value)

    out_notif = await engine.dispatch(HookEvent.NOTIFICATION, {"msg": "hi"})
    assert out_notif[0].additional_context == "evaluated:Check notification rubric"

    # Destructive git commands upgraded from ASK to strict DENY
    sg = ShellAstGuard()
    for bad_cmd in ("git reset --hard HEAD~1", "git checkout -- src/app.py", "git clean -fd"):
        dec = sg.inspect_command(bad_cmd)
        assert dec.action == PolicyAction.DENY, f"Expected DENY for {bad_cmd}, got {dec}"

    # Persistent SQLite receipt replay protection across verifier restarts
    db_path = tmp_path / "receipts.db"
    approver_priv = Ed25519PrivateKey.generate()
    agent_priv = Ed25519PrivateKey.generate()
    reg = PinnedKeyRegistry(
        approver_keys={"appr_1": approver_priv.public_key()},
        agent_keys={"ag_1": agent_priv.public_key()},
    )
    clock = FrozenClock(datetime(2026, 6, 1, 12, 0, tzinfo=UTC))
    args = {"command": "echo hi"}
    digest = sha256_hex({"tool_name": "run_shell", "arguments": args})
    appr = sign_receipt(
        receipt_id="r_appr",
        receipt_type="human.approval.v1",
        key_id="appr_1",
        private_key=approver_priv,
        action_digest=digest,
        idempotency_key="idem_persist_1",
        policy_version="1.0",
        issued_at_utc=clock.now_utc(),
    )
    act = sign_receipt(
        receipt_id="r_act",
        receipt_type="agent.action.v1",
        key_id="ag_1",
        private_key=agent_priv,
        action_digest=digest,
        idempotency_key="idem_persist_1",
        policy_version="1.0",
        issued_at_utc=clock.now_utc(),
        parent_approval_ref="r_appr",
    )
    v1 = DualAuthorityReceiptVerifier(registry=reg, clock=clock, sqlite_path=db_path)
    v1.verify_and_consume(approval=appr, action=act, tool_name="run_shell", arguments=args)
    v1.close()

    # Fresh verifier instance pointing to the same SQLite DB MUST block replay
    v2 = DualAuthorityReceiptVerifier(registry=reg, clock=clock, sqlite_path=db_path)
    try:
        with pytest.raises(ReceiptVerificationError) as exc_replay:
            v2.verify_and_consume(approval=appr, action=act, tool_name="run_shell", arguments=args)
        assert exc_replay.value.error_code == "REPLAY"
    finally:
        v2.close()

    # PlanMode cache-safe static prefix mode preserves schemas while GovernancePolicyEngine blocks write
    pm = PlanModeController(mode=PermissionMode.PLAN, preserve_static_tool_prefix=True)
    write_spec = ToolSpec(
        name="edit_file",
        description="Edit file",
        input_schema={"type": "object", "properties": {}, "additionalProperties": False},
        permission_tier=PermissionTier.L1_REVERSIBLE_WRITE,
        mutates_workspace=True,
    )
    assert len(pm.filter_tools_for_mode([write_spec])) == 1
    pol = GovernancePolicyEngine()
    with pytest.raises(PolicyDeniedError) as exc_pm:
        await pol.authorize_tool(spec=write_spec, arguments={}, principal=_principal(), mode=PermissionMode.PLAN)
    assert exc_pm.value.error_code == "PLAN_MODE_DENY"


# ---------------------------------------------------------------------------
# 6. Extensibility: Skills L2/L3 + LongHorizonScaffolder + Doc-Gardening
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_skills_l2_l3_scaffolder_and_doc_gardening(tmp_path: Path) -> None:
    skill_dir = tmp_path / "skills" / "lint_check"
    (skill_dir / "scripts").mkdir(parents=True)
    (skill_dir / "references").mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(
        "---\n"
        "name: lint_check\n"
        "description: Run deterministic lint check\n"
        "allowed-tools: [read_file, grep_search]\n"
        "model: act-coder\n"
        "context: fork\n"
        "disable-model-invocation: false\n"
        "hooks_once: [pre_lint]\n"
        "---\n"
        "Inspect files then run scripts/check.py.\n",
        encoding="utf-8",
    )
    (skill_dir / "scripts" / "check.py").write_text("print('L3_OK')\n", encoding="utf-8")
    (skill_dir / "references" / "guide.md").write_text("Rule A: stay pure.\n", encoding="utf-8")

    cat = SkillCatalog(tmp_path / "skills")
    assert len(cat.discover()) == 1
    act_tool = SkillActivateTool(cat)
    act_res = await act_tool.execute(arguments={"name": "lint_check"}, principal=_principal())
    assert act_res.ok is True
    assert act_res.data["context_fork"] is True
    assert act_res.data["allowed_tools"] == ["read_file", "grep_search"]

    ref_txt = cat.read_level3_reference("lint_check", "guide.md")
    assert "Rule A" in ref_txt
    with pytest.raises(PolicyDeniedError):
        cat.read_level3_reference("lint_check", "nested/too_deep.md")

    script_out = await cat.run_level3_script("lint_check", "check.py")
    assert script_out["exit_code"] == 0 and "L3_OK" in script_out["stdout"]

    scaff = LongHorizonScaffolder(tmp_path / "long_horizon")
    files = scaff.initialize(features=[FeatureItem("F1", "Auth"), FeatureItem("F2", "Billing")])
    assert files["init_sh"].exists() and files["features_json"].exists()
    ok_smoke, out_smoke = scaff.run_boot_smoke()
    assert ok_smoke is True and "smoke-ok" in out_smoke
    scaff.mark_feature_passed("F1", "Verified via pytest")
    rows = json.loads(files["features_json"].read_text(encoding="utf-8"))
    assert rows[0]["passed"] is True

    # Verify MeowHarness repo itself passes doc-gardening check (AGENTS.md <= 100 lines, GOALS.md, PROMPTS.md)
    garden = run_entropy_doc_gardening_check(_REPO_ROOT)
    assert garden["healthy"] is True, f"Doc gardening failed: {garden['issues']}"


# ---------------------------------------------------------------------------
# 7. Subagents (depth=1, no bypassPermissions inherit, no check_inbox, background),
#    DynamicWorkflowRunner, DispatcherStateController
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_subagent_runner_dynamic_workflow_and_dispatcher_state(tmp_path: Path) -> None:
    hooks = HookEngine()
    hook_log: list[str] = []
    hooks.register(
        hook_id="sub_start",
        event=HookEvent.SUBAGENT_START,
        handler=lambda p: _record(hook_log, f"start:{p['task_id']}:{p['mode']}"),
    )
    hooks.register(
        hook_id="sub_stop",
        event=HookEvent.SUBAGENT_STOP,
        handler=lambda p: _record(hook_log, f"stop:{p['task_id']}"),
    )

    seen_tools: list[str] = []
    seen_mode: list[PermissionMode] = []

    async def _exec(ctx: SubagentLaunchContext, mode: PermissionMode) -> str:
        seen_tools.extend(t.name for t in ctx.tools)
        seen_mode.append(mode)
        return f"done:{ctx.child_principal.delegation_depth}"

    runner = SubagentRunner(executor_fn=_exec, hooks=hooks)
    specs = [
        ToolSpec(name="read_file", description="Read", input_schema={"type": "object", "properties": {}, "additionalProperties": False}),
        ToolSpec(name="check_inbox", description="Forbidden", input_schema={"type": "object", "properties": {}, "additionalProperties": False}),
        ToolSpec(name="spawn_subagent", description="Recursive", input_schema={"type": "object", "properties": {}, "additionalProperties": False}),
    ]
    brief = FourPartSubagentBrief(
        objective="Audit auth module",
        scope="src/auth/",
        constraints="Read-only inspection",
        expected_output="JSON risk table",
    )
    bg_task = await runner.run(
        parent_principal=_principal(),
        parent_mode=PermissionMode.BYPASS_PERMISSIONS,
        available_tools=specs,
        brief=brief,
        background=True,
        task_id="sub_bg",
    )
    assert not isinstance(bg_task, str)
    res_txt = await bg_task
    assert res_txt == "done:1"
    # Never inherits bypassPermissions!
    assert seen_mode == [PermissionMode.DEFAULT]
    # check_inbox & spawn_subagent strictly stripped from subagent tool schema!
    assert "read_file" in seen_tools
    assert "check_inbox" not in seen_tools
    assert "spawn_subagent" not in seen_tools
    assert "start:sub_bg:default" in hook_log and "stop:sub_bg" in hook_log

    # DynamicWorkflowRunner resumes from WorkflowJournal without re-running completed tasks
    calls_count = {"a": 0, "b": 0}

    async def _task_a() -> dict[str, Any]:
        calls_count["a"] += 1
        return {"val": 1}

    async def _task_b() -> dict[str, Any]:
        calls_count["b"] += 1
        return {"val": 2}

    wf = DynamicWorkflowRunner(tmp_path / "wf_journal", run_id="demo")
    out1 = await wf.run_parallel([("a", _task_a), ("b", _task_b)])
    assert out1 == {"a": {"val": 1}, "b": {"val": 2}}
    wf2 = DynamicWorkflowRunner(tmp_path / "wf_journal", run_id="demo")
    out2 = await wf2.run_parallel([("a", _task_a), ("b", _task_b)])
    assert out2 == out1
    assert calls_count == {"a": 1, "b": 1}

    # Single-writer DispatcherStateController
    disp = DispatcherStateController(tmp_path / "state" / "state.json")
    await disp.update_state({"phase": "verify", "workers": 2})
    assert disp.read_state() == {"phase": "verify", "workers": 2}


async def _record(log: list[str], item: str) -> HookOutcome:
    log.append(item)
    return HookOutcome(exit_code=0)


# ---------------------------------------------------------------------------
# 8. Verifier (MultiStageStopVerifier + HarborIsolatedVerifier), OTel OTLP,
#    Flywheel Promoter & ReleaseBundle HTTP/CLI Parity
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_verifiers_otel_export_flywheel_and_release_bundle(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ws = tmp_path / "ver_ws"
    ws.mkdir()
    bad_py = ws / "broken.py"
    bad_py.write_text("def broken(:\n", encoding="utf-8")

    verifier = MultiStageStopVerifier(
        workspace_root=ws,
        fast_test_fn=lambda _ctx: (True, "tests green"),
        goal_judge_fn=lambda ans, _msgs: ("DONE" in ans, "must include DONE"),
    )
    # Read-only -> ALLOW
    r_ro = await verifier.verify(workspace_mutated=False, messages=[], context={})
    assert r_ro.status == VerifierStatus.ALLOW

    # Stage 1 catches SyntaxError
    r_s1 = await verifier.verify(workspace_mutated=True, messages=[], context={})
    assert r_s1.status == VerifierStatus.BLOCK and "stage1_static" in r_s1.summary

    # Fix syntax -> Stage 3 catches missing DONE -> fix answer -> ACHIEVED
    bad_py.write_text("def fixed() -> int:\n    return 1\n", encoding="utf-8")
    r_s3 = await verifier.verify(
        workspace_mutated=True,
        messages=[Message(message_id="a1", role="assistant", content="almost")],
        context={},
    )
    assert r_s3.status == VerifierStatus.BLOCK and "stage3_goal_judge" in r_s3.summary

    r_ok = await verifier.verify(
        workspace_mutated=True,
        messages=[Message(message_id="a2", role="assistant", content="All DONE")],
        context={},
    )
    assert r_ok.status == VerifierStatus.ACHIEVED and r_ok.passed is True

    # HarborIsolatedVerifier enforces missing-report=fail under python -I
    v_script = tmp_path / "verify_missing_report.py"
    v_script.write_text("print('forgot report')\n", encoding="utf-8")
    harbor = HarborIsolatedVerifier(verifier_script=v_script)
    h_missing = harbor.run_isolated(
        workdir=ws,
        report_path=tmp_path / "missing_report.json",
    )
    assert h_missing.passed is False and h_missing.reason == "VERIFIER_REPORT_MISSING_FAIL_CLOSED"

    # OTel export_to_otlp pushes real OTLP JSON payload via mocked transport
    sent: list[dict[str, Any]] = []

    def _handler(req: httpx.Request) -> httpx.Response:
        sent.append(json.loads(req.content.decode("utf-8")))
        return httpx.Response(200, json={"partialSuccess": {}})

    otel = OTelGenAIRecorder(sampler=TailSampler(normal_rate=1.0))
    otel.record(
        GenAISpan(
            trace_id="0" * 32,
            span_id="1" * 16,
            operation_name="invoke_agent",
            status="ERROR",
            attributes={"gen_ai.operation.name": "invoke_agent"},
        )
    )
    exporter = OtlpHttpSpanExporter(
        endpoint="http://otlp.local/v1/traces",
        transport=httpx.MockTransport(_handler),
    )
    exp_res = await otel.export_to_otlp(exporter)
    assert exp_res["exported"] >= 1 and len(sent) == 1

    # Flywheel: pass@k, cohens_kappa, compute_trajectory_metrics & LessonPatternInstinctPromoter
    assert 0.0 <= pass_at_k(10, 5, 2) <= 1.0
    assert cohens_kappa([1, 0, 1, 0], [1, 0, 1, 0]) == 1.0
    tm = compute_trajectory_metrics(
        expected_tools=("read_file", "edit_file", "run_shell"),
        actual_tools=("read_file", "edit_file", "run_shell"),
        max_steps=6,
        actual_steps=4,
    )
    assert tm.step_efficiency > 0 and tm.tool_call_f1 == 1.0

    prom = LessonPatternInstinctPromoter()
    prom.record_lesson(lesson_id="L1", pattern_key="read_before_edit", summary="Always read file first")
    with pytest.raises(ValueError):
        prom.promote_to_instinct(pattern_key="read_before_edit", approved_by_human="alice")
    prom.record_lesson(lesson_id="L2", pattern_key="read_before_edit", summary="Always read file first with mtime")
    inst = prom.promote_to_instinct(pattern_key="read_before_edit", approved_by_human="alice")
    assert inst["approved_by"] == "alice"

    # CLI info + HTTP /healthz both expose release_bundle
    assert cli_main(["info"]) == 0
    cli_json = json.loads(capsys.readouterr().out)
    assert cli_json["release_bundle"]["service"] == "MeowHarness"

    app = create_app(MeowHarnessService())
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://localhost") as client:
        hz = await client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["release_bundle"]["service"] == "MeowHarness"
