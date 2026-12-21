"""H0 & H1 tests: zero-framework domain, event-sourced transcript, WorkspaceFS, RepoMap, Git Stash & PTC."""

from __future__ import annotations

import ast
import os
import tarfile
import zipfile
from io import BytesIO
from pathlib import Path

import pytest
from pydantic import ValidationError

from meowharness.core import (
    EventSourcedTranscriptStore,
    PureHarnessLoop,
    repair_orphaned_tool_calls,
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
    TerminalBusinessError,
    ToolCall,
    ToolSpec,
    UsageMetrics,
    has_tool_use,
    scrub_exception_chain,
)
from meowharness.testing import ScriptedLLM, ScriptedTool
from meowharness.vehicles.governance import GovernancePolicyEngine, PlanModeController
from meowharness.vehicles.workspace import (
    MANDATORY_DOCKER_HARDENING_FLAGS,
    DnsPinningSsrfGuard,
    HardenedDockerSandboxBackend,
    InProcessPTCSandbox,
    LocalOSSandboxBackend,
    LocalWorkspaceFS,
    ModelAwareEditRouter,
    PendingStartJournal,
    RepoMapBuilder,
    SafeArchiveGuard,
    WorkspaceCheckpointer,
    ZeroCredentialEgressProxy,
)

DOMAIN_DIR = Path(__file__).resolve().parents[2] / "src" / "meowharness" / "domain"
FORBIDDEN = {"fastapi", "fastmcp", "langgraph", "openai", "anthropic", "httpx", "temporalio"}


@pytest.mark.unit
def test_domain_zero_external_framework_imports_and_invariants() -> None:
    for py_file in sorted(DOMAIN_DIR.glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    assert a.name.split(".")[0] not in FORBIDDEN
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module.split(".")[0] not in FORBIDDEN

    # UsageMetrics blocks bool-as-int and reasoning > output
    with pytest.raises(ValidationError):
        UsageMetrics(input_tokens=True, output_tokens=10)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        UsageMetrics(input_tokens=10, output_tokens=10, reasoning_tokens=20)

    # has_tool_use ignores bare stop_reason == TOOL_USE when tool_calls is empty
    empty_resp = ModelResponse(
        response_id="r1", model="m", provider="p",
        message=Message(message_id="m1", role="assistant", content=""),
        stop_reason=StopReason.TOOL_USE,
    )
    assert has_tool_use(empty_resp) is False

    # scrub_exception_chain clears __context__ (fixes Python `from None` leak!)
    try:
        try:
            raise ValueError("secret sk-live-secret-1234567890abcd")
        except ValueError:
            raise RuntimeError("outer bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456") from None
    except RuntimeError as outer:
        assert outer.__context__ is not None
        cleaned = scrub_exception_chain(outer)
        assert cleaned.__context__ is None and cleaned.__cause__ is None
        assert "[REDACTED]" in str(cleaned)


@pytest.mark.unit
def test_event_sourced_transcript_fts_fork_rewind_and_orphan_repair(tmp_path: Path) -> None:
    store = EventSourcedTranscriptStore(tmp_path / "tr", env=DeterministicEnv.deterministic())
    m1 = Message(message_id="u1", role="user", content="Investigate PROTO-2 quota 100 limit")
    m2 = Message(
        message_id="a1",
        role="assistant",
        content="Calling read_file",
        tool_calls=(ToolCall(call_id="orphan_c1", name="read_file", arguments={"path": "a.py"}),),
    )
    e1 = store.append(session_id="s1", tenant_id="t1", message=m1)
    store.append(session_id="s1", tenant_id="t1", kind="progress", parent_uuid=e1.entry_id, metadata={"pct": 50})
    store.append(session_id="s1", tenant_id="t1", message=m2, parent_uuid=e1.entry_id)

    # derive_messages skips progress and repairs orphan tool call automatically!
    derived = store.derive_messages("s1")
    assert len(derived) == 3 and derived[-1].role == "tool"
    assert derived[-1].tool_result is not None and derived[-1].tool_result.call_id == "orphan_c1"

    # SQLite FTS5 search pre-filters tenant_id and respects anti-resurrection tombstones!
    assert len(store.search_fts(tenant_id="t1", query="PROTO-2")) == 1
    assert store.search_fts(tenant_id="t_other", query="PROTO-2") == []

    # Lossless fork skips progress nodes and mints new message IDs
    forked = store.fork_session(source_session_id="s1", target_session_id="s1_fork", tenant_id="t1", up_to_message_id="u1")
    assert len(forked) == 1 and forked[0].message is not None and forked[0].message.message_id != "u1"

    # Rewind truncates derived view cleanly with honest warning
    rw = store.rewind_session(session_id="s1", tenant_id="t1", up_to_message_id="u1")
    assert "NOT" in rw["warning"] or "require Git Stash" in rw["warning"]
    assert len(store.derive_messages("s1")) == 1

    store.tombstone_delete_session(tenant_id="t1", session_id="s1")
    remaining = store.search_fts(tenant_id="t1", query="PROTO-2")
    assert all(r["session_id"] != "s1" for r in remaining)
    assert any(r["session_id"] == "s1_fork" for r in remaining)
    store.tombstone_delete_session(tenant_id="t1", session_id="s1_fork")
    assert store.search_fts(tenant_id="t1", query="PROTO-2") == []
    assert len(repair_orphaned_tool_calls([m2])) == 2
    store.close()


@pytest.mark.unit
async def test_workspace_fs_repomap_checkpointer_proxy_archive_and_bus_gated_ptc(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    outside = tmp_path / "secret.txt"
    outside.write_text("SECRET", encoding="utf-8")
    os.symlink(outside, ws / "sym.txt")

    fs = LocalWorkspaceFS(ws)
    with pytest.raises(PolicyDeniedError, match="Symlink"):
        await fs.read_file("sym.txt")
    with pytest.raises(PolicyDeniedError, match="Protected"):
        await fs.write_file(".env", "K=1")

    await fs.write_file("core.py", "def clamp_arc_power(x: int) -> int:\n    return min(255, x)\n")
    await fs.write_file("app.py", "from core import clamp_arc_power\ndef run() -> int:\n    return clamp_arc_power(300)\n")

    # AST PageRank RepoMap ranks core.py and fits token budget
    rmap = RepoMapBuilder(ws, max_map_tokens=200).build_map(
        chat_files=["app.py"], mentioned_identifiers=["clamp_arc_power"]
    )
    assert "core.py:" in rmap and "clamp_arc_power" in rmap

    # Checkpoint -> edit -> restore
    cp = WorkspaceCheckpointer(ws)
    await cp.capture("cp1")
    await fs.edit_file("core.py", "return min(255, x)", "return min(254, x)")
    assert "254" in await fs.read_file("core.py")
    await cp.restore("cp1")
    assert "255" in await fs.read_file("core.py")

    # ReDoS blocked & ModelAwareEditRouter mutual exclusion
    with pytest.raises(PolicyDeniedError, match="ReDoS"):
        await fs.grep("(a+)+$")
    assert ModelAwareEditRouter.select_edit_tool("gpt-5-codex") == "apply_patch"
    assert ModelAwareEditRouter.select_edit_tool("claude-4") == "edit_file"
    with pytest.raises(ValueError, match="Never expose both"):
        ModelAwareEditRouter.assert_mutually_exclusive({"apply_patch", "edit_file"})

    # Read-before-Write check on fresh tracker
    with pytest.raises(TerminalBusinessError, match="Read-before-Write"):
        await LocalWorkspaceFS(ws).edit_file("core.py", "255", "254")

    # LocalOS Fail-Closed probe + wrapped execution + Docker 6 flags + Fail-Closed unbacked runner
    with pytest.raises(PolicyDeniedError, match="fail-open"):
        await LocalOSSandboxBackend(workspace_root=ws, probe_fn=lambda: False).reset()

    recorded_exec: list[tuple[str, ...]] = []

    async def _fake_exec(*cmd: str, **_kwargs: object) -> object:
        recorded_exec.append(tuple(cmd))

        class _Proc:
            returncode = 0
            pid = 54321

            async def communicate(self) -> tuple[bytes, bytes]:
                return (b"ok\n", b"")

        return _Proc()

    import asyncio as _asyncio
    orig_exec = _asyncio.create_subprocess_exec
    _asyncio.create_subprocess_exec = _fake_exec  # type: ignore[assignment]
    try:
        local_sb = LocalOSSandboxBackend(workspace_root=ws, probe_fn=lambda: True)
        await local_sb.exec_shell(["/bin/echo", "hi"])
        assert recorded_exec and recorded_exec[0][0] in {"sandbox-exec", "bwrap"}
        assert recorded_exec[0][-2:] == ("/bin/echo", "hi")
    finally:
        _asyncio.create_subprocess_exec = orig_exec

    journal = PendingStartJournal(tmp_path / "pending")
    async with HardenedDockerSandboxBackend(sandbox_id="d_unbacked", journal=journal) as doc_unbacked:
        with pytest.raises(PolicyDeniedError, match="refusing simulated exit_code=0"):
            await doc_unbacked.exec_shell(["python3", "-I", "app.py"])
    assert await journal.list_orphans() == []

    async def _docker_runner(argv: object, env: dict[str, str], timeout_s: float) -> dict[str, object]:
        del env, timeout_s
        return {"exit_code": 0, "stdout": "", "stderr": "", "docker_argv": [str(x) for x in argv]}  # type: ignore[union-attr]

    async with HardenedDockerSandboxBackend(sandbox_id="d1", journal=journal, runner=_docker_runner) as doc:
        assert len(await journal.list_orphans()) == 1
        argv = (await doc.exec_shell(["python3", "-I", "app.py"]))["docker_argv"]
        for flag in MANDATORY_DOCKER_HARDENING_FLAGS:
            assert flag in argv
    assert await journal.list_orphans() == []

    # SSRF + Zero-Credential Proxy + SafeArchiveGuard
    ssrf = DnsPinningSsrfGuard(
        allowed_domains=frozenset({"api.tenant.example", "rebind.evil"}),
        resolver=lambda h, p: ["93.184.216.34"] if h == "api.tenant.example" else ["::ffff:169.254.169.254"],
    )
    proxy = ZeroCredentialEgressProxy(ssrf_guard=ssrf, host_credentials={"api.tenant.example": {"X-Key": "host-only"}})
    tok = proxy.open_tunnel("j1")
    ip, hdrs = proxy.prepare_request(job_id="j1", tunnel_token=tok, url="https://api.tenant.example/v1")
    assert ip == "93.184.216.34" and hdrs["X-Key"] == "host-only"
    with pytest.raises(PolicyDeniedError, match="internal/IMDS"):
        ssrf.validate_and_pin("https://rebind.evil/meta")

    arch = SafeArchiveGuard()
    zbuf = BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("../escape.txt", "bad")
    with pytest.raises(PolicyDeniedError, match="Zip-Slip"):
        arch.validate_zip_bytes(zbuf.getvalue())
    tbuf = BytesIO()
    with tarfile.open(fileobj=tbuf, mode="w") as tf:
        ti = tarfile.TarInfo("lnk")
        ti.type = tarfile.LNKTYPE
        ti.linkname = "/etc/passwd"
        tf.addfile(ti)
    with pytest.raises(PolicyDeniedError, match="link smuggling"):
        arch.validate_tar_bytes(tbuf.getvalue())

    # L4 PTC re-enters PureHarnessLoop.execute_governed_tool (cannot bypass L3/PlanMode!)
    l0 = ScriptedTool(ToolSpec(name="read_x", description="Read", permission_tier=PermissionTier.L0_READ))
    l3 = ScriptedTool(ToolSpec(name="drop_db", description="L3", permission_tier=PermissionTier.L3_FORBIDDEN))
    loop = PureHarnessLoop(
        llm=ScriptedLLM([]),
        tools=[l0, l3],
        plan_mode=PlanModeController(mode=PermissionMode.DEFAULT),
        policy=GovernancePolicyEngine(),
    )
    ptc = InProcessPTCSandbox(tools=[l0, l3], governed_executor=loop.execute_governed_tool)
    p = Principal(tenant_id="t1", user_id="u1")
    ok_batch = await ptc.run_batch(principal=p, steps=[("read_x", {})], reducer=lambda rs: {"n": len(rs)})
    assert ok_batch["response_inclusion"] == "excluded" and ok_batch["reduced_output"] == {"n": 1}
    with pytest.raises(PolicyDeniedError, match="L3 tool"):
        await ptc.run_batch(principal=p, steps=[("drop_db", {})], reducer=lambda rs: {"n": len(rs)})
