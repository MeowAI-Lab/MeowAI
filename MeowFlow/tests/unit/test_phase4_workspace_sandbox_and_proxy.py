"""Phase 4 unit & security tests: WorkspaceFilesystem, SSRF/Egress Proxy, Archives, 5-Tier Sandboxes & Bus-Gated PTC."""

from __future__ import annotations

import os
import tarfile
import zipfile
from io import BytesIO
from pathlib import Path

import pytest

from meowflow.domain import (
    ApprovalRequiredError,
    DeterministicEnv,
    PermissionTier,
    PolicyDeniedError,
    Principal,
    TerminalBusinessError,
    ToolResultEnvelope,
    ToolSpec,
    WorkspaceFilesystemProtocol,
)
from meowflow.harness import (
    CapabilityBus,
    LocalRulePolicyEngine,
    PolicyAuthzCapability,
    ResolvedRunOptions,
    RunContext,
)
from meowflow.testing import ScriptedTool
from meowflow.workspace import (
    MANDATORY_DOCKER_HARDENING_FLAGS,
    DnsPinningSsrfGuard,
    HardenedDockerSandboxBackend,
    InProcessPTCSandbox,
    LocalOSSandboxBackend,
    LocalWorkspaceFilesystem,
    MicroVMSandboxBackend,
    ModelAwareEditRouter,
    PendingStartJournal,
    SafeArchiveGuard,
    ThreadStateFileReadTracker,
    VirtualStateFilesystem,
    WorkspaceCheckpointer,
    ZeroCredentialEgressProxy,
    scrub_cross_origin_redirect_headers,
)


@pytest.mark.unit
async def test_workspace_fs_containment_read_before_write_optimistic_lock_and_checkpoints(
    tmp_path: Path,
) -> None:
    ws_root = tmp_path / "workspace"
    ws_root.mkdir()
    outside = tmp_path / "secret_outside.txt"
    outside.write_text("TOP_SECRET", encoding="utf-8")

    # Create symlink inside workspace pointing outside -> MUST be blocked!
    link_path = ws_root / "escape_link.txt"
    os.symlink(outside, link_path)

    fs = LocalWorkspaceFilesystem(ws_root)
    assert isinstance(fs, WorkspaceFilesystemProtocol)
    assert isinstance(VirtualStateFilesystem(), WorkspaceFilesystemProtocol)

    with pytest.raises(PolicyDeniedError, match="Symlink component blocked"):
        await fs.read_file("escape_link.txt")
    with pytest.raises(PolicyDeniedError, match="Parent traversal"):
        await fs.read_file("../secret_outside.txt")
    with pytest.raises(PolicyDeniedError, match="Protected workspace path"):
        await fs.write_file(".env.local", "API_KEY=123")

    # Create new file, test Read-before-Write across simulated suspend/resume
    await fs.write_file("docs/spec.md", "Line A\nITEM-100\nLine C\n")
    exported_tracker = fs.read_tracker.export_state()

    # Fresh tracker without prior read MUST fail Read-before-Write!
    fresh_fs = LocalWorkspaceFilesystem(ws_root, read_tracker=ThreadStateFileReadTracker())
    with pytest.raises(TerminalBusinessError, match="Read-before-Write violated"):
        await fresh_fs.edit_file("docs/spec.md", "ITEM-100", "ITEM-140")

    # Restored tracker succeeds, and optimistic lock catches stale mtime
    restored_fs = LocalWorkspaceFilesystem(
        ws_root, read_tracker=ThreadStateFileReadTracker.from_state(exported_tracker)
    )
    with pytest.raises(TerminalBusinessError, match="Optimistic lock conflict"):
        await restored_fs.edit_file(
            "docs/spec.md", "ITEM-100", "ITEM-140", expected_mtime_ms=1
        )

    # Checkpoint before edit -> edit -> rollback restores exact original file!
    cp = WorkspaceCheckpointer(ws_root)
    await cp.capture("before_edit")
    await restored_fs.edit_file("docs/spec.md", "ITEM-100", "ITEM-140")
    assert "ITEM-140" in await restored_fs.read_file("docs/spec.md")

    await cp.restore("before_edit")
    assert "ITEM-100" in await restored_fs.read_file("docs/spec.md")

    # Safe grep blocks ReDoS patterns & ModelAwareEditRouter enforces mutual exclusion
    with pytest.raises(PolicyDeniedError, match="ReDoS"):
        await restored_fs.grep("(a+)+$")
    assert ModelAwareEditRouter.select_edit_tool("gpt-5-codex") == "apply_patch"
    assert ModelAwareEditRouter.select_edit_tool("claude-4-sonnet") == "editor"
    with pytest.raises(ValueError, match="Never expose both"):
        ModelAwareEditRouter.assert_not_both_exposed({"apply_patch", "editor"})


@pytest.mark.security
def test_ssrf_dns_pinning_zero_credential_proxy_and_safe_archive_guard() -> None:
    def _mock_dns(host: str, port: int) -> list[str]:
        del port
        mapping = {
            "api.tenant.example": ["93.184.216.34"],
            "rebind.evil.example": ["127.0.0.1"],
            "ipv6mapped.evil.example": ["::ffff:169.254.169.254"],
        }
        return mapping.get(host, [])

    guard = DnsPinningSsrfGuard(
        allowed_domains=frozenset({"api.tenant.example", "rebind.evil.example", "ipv6mapped.evil.example"}),
        resolver=_mock_dns,
    )
    pinned = guard.validate_and_pin("https://api.tenant.example/v1/skus")
    assert pinned.pinned_ip == "93.184.216.34"

    # Blocks private/loopback/IMDSv4/IPv4-mapped IMDS & unlisted domain
    with pytest.raises(PolicyDeniedError, match="blocked internal/IMDS"):
        guard.validate_and_pin("https://rebind.evil.example/admin")
    with pytest.raises(PolicyDeniedError, match="blocked internal/IMDS"):
        guard.validate_and_pin("https://ipv6mapped.evil.example/latest/meta-data/")
    with pytest.raises(PolicyDeniedError, match="outside egress domain allowlist"):
        guard.validate_and_pin("https://unlisted.example/steal")

    # Cross-origin redirect strips Authorization & Cookie
    hdrs = {"Authorization": "Bearer secret", "Cookie": "sid=1", "Accept": "application/json"}
    scrubbed = scrub_cross_origin_redirect_headers(
        source_url="https://api.tenant.example/a",
        target_url="https://other.example/b",
        headers=hdrs,
    )
    assert "Authorization" not in scrubbed and "Cookie" not in scrubbed
    assert scrubbed["Accept"] == "application/json"

    # Zero-Credential Egress Proxy injects real key ONLY for valid tunnel token + allowlisted host
    proxy = ZeroCredentialEgressProxy(
        ssrf_guard=guard,
        host_credentials={"api.tenant.example": {"X-Api-Key": "host-only-secret-key"}},
    )
    tunnel = proxy.open_tunnel("job_1")
    ep, out_headers = proxy.prepare_outbound_request(
        job_id="job_1",
        tunnel_token=tunnel.ephemeral_token,
        url="https://api.tenant.example/v1/skus",
    )
    assert ep.pinned_ip == "93.184.216.34"
    assert out_headers["X-Api-Key"] == "host-only-secret-key"
    with pytest.raises(PolicyDeniedError, match="Invalid or expired"):
        proxy.prepare_outbound_request(
            job_id="job_1",
            tunnel_token="wrong_token",
            url="https://api.tenant.example/v1/skus",
        )

    # SafeArchiveGuard blocks Zip-Slip, Zip-Bomb, and TAR hardlink/symlink smuggling
    arch = SafeArchiveGuard(max_entries=10, max_uncompressed_bytes=1024, max_expansion_ratio=20.0)
    slip_buf = BytesIO()
    with zipfile.ZipFile(slip_buf, "w") as zf:
        zf.writestr("../evil.txt", "pwned")
    with pytest.raises(PolicyDeniedError, match="Zip-Slip"):
        arch.validate_zip_bytes(slip_buf.getvalue())

    tar_buf = BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tf:
        lnk = tarfile.TarInfo("stolen_key")
        lnk.type = tarfile.LNKTYPE
        lnk.linkname = "/etc/passwd"
        tf.addfile(lnk)
    with pytest.raises(PolicyDeniedError, match="hardlink"):
        arch.validate_tar_bytes(tar_buf.getvalue())


@pytest.mark.security
async def test_sandbox_tiers_probe_docker_flags_orphan_journal_and_bus_gated_ptc(
    tmp_path: Path,
) -> None:
    # 1. LocalOS Fail-Closed probe refuses unsandboxed host fallback & executes wrapped argv!
    broken_local = LocalOSSandboxBackend(workspace_root=tmp_path, probe_fn=lambda: False)
    with pytest.raises(PolicyDeniedError, match="refusing fail-open fallback"):
        await broken_local.reset()
    assert "--unshare-net" in broken_local.build_wrapped_argv(["echo", "hi"], target_os="linux")
    assert "(deny network*)" in broken_local.build_seatbelt_profile()

    # Verify LocalOSSandboxBackend passes wrapped argv (NOT raw *argv) into create_subprocess_exec
    recorded_exec: list[tuple[str, ...]] = []

    async def _fake_exec(*cmd: str, **_kwargs: object) -> object:
        recorded_exec.append(tuple(cmd))

        class _Proc:
            returncode = 0
            pid = 12345

            async def communicate(self) -> tuple[bytes, bytes]:
                return (b"sandboxed_ok\n", b"")

        return _Proc()

    import asyncio as _asyncio
    orig_exec = _asyncio.create_subprocess_exec
    _asyncio.create_subprocess_exec = _fake_exec  # type: ignore[assignment]
    try:
        local_sb = LocalOSSandboxBackend(workspace_root=tmp_path, probe_fn=lambda: True)
        res = await local_sb.exec_shell(["/bin/echo", "hi"])
        assert res["exit_code"] == 0
        assert recorded_exec, "Expected create_subprocess_exec to be called"
        assert recorded_exec[0][0] in {"sandbox-exec", "bwrap"}
        assert recorded_exec[0][-2:] == ("/bin/echo", "hi")
    finally:
        _asyncio.create_subprocess_exec = orig_exec

    # 2. HardenedDockerSandbox fails closed without runner; passes all 6 flags + UID 10001 with runner
    journal = PendingStartJournal(tmp_path / "pending")
    async with HardenedDockerSandboxBackend(sandbox_id="doc_no_runner", journal=journal) as unbacked_docker:
        with pytest.raises(PolicyDeniedError, match="refusing simulated exit_code=0"):
            await unbacked_docker.exec_shell(["python3", "-I", "roi.py"])
    assert await journal.list_orphans() == []

    captured_docker: list[list[str]] = []

    async def _docker_runner(argv: object, env: dict[str, str], timeout_s: float) -> dict[str, object]:
        del env, timeout_s
        cmd = [str(x) for x in argv]  # type: ignore[union-attr]
        captured_docker.append(cmd)
        return {"exit_code": 0, "stdout": "ok", "stderr": "", "docker_argv": cmd}

    async with HardenedDockerSandboxBackend(
        sandbox_id="doc_1", journal=journal, runner=_docker_runner
    ) as docker_sb:
        assert len(await journal.list_orphans()) == 1
        out = await docker_sb.exec_shell(["python3", "-I", "roi.py"])
        argv = out["docker_argv"]
        for flag in MANDATORY_DOCKER_HARDENING_FLAGS:
            assert flag in argv
        assert "10001:10001" in argv
    assert await journal.list_orphans() == []  # cleaned up via async context manager try...finally!

    # 3. MicroVM StandbyPrewarmPool + K8s NetworkPolicy + Fail-Closed without runner
    vm = MicroVMSandboxBackend(provider="k8s_pod", journal=journal)
    await vm.reset()
    assert vm.leased_vm_id == "warm_vm_1"
    with pytest.raises(PolicyDeniedError, match="refusing simulated exit_code=0"):
        await vm.exec_shell(["echo", "hi"])
    netpol = vm.build_k8s_network_policy()
    assert netpol["kind"] == "NetworkPolicy"
    assert netpol["spec"]["egress"][0]["ports"][0]["port"] == 53
    await vm.close()
    assert "warm_vm_1" not in vm.pool.leased_ids

    # 4. InProcessPTCSandbox CANNOT bypass CapabilityBus OPA/L2/L3 security gates!
    l0_tool = ScriptedTool(
        ToolSpec(
            name="fetch_sku",
            description="Read SKU",
            permission_tier=PermissionTier.L0_READ,
            input_schema={
                "type": "object",
                "properties": {"sku": {"type": "string"}},
                "required": ["sku"],
                "additionalProperties": False,
            },
        ),
        handler=lambda args, p, k: ToolResultEnvelope.success({"sku": args["sku"], "w": 36}),
    )
    l2_tool = ScriptedTool(
        ToolSpec(
            name="commit_project_order",
            description="L2 commit",
            permission_tier=PermissionTier.L2_HIGH_RISK_WRITE,
            input_schema={
                "type": "object",
                "properties": {"qty": {"type": "integer"}},
                "required": ["qty"],
                "additionalProperties": False,
            },
        )
    )
    l3_tool = ScriptedTool(
        ToolSpec(
            name="drop_table",
            description="L3 forbidden",
            permission_tier=PermissionTier.L3_FORBIDDEN,
        )
    )
    policy_cap = PolicyAuthzCapability(local_engine=LocalRulePolicyEngine(interactive=True))
    bus = CapabilityBus([policy_cap])
    ptc = InProcessPTCSandbox(bus=bus, tools=[l0_tool, l2_tool, l3_tool])
    ctx = RunContext(
        run_id="run_ptc",
        thread_id="th_ptc",
        principal=Principal(tenant_id="t1", user_id="u1", roles=("sales",), scopes=("read", "write")),
        deps={},
        options=ResolvedRunOptions(),
        env=DeterministicEnv.deterministic(namespace="ptc"),
    )

    # Batch L0 reads work with response_inclusion="excluded"
    batch_res = await ptc.run_batch_program(
        ctx=ctx,
        steps=[("fetch_sku", {"sku": "ITEM-1"}), ("fetch_sku", {"sku": "ITEM-2"})],
        reducer=lambda rs: {"count": len(rs), "items": [r.envelope.data["sku"] for r in rs]},
    )
    assert batch_res["response_inclusion"] == "excluded"
    assert batch_res["reduced_output"] == {"count": 2, "items": ["ITEM-1", "ITEM-2"]}

    # L2 write from inside PTC is blocked for HITL approval (ZERO bypass!)
    with pytest.raises(ApprovalRequiredError):
        await ptc.invoke_host_tool(ctx=ctx, tool_name="commit_project_order", arguments={"qty": 10})

    # L3 forbidden tool from inside PTC is unconditionally denied (ZERO bypass!)
    with pytest.raises(PolicyDeniedError):
        await ptc.invoke_host_tool(ctx=ctx, tool_name="drop_table", arguments={})
