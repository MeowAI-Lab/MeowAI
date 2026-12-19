"""Security tests for restricted() sandboxes, streaming ZIP bomb, Bare-Git diff, __context__ scrub & Reaper."""

from __future__ import annotations

import io
import subprocess
import zipfile
from pathlib import Path

import pytest

from meowhub.sandbox import (
    HarborDualContainerVerifier,
    K8sOneShotPrewarmPool,
    OrphanSandboxReaper,
    SandboxSecurityError,
    build_hardened_docker_run_args,
    build_minimal_sandbox_env,
    build_os_native_sandbox_spec,
    create_local_isolated_sandbox,
    raise_redacted_without_context,
    read_sandbox_git_diff_safely,
    resolve_contained_path,
    safe_extract_zip_streaming,
    sanitize_pty_output,
    truncate_stderr_bounded,
)


@pytest.mark.security
def test_restricted_sandbox_view_ownership_and_env_isolation(tmp_path: Path) -> None:
    sbx, env = create_local_isolated_sandbox(
        session_id="s1",
        egress_proxy_url="http://127.0.0.1:8041",
        bridge_public_key_env={"MEOWHUB_BRIDGE_AUTH_PUBLIC_KEY": "pub123"},
        placeholders={"GITHUB_TOKEN": "meowhc_fake"},
        base_dir=str(tmp_path),
    )
    assert sbx.token_in_sandbox is False
    # Narrowed `.restricted()` handle MUST NOT expose set_network_policy or destroy_if_owned!
    restricted = sbx.restricted()
    assert not hasattr(restricted, "set_network_policy")
    assert not hasattr(restricted, "destroy_if_owned")

    # Minimal env clears pay-per-token keys when requested (Agno subscription fix)
    sub_env = build_minimal_sandbox_env(
        isolated_home=str(tmp_path / "h"),
        egress_proxy_url="http://127.0.0.1:8041",
        bridge_public_key_env={},
        placeholders={"ANTHROPIC_API_KEY": "should_clear"},
        clear_pay_per_token_api_keys=True,
    )
    assert "ANTHROPIC_API_KEY" not in sub_env and "HOME" in env

    # Ownership rule: caller-provided sandbox is NEVER destroyed by gateway
    sbx.owned_by_gateway = False
    assert sbx.destroy_if_owned() is False and sbx.destroyed is False

    # Hardened OS & Docker specs enforce --unshare-net, Landlock fail-closed, UID 10001, enable_icc=false
    os_spec = build_os_native_sandbox_spec(workspace_dir=str(tmp_path), isolated_home=str(tmp_path))
    assert "--unshare-net" in os_spec["linux_bwrap_argv"]  # type: ignore[operator]
    assert os_spec["landlock_fail_closed"] is True and os_spec["pr_set_dumpable"] == 0
    dk = build_hardened_docker_run_args(session_id="s1", image="meowhub-sbx:v1")
    assert "10001:10001" in dk["argv"]  # type: ignore[operator]
    assert dk["network_options"] == {"com.docker.network.bridge.enable_icc": "false"}


@pytest.mark.security
def test_path_containment_streaming_zip_bomb_bare_git_and_exception_context(tmp_path: Path) -> None:
    ws = tmp_path / "repo"
    sibling = tmp_path / "repo-private"
    ws.mkdir()
    sibling.mkdir()
    (sibling / ".env").write_text("SECRET=1", encoding="utf-8")

    # Blocks absolute `/etc/passwd` (ADK fix), sibling prefix (OpenDeepWiki fix), SFN & NTFS ADS (Gemini fix)
    for bad_path in (
        "/etc/passwd",
        "../repo-private/.env",
        "VSCODE~1/settings.json",
        "foo.txt:Zone.Identifier",
        ".git/config",
    ):
        with pytest.raises(SandboxSecurityError):
            resolve_contained_path(ws, bad_path)

    # Streaming ZIP bomb defense: rejects oversized real decompressed stream + ZIP symlinks
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("big.txt", "A" * 50_000)
    with pytest.raises(SandboxSecurityError, match="ZIP_BOMB_STREAM_BYTE_CAP_EXCEEDED"):
        safe_extract_zip_streaming(buf.getvalue(), ws / "extract1", max_extracted_bytes=10_000)

    sym_buf = io.BytesIO()
    with zipfile.ZipFile(sym_buf, "w") as zf:
        zi = zipfile.ZipInfo("link.txt")
        zi.external_attr = (0o120777 << 16)
        zf.writestr(zi, "/etc/passwd")
    with pytest.raises(SandboxSecurityError, match="ZIP_SYMLINK_FORBIDDEN"):
        safe_extract_zip_streaming(sym_buf.getvalue(), ws / "extract2")

    # Agno Safe Bare-Git Diff: strips `objects/info/alternates` and ignores malicious `.git/config`
    repo = tmp_path / "git_sbx"
    repo.mkdir()
    subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
    alt = repo / ".git" / "objects" / "info" / "alternates"
    alt.parent.mkdir(parents=True, exist_ok=True)
    alt.write_text("/etc\n", encoding="utf-8")
    (repo / "patch.py").write_text("print('fixed')\n", encoding="utf-8")
    diff_info = read_sandbox_git_diff_safely(repo)
    assert diff_info["has_git"] is True
    assert diff_info["alternates_stripped"] is True
    assert diff_info["hooks_disabled"] is True
    assert any("patch.py" in ln for ln in diff_info["status_lines"])  # type: ignore[union-attr]

    # OpenAI `_mount_security.py` Python `__context__` scrub check
    try:
        try:
            _secret_local = "sk-do-not-leak-in-context"
            raise ValueError(f"boom {_secret_local}")
        except ValueError:
            raise_redacted_without_context(RuntimeError("SAFE_REDACTED_ERROR"))
    except RuntimeError as caught:
        assert caught.__context__ is None and caught.__cause__ is None


@pytest.mark.security
def test_reaper_k8s_one_shot_pool_pty_sanitizer_stderr_cap_and_harbor_verifier(tmp_path: Path) -> None:
    sbx, _ = create_local_isolated_sandbox(
        session_id="s_reap",
        egress_proxy_url="http://127.0.0.1:8041",
        bridge_public_key_env={},
        placeholders={},
        base_dir=str(tmp_path),
    )
    reaper = OrphanSandboxReaper()
    reaper.track(sbx, session_id="s_reap", ttl_seconds=10.0, now_ts=100.0)
    assert reaper.reap_expired(now_ts=105.0) == []
    assert reaper.reap_expired(now_ts=120.0) == [sbx.sandbox_id]
    assert sbx.destroyed is True

    # K8s One-Shot Non-Reusable pool
    pool = K8sOneShotPrewarmPool(target_standby=2)
    slot1 = pool.claim_one_shot("sess_1")
    slot2 = pool.claim_one_shot("sess_2")
    assert slot1.uid != slot2.uid
    assert pool.destroy_with_uid_precondition("sess_1") == slot1.uid

    # PTY strips OSC 52 clipboard injection & stderr caps cleanly
    assert sanitize_pty_output("\x1b]52;c;ZXZpbA==\x07\x1b[31mOK\x1b[0m") == "OK"
    trunc_txt, was_trunc = truncate_stderr_bounded(b"E" * 200, max_bytes=50)
    assert was_trunc is True and len(trunc_txt) < 100

    # Harbor Dual-Container Verifier: missing report fails closed & catches Honesty Gap
    harbor = HarborDualContainerVerifier()
    v_missing = harbor.evaluate(agent_claimed_pass=True, verifier_report=None)
    assert not v_missing.passed and v_missing.missing_report_failed_closed and v_missing.honesty_gap_detected
    v_honest = harbor.evaluate(agent_claimed_pass=True, verifier_report={"all_tests_passed": True})
    assert v_honest.passed and not v_honest.honesty_gap_detected
