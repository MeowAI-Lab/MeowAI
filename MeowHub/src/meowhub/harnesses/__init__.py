"""All 7 HarnessV1 adapters, permission cross-mapping, and Ed25519 bridge auth."""

from meowhub.harnesses.acp_openhands import (
    AcpOpenHandsAdapter,
    assert_separate_ide_origin,
    normalize_copilot_session_approval,
    validate_acp_install_source,
)
from meowhub.harnesses.base import (
    PERMISSION_MODE_CROSS_MAP,
    STANDARD_TOOL_REQUIRED_FIELDS,
    BaseHarnessV1Adapter,
    HarnessCapabilityError,
    HarnessSessionHandle,
    resolve_native_permission_config,
    validate_common_tool_superset,
)
from meowhub.harnesses.claude_code import ClaudeCodeAdapter, redact_claude_credentials_strip_refresh
from meowhub.harnesses.codex import CodexAdapter
from meowhub.harnesses.gemini_cli import GeminiCliAdapter
from meowhub.harnesses.meow_native import (
    MeowFlowAdapter,
    MeowHarnessAdapter,
    ScriptedHarnessAdapter,
)
from meowhub.harnesses.subprocess_bridge import (
    CliLaunchSpec,
    SubprocessCliHarnessBridge,
    build_cli_bridge_for_harness,
    build_scrubbed_cli_env,
)
from meowhub.models import HarnessKind

ADAPTER_REGISTRY: dict[HarnessKind, BaseHarnessV1Adapter] = {
    HarnessKind.CLAUDE_CODE: ClaudeCodeAdapter(),
    HarnessKind.CODEX: CodexAdapter(),
    HarnessKind.GEMINI_CLI: GeminiCliAdapter(),
    HarnessKind.ACP_OPENHANDS: AcpOpenHandsAdapter(),
    HarnessKind.MEOW_HARNESS: MeowHarnessAdapter(),
    HarnessKind.MEOW_FLOW: MeowFlowAdapter(),
    HarnessKind.SCRIPTED: ScriptedHarnessAdapter(),
}

__all__ = [
    "ADAPTER_REGISTRY",
    "PERMISSION_MODE_CROSS_MAP",
    "STANDARD_TOOL_REQUIRED_FIELDS",
    "AcpOpenHandsAdapter",
    "BaseHarnessV1Adapter",
    "ClaudeCodeAdapter",
    "CliLaunchSpec",
    "CodexAdapter",
    "GeminiCliAdapter",
    "HarnessCapabilityError",
    "HarnessSessionHandle",
    "MeowFlowAdapter",
    "MeowHarnessAdapter",
    "ScriptedHarnessAdapter",
    "SubprocessCliHarnessBridge",
    "assert_separate_ide_origin",
    "build_cli_bridge_for_harness",
    "build_scrubbed_cli_env",
    "normalize_copilot_session_approval",
    "redact_claude_credentials_strip_refresh",
    "resolve_native_permission_config",
    "validate_acp_install_source",
    "validate_common_tool_superset",
]
