"""MeowHarness: Pure Harness Enterprise Service Template (Minimal While Loop + 8 Heavy Vehicles)."""

from __future__ import annotations

from meowharness.core.loop import HarnessRunResult, PureHarnessLoop
from meowharness.core.session import FourModeRewindController, LiveTurnControl
from meowharness.domain.models import Message, PermissionMode, PermissionTier, Principal
from meowharness.surfaces import MeowHarnessService, build_mcp_server, create_app
from meowharness.vehicles.context.compaction import ContextCompactionEngine, GSSCContextBuilder
from meowharness.vehicles.extensibility.scaffolding import (
    FeatureItem,
    LongHorizonScaffolder,
    run_entropy_doc_gardening_check,
)
from meowharness.vehicles.extensibility.skills_mcp_rag import SkillActivateTool, SkillCatalog
from meowharness.vehicles.governance.hooks_and_plan import HookEngine, HookEvent, PlanModeController
from meowharness.vehicles.governance.policy_and_receipts import (
    GovernancePolicyEngine,
    ShellAstGuard,
)
from meowharness.vehicles.subagents.team_and_worktree import (
    FourPartSubagentBrief,
    SubagentRunner,
    WorktreeManager,
)
from meowharness.vehicles.verifier.harbor_runner import (
    HarborIsolatedVerifier,
    MultiStageStopVerifier,
)
from meowharness.vehicles.workspace.aci_tools import build_builtin_aci_tools
from meowharness.vehicles.workspace.fs_and_repomap import LocalWorkspaceFS, RepoMapBuilder
from meowharness.vehicles.workspace.sandbox_and_proxy import (
    CloudSandboxAdapter,
    InProcessPTCSandbox,
    LocalOSSandboxBackend,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "CloudSandboxAdapter",
    "ContextCompactionEngine",
    "FeatureItem",
    "FourModeRewindController",
    "FourPartSubagentBrief",
    "GSSCContextBuilder",
    "GovernancePolicyEngine",
    "HarborIsolatedVerifier",
    "HarnessRunResult",
    "HookEngine",
    "HookEvent",
    "InProcessPTCSandbox",
    "LiveTurnControl",
    "LocalOSSandboxBackend",
    "LocalWorkspaceFS",
    "LongHorizonScaffolder",
    "MeowHarnessService",
    "Message",
    "MultiStageStopVerifier",
    "PermissionMode",
    "PermissionTier",
    "PlanModeController",
    "Principal",
    "PureHarnessLoop",
    "RepoMapBuilder",
    "ShellAstGuard",
    "SkillActivateTool",
    "SkillCatalog",
    "SubagentRunner",
    "WorktreeManager",
    "build_builtin_aci_tools",
    "build_mcp_server",
    "create_app",
    "run_entropy_doc_gardening_check",
]
