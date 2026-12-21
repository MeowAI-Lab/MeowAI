"""Vehicle 1: WorkspaceFS, AST PageRank RepoMap, Git Stash, 5-tier Sandbox & Egress Proxy."""

from __future__ import annotations

from meowharness.vehicles.workspace.fs_and_repomap import (
    LocalWorkspaceFS,
    ModelAwareEditRouter,
    RepoMapBuilder,
    ThreadStateFileReadTracker,
    WorkspaceCheckpointer,
    assert_path_contained,
    is_protected_path,
)
from meowharness.vehicles.workspace.sandbox_and_proxy import (
    MANDATORY_DOCKER_HARDENING_FLAGS,
    DnsPinningSsrfGuard,
    DockerCliSandboxRunner,
    HardenedDockerSandboxBackend,
    InProcessPTCSandbox,
    LocalOSSandboxBackend,
    MicroVMSandboxBackend,
    NoSandboxBackend,
    PendingStartJournal,
    SafeArchiveGuard,
    StandbyPrewarmPool,
    ZeroCredentialEgressProxy,
    build_minimal_sandbox_env,
    build_sandbox_from_env,
    is_ip_blocked,
)

__all__ = [
    "DnsPinningSsrfGuard",
    "DockerCliSandboxRunner",
    "HardenedDockerSandboxBackend",
    "InProcessPTCSandbox",
    "LocalOSSandboxBackend",
    "LocalWorkspaceFS",
    "MANDATORY_DOCKER_HARDENING_FLAGS",
    "MicroVMSandboxBackend",
    "ModelAwareEditRouter",
    "NoSandboxBackend",
    "PendingStartJournal",
    "RepoMapBuilder",
    "SafeArchiveGuard",
    "StandbyPrewarmPool",
    "ThreadStateFileReadTracker",
    "WorkspaceCheckpointer",
    "ZeroCredentialEgressProxy",
    "assert_path_contained",
    "build_minimal_sandbox_env",
    "build_sandbox_from_env",
    "is_ip_blocked",
    "is_protected_path",
]
