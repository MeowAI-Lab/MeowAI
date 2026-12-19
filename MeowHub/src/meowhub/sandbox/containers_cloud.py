"""Hardened Docker, K8s One-Shot Prewarm Pool & 7-Backend Cloud Sandbox Matrix."""

from __future__ import annotations

import hashlib
import uuid
from collections import deque
from dataclasses import dataclass

from meowhub.models import SandboxBackendKind


@dataclass(frozen=True)
class SandboxBackendCapability:
    kind: SandboxBackendKind
    token_in_sandbox: bool
    supports_snapshot_resume: bool
    supports_egress_network_policy: bool
    isolation_tier: str


SANDBOX_BACKEND_MATRIX: dict[SandboxBackendKind, SandboxBackendCapability] = {
    SandboxBackendKind.LOCAL_ISOLATED: SandboxBackendCapability(
        SandboxBackendKind.LOCAL_ISOLATED, False, False, True, "process_env_and_proxy"
    ),
    SandboxBackendKind.OS_NATIVE: SandboxBackendCapability(
        SandboxBackendKind.OS_NATIVE, False, False, True, "bwrap_landlock_seatbelt"
    ),
    SandboxBackendKind.DOCKER: SandboxBackendCapability(
        SandboxBackendKind.DOCKER, False, True, True, "oci_container_hardened"
    ),
    SandboxBackendKind.K8S_POD_POOL: SandboxBackendCapability(
        SandboxBackendKind.K8S_POD_POOL, False, True, True, "k8s_pod_per_session_gvisor"
    ),
    SandboxBackendKind.E2B: SandboxBackendCapability(
        SandboxBackendKind.E2B, False, True, True, "firecracker_microvm"
    ),
    SandboxBackendKind.DAYTONA: SandboxBackendCapability(
        SandboxBackendKind.DAYTONA, False, True, True, "cloud_microvm"
    ),
    SandboxBackendKind.MODAL: SandboxBackendCapability(
        SandboxBackendKind.MODAL, False, True, True, "serverless_gvisor_microvm"
    ),
}


def build_hardened_docker_run_args(
    *,
    session_id: str,
    image: str,
    egress_proxy_network: str = "meowhub-egress-only",
    memory_mb: int = 1024,
    pids_limit: int = 64,
) -> dict[str, object]:
    """Generate hardened Docker spec (UID 10001, --read-only, --cap-drop ALL, enable_icc=false)."""
    container_name = f"mh-{hashlib.sha256(session_id.encode()).hexdigest()[:16]}"
    return {
        "container_name": container_name,
        "argv": [
            "docker",
            "run",
            "--rm",
            "--name",
            container_name,
            "--user",
            "10001:10001",  # Non-root UID (OpenHands / Agno standard)
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--pids-limit",
            str(pids_limit),
            "--memory",
            f"{memory_mb}m",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=64m",
            "--network",
            egress_proxy_network,
            image,
        ],
        "network_options": {"com.docker.network.bridge.enable_icc": "false"},
        "kill_process_on_timeout": True,
        "podman_info_sigkill_timeout_ms": 5000,
    }


@dataclass
class PrewarmedPodSlot:
    pod_name: str
    uid: str
    claimed: bool = False


class K8sOneShotPrewarmPool:
    """Strictly One-Shot Non-Reusable K8s Prewarm Pool (AgentScope `WorkspacePrewarmMixin` pattern).

    Guarantees ZERO cross-tenant reuse: once a prewarmed pod is claimed, it is removed from the
    pool and MUST be destroyed after session end using `V1Preconditions(uid=...)`.
    """

    def __init__(self, target_standby: int = 2) -> None:
        self.target_standby = max(1, target_standby)
        self._standby: deque[PrewarmedPodSlot] = deque()
        self._claimed: dict[str, PrewarmedPodSlot] = {}
        self._destroyed_uids: list[str] = []
        self.refill()

    def refill(self) -> int:
        added = 0
        while len(self._standby) < self.target_standby:
            uid = uuid.uuid4().hex
            pod_name = f"mh-sbx-{uid[:12]}"
            self._standby.append(PrewarmedPodSlot(pod_name=pod_name, uid=uid, claimed=False))
            added += 1
        return added

    def claim_one_shot(self, session_id: str) -> PrewarmedPodSlot:
        if not self._standby:
            self.refill()
        slot = self._standby.popleft()
        slot.claimed = True
        self._claimed[session_id] = slot
        return slot

    def destroy_with_uid_precondition(self, session_id: str) -> str | None:
        slot = self._claimed.pop(session_id, None)
        if slot is None:
            return None
        self._destroyed_uids.append(slot.uid)
        return slot.uid

    @property
    def standby_count(self) -> int:
        return len(self._standby)
