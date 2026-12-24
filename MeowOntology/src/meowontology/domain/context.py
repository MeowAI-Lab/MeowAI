"""Server-verified caller context for strict tenant & ACL Pre-Filtering."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class OntologyContext:
    tenant_id: str
    user_id: str
    acl_roles: frozenset[str] = field(default_factory=lambda: frozenset({"public"}))

    def can_access_roles(self, required_roles: frozenset[str]) -> bool:
        if "admin" in self.acl_roles or "public" in required_roles:
            return True
        return bool(self.acl_roles & required_roles)
