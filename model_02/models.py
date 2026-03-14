"""
models.py — Data models for the Permit-based Auth system.

Concepts:
  Principal  — who is making the request (human or machine)
  Group      — a named set of principals (membership)
  Relation   — a named edge between principals/groups (e.g. "owns", "manages")
  Permit     — a signed JSON document granting access to workloads
  PermitRequest — the unsigned form submitted by a principal
"""

from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------

class PrincipalKind(str, Enum):
    HUMAN   = "human"
    MACHINE = "machine"   # service-account, CI runner, daemon, etc.


class PermitStatus(str, Enum):
    PENDING  = "pending"
    ACTIVE   = "active"
    EXPIRED  = "expired"
    REVOKED  = "revoked"


# ---------------------------------------------------------------------------
# Principal — who you are
# ---------------------------------------------------------------------------

@dataclass
class Principal:
    """
    The authenticated identity — human or machine.

    Fields
    ------
    id          : stable unique identifier  (e.g. "alice", "svc-deploy-prod")
    kind        : HUMAN | MACHINE
    display_name: friendly label
    attributes  : arbitrary key/value metadata (dept, team, org-unit, …)
    """
    id          : str
    kind        : PrincipalKind
    display_name: str
    attributes  : dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "id"          : self.id,
            "kind"        : self.kind.value,
            "display_name": self.display_name,
            "attributes"  : self.attributes,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Principal":
        return cls(
            id           = d["id"],
            kind         = PrincipalKind(d["kind"]),
            display_name = d["display_name"],
            attributes   = d.get("attributes", {}),
        )


# ---------------------------------------------------------------------------
# Group — membership
# ---------------------------------------------------------------------------

@dataclass
class Group:
    """
    A named collection of principal IDs.

    A principal may belong to many groups; groups can nest (sub_groups).
    Groups apply equally to humans and machines.

    Examples
    --------
    Group("platform-eng",  members={"alice", "svc-deploy"})
    Group("admin",         sub_groups={"platform-eng"})
    """
    id        : str
    display_name: str
    members   : set[str] = field(default_factory=set)   # principal IDs
    sub_groups: set[str] = field(default_factory=set)   # group IDs

    def to_dict(self) -> dict:
        return {
            "id"          : self.id,
            "display_name": self.display_name,
            "members"     : sorted(self.members),
            "sub_groups"  : sorted(self.sub_groups),
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Group":
        return cls(
            id           = d["id"],
            display_name = d["display_name"],
            members      = set(d.get("members", [])),
            sub_groups   = set(d.get("sub_groups", [])),
        )


# ---------------------------------------------------------------------------
# Relation — edges between principals / groups
# ---------------------------------------------------------------------------

@dataclass
class Relation:
    """
    A typed directed edge:  subject --[relation]--> object

    Subject and object may be principal IDs *or* group IDs.

    Examples
    --------
    Relation("alice",       "manages",    "bob")
    Relation("svc-deploy",  "deploys-to", "prod-cluster")
    Relation("platform-eng","owns",       "payment-service")
    """
    subject  : str
    relation : str
    object   : str
    metadata : dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "subject" : self.subject,
            "relation": self.relation,
            "object"  : self.object,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Relation":
        return cls(
            subject  = d["subject"],
            relation = d["relation"],
            object   = d["object"],
            metadata = d.get("metadata", {}),
        )


# ---------------------------------------------------------------------------
# PermitRequest — what you ask for
# ---------------------------------------------------------------------------

@dataclass
class PermitRequest:
    """
    Submitted by a principal to ask for access to workloads.

    workloads   : list of workload identifiers  (e.g. "db:prod", "k8s:deploy")
    permissions : fine-grained actions          (e.g. ["read", "write"])
    ttl_hours   : how long the permit should live (server may cap this)
    reason      : free-text justification
    """
    principal_id: str
    workloads   : list[str]
    permissions : list[str]
    ttl_hours   : int  = 8
    reason      : str  = ""

    def to_dict(self) -> dict:
        return {
            "principal_id": self.principal_id,
            "workloads"   : self.workloads,
            "permissions" : self.permissions,
            "ttl_hours"   : self.ttl_hours,
            "reason"      : self.reason,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "PermitRequest":
        return cls(
            principal_id = d["principal_id"],
            workloads    = d["workloads"],
            permissions  = d["permissions"],
            ttl_hours    = d.get("ttl_hours", 8),
            reason       = d.get("reason", ""),
        )


# ---------------------------------------------------------------------------
# Permit — the signed document
# ---------------------------------------------------------------------------

@dataclass
class Permit:
    """
    A server-signed permit document.  Analogous to an X.509 certificate
    but permit-based rather than key-based.

    permit_id   : random UUID
    principal   : snapshot of the authenticated principal
    groups      : group IDs the principal belongs to at issuance time
    relations   : relation edges relevant to this principal
    workloads   : granted workload identifiers
    permissions : granted actions on those workloads
    issued_at   : UTC datetime
    expires_at  : UTC datetime  (issued_at + ttl)
    status      : ACTIVE | EXPIRED | REVOKED
    signature   : hex-encoded HMAC-SHA256 over the canonical payload
    """
    permit_id  : str
    principal  : Principal
    groups     : list[str]
    relations  : list[Relation]
    workloads  : list[str]
    permissions: list[str]
    issued_at  : datetime
    expires_at : datetime
    status     : PermitStatus
    reason     : str
    signature  : str = ""

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def is_valid(self) -> bool:
        now = datetime.now(timezone.utc)
        return self.status == PermitStatus.ACTIVE and now < self.expires_at

    def to_payload_dict(self) -> dict:
        """Canonical, signable representation (no 'signature' field)."""
        return {
            "permit_id"  : self.permit_id,
            "principal"  : self.principal.to_dict(),
            "groups"     : sorted(self.groups),
            "relations"  : [r.to_dict() for r in self.relations],
            "workloads"  : sorted(self.workloads),
            "permissions": sorted(self.permissions),
            "issued_at"  : self.issued_at.isoformat(),
            "expires_at" : self.expires_at.isoformat(),
            "status"     : self.status.value,
            "reason"     : self.reason,
        }

    def to_dict(self) -> dict:
        d = self.to_payload_dict()
        d["signature"] = self.signature
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Permit":
        return cls(
            permit_id   = d["permit_id"],
            principal   = Principal.from_dict(d["principal"]),
            groups      = d["groups"],
            relations   = [Relation.from_dict(r) for r in d["relations"]],
            workloads   = d["workloads"],
            permissions = d["permissions"],
            issued_at   = datetime.fromisoformat(d["issued_at"]),
            expires_at  = datetime.fromisoformat(d["expires_at"]),
            status      = PermitStatus(d["status"]),
            reason      = d.get("reason", ""),
            signature   = d.get("signature", ""),
        )
