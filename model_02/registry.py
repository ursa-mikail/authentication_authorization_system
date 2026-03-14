"""
registry.py — In-memory store for Principals, Groups, Relations, and Permits.

In production swap the dicts for a database.  The Registry is intentionally
kept stateless between constructor calls so it is easy to replace.
"""

from __future__ import annotations
from typing import Optional

from models import Group, Permit, PermitStatus, Principal, Relation


class Registry:
    """
    Holds all identity data and issued permits.

    Thread-safety: not addressed here — wrap with a lock or use an RDBMS.
    """

    def __init__(self) -> None:
        self._principals : dict[str, Principal] = {}
        self._groups      : dict[str, Group]     = {}
        self._relations   : list[Relation]       = []
        self._permits     : dict[str, Permit]    = {}

    # ------------------------------------------------------------------
    # Principals
    # ------------------------------------------------------------------

    def register_principal(self, p: Principal) -> None:
        self._principals[p.id] = p

    def get_principal(self, pid: str) -> Optional[Principal]:
        return self._principals.get(pid)

    def list_principals(self) -> list[Principal]:
        return list(self._principals.values())

    # ------------------------------------------------------------------
    # Groups
    # ------------------------------------------------------------------

    def register_group(self, g: Group) -> None:
        self._groups[g.id] = g

    def get_group(self, gid: str) -> Optional[Group]:
        return self._groups.get(gid)

    def list_groups(self) -> list[Group]:
        return list(self._groups.values())

    def memberships_of(self, principal_id: str) -> list[str]:
        """
        Return all group IDs (including transitively nested ones) that
        contain this principal.
        """
        direct  = {g.id for g in self._groups.values() if principal_id in g.members}
        result  = set(direct)
        # BFS over sub_group nesting
        queue   = list(direct)
        while queue:
            gid = queue.pop()
            for parent in self._groups.values():
                if gid in parent.sub_groups and parent.id not in result:
                    result.add(parent.id)
                    queue.append(parent.id)
        return sorted(result)

    # ------------------------------------------------------------------
    # Relations
    # ------------------------------------------------------------------

    def add_relation(self, r: Relation) -> None:
        self._relations.append(r)

    def relations_for(self, principal_id: str) -> list[Relation]:
        """
        Return all relation edges where the principal (or one of its groups)
        is the subject.
        """
        groups = set(self.memberships_of(principal_id))
        return [
            r for r in self._relations
            if r.subject == principal_id or r.subject in groups
        ]

    def list_relations(self) -> list[Relation]:
        return list(self._relations)

    # ------------------------------------------------------------------
    # Permits
    # ------------------------------------------------------------------

    def store_permit(self, permit: Permit) -> None:
        self._permits[permit.permit_id] = permit

    def get_permit(self, permit_id: str) -> Optional[Permit]:
        return self._permits.get(permit_id)

    def list_permits_for(self, principal_id: str) -> list[Permit]:
        return [p for p in self._permits.values()
                if p.principal.id == principal_id]

    def revoke_permit(self, permit_id: str) -> bool:
        p = self._permits.get(permit_id)
        if p:
            p.status = PermitStatus.REVOKED
            return True
        return False

    def expire_stale_permits(self) -> int:
        """
        Mark all past-expiry ACTIVE permits as EXPIRED.
        Returns count of permits transitioned.
        """
        from datetime import datetime, timezone
        now   = datetime.now(timezone.utc)
        count = 0
        for p in self._permits.values():
            if p.status == PermitStatus.ACTIVE and now >= p.expires_at:
                p.status = PermitStatus.EXPIRED
                count   += 1
        return count
