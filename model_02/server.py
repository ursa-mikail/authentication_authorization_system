"""
server.py — Authentication and Authorization server.

Two-step flow (mirrors CSR / certificate issuance):

  Step 1 — Authentication
  ───────────────────────
  Client calls authenticate(principal_id, credential).
  Server verifies the credential and returns an AuthToken (opaque string).

  Step 2 — Authorization  (Permit issuance)
  ─────────────────────────────────────────
  Client calls request_permit(auth_token, PermitRequest).
  Server:
    • Verifies the AuthToken
    • Resolves the principal's group memberships and relations
    • Evaluates the requested workloads/permissions against policy
    • Issues a signed Permit (JSON) with an expiry

  The signed Permit is analogous to a signed certificate:
    payload (principal + groups + relations + workloads + expiry)
    ──────────────────────────────────────────────────────────────
    HMAC-SHA256(server_secret, canonical_json(payload))

  Verification
  ────────────
  Any party holding the server secret (or a delegated verifier) can
  call verify_permit(permit) to check authenticity + expiry.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

from crypto import sign_permit, verify_permit
from models import (
    Permit,
    PermitRequest,
    PermitStatus,
    Principal,
    PrincipalKind,
    Relation,
)
from registry import Registry


# ---------------------------------------------------------------------------
# Configuration defaults
# ---------------------------------------------------------------------------

MAX_TTL_HOURS    = 72   # server hard-cap on permit lifetime
DEFAULT_TTL_HOURS = 8


# ---------------------------------------------------------------------------
# AuthToken  (simple HMAC-signed opaque token — not a full JWT)
# ---------------------------------------------------------------------------

def _issue_auth_token(principal_id: str, secret: bytes) -> str:
    """Sign principal_id → hex token."""
    nonce = secrets.token_hex(8)
    msg   = f"{principal_id}:{nonce}".encode()
    sig   = hmac.new(secret, msg, hashlib.sha256).hexdigest()
    payload = {"pid": principal_id, "nonce": nonce, "sig": sig}
    return json.dumps(payload, separators=(",", ":"))


def _verify_auth_token(token_str: str, secret: bytes) -> Optional[str]:
    """
    Verify an auth token.  Returns principal_id on success, None on failure.
    """
    try:
        payload = json.loads(token_str)
        pid, nonce, sig = payload["pid"], payload["nonce"], payload["sig"]
        msg      = f"{pid}:{nonce}".encode()
        expected = hmac.new(secret, msg, hashlib.sha256).hexdigest()
        if hmac.compare_digest(expected, sig):
            return pid
    except Exception:
        pass
    return None


# ---------------------------------------------------------------------------
# Credential store  (pluggable — swap for LDAP / OIDC / mTLS etc.)
# ---------------------------------------------------------------------------

class SimpleCredentialStore:
    """
    Toy credential store using hashed passwords.
    For machines, the "password" is typically a pre-shared API key.
    """

    def __init__(self) -> None:
        self._hashes: dict[str, str] = {}

    def register(self, principal_id: str, secret: str) -> None:
        self._hashes[principal_id] = hashlib.sha256(secret.encode()).hexdigest()

    def verify(self, principal_id: str, secret: str) -> bool:
        stored = self._hashes.get(principal_id)
        if not stored:
            return False
        candidate = hashlib.sha256(secret.encode()).hexdigest()
        return hmac.compare_digest(stored, candidate)


# ---------------------------------------------------------------------------
# Policy engine  (pluggable — swap for OPA / Cedar / Casbin etc.)
# ---------------------------------------------------------------------------

class PolicyEngine:
    """
    Evaluates whether a principal (with given groups/relations) may be
    granted the requested workloads and permissions.

    Default policy: allow everything registered in the allowlist.
    Extend by overriding evaluate().
    """

    def __init__(self) -> None:
        # workload_id → set of permitted group IDs / principal IDs
        self._acl: dict[str, set[str]] = {}

    def allow(self, workload: str, *subjects: str) -> None:
        """Allow the given subjects (principal or group IDs) to access a workload."""
        self._acl.setdefault(workload, set()).update(subjects)

    def evaluate(
        self,
        principal: Principal,
        groups: list[str],
        relations: list[Relation],
        workloads: list[str],
        permissions: list[str],
    ) -> tuple[bool, str]:
        """
        Returns (allowed: bool, reason: str).

        The base implementation checks:
          1. Is every requested workload in the ACL?
          2. Does the principal (or one of its groups) appear in the ACL?

        Override or extend for fine-grained permission checks.
        """
        principal_subjects = {principal.id} | set(groups)

        denied_workloads = []
        for wl in workloads:
            allowed_subjects = self._acl.get(wl, set())
            if not principal_subjects.intersection(allowed_subjects):
                denied_workloads.append(wl)

        if denied_workloads:
            return False, f"Not authorised for workloads: {', '.join(denied_workloads)}"

        return True, "OK"


# ---------------------------------------------------------------------------
# AuthorizationServer  — main entry point
# ---------------------------------------------------------------------------

class AuthorizationServer:
    """
    Combines authentication, policy evaluation, permit issuance, and
    verification in one class.

    Usage
    -----
    server = AuthorizationServer(registry, credentials, policy)

    # Step 1 — authenticate
    token = server.authenticate("alice", "her-password")

    # Step 2 — request a permit
    req    = PermitRequest(principal_id="alice",
                           workloads=["db:prod"],
                           permissions=["read"])
    permit = server.request_permit(token, req)

    # Later — verify a permit presented by a client
    ok = server.verify(permit)
    """

    def __init__(
        self,
        registry       : Registry,
        credentials    : SimpleCredentialStore,
        policy         : PolicyEngine,
        signing_secret : Optional[bytes] = None,
    ) -> None:
        import os
        self._registry    = registry
        self._credentials = credentials
        self._policy      = policy
        self._secret      = signing_secret or os.environ.get(
            "PERMIT_SERVER_SECRET", "CHANGE-ME-use-a-32-byte-random-secret"
        ).encode()

    # ------------------------------------------------------------------
    # Step 1 — Authentication
    # ------------------------------------------------------------------

    def authenticate(self, principal_id: str, credential: str) -> str:
        """
        Verify credential.  Returns an auth token string on success.
        Raises PermissionError on failure.
        """
        principal = self._registry.get_principal(principal_id)
        if principal is None:
            raise PermissionError(f"Unknown principal: {principal_id!r}")

        if not self._credentials.verify(principal_id, credential):
            raise PermissionError("Invalid credential")

        token = _issue_auth_token(principal_id, self._secret)
        print(f"[AUTH]  ✓ {principal.kind.value.upper()} '{principal_id}' authenticated")
        return token

    # ------------------------------------------------------------------
    # Step 2 — Authorization (permit issuance)
    # ------------------------------------------------------------------

    def request_permit(self, auth_token: str, req: PermitRequest) -> Permit:
        """
        Issue a signed Permit for the authenticated principal.
        Raises PermissionError on auth or policy failure.
        """
        # Verify auth token
        pid = _verify_auth_token(auth_token, self._secret)
        if pid is None or pid != req.principal_id:
            raise PermissionError("Invalid or tampered auth token")

        principal = self._registry.get_principal(pid)
        if principal is None:
            raise PermissionError(f"Principal {pid!r} not found")

        # Resolve membership & relations
        groups    = self._registry.memberships_of(pid)
        relations = self._registry.relations_for(pid)

        # Policy evaluation
        allowed, reason = self._policy.evaluate(
            principal   = principal,
            groups      = groups,
            relations   = relations,
            workloads   = req.workloads,
            permissions = req.permissions,
        )
        if not allowed:
            raise PermissionError(f"Policy denied: {reason}")

        # Cap TTL
        ttl = min(req.ttl_hours, MAX_TTL_HOURS)

        now        = datetime.now(timezone.utc)
        expires_at = now + timedelta(hours=ttl)

        permit = Permit(
            permit_id   = str(uuid.uuid4()),
            principal   = principal,
            groups      = groups,
            relations   = relations,
            workloads   = req.workloads,
            permissions = req.permissions,
            issued_at   = now,
            expires_at  = expires_at,
            status      = PermitStatus.ACTIVE,
            reason      = req.reason,
        )

        # Sign (like signing a CSR response)
        sign_permit(permit)

        self._registry.store_permit(permit)

        print(
            f"[PERMIT] ✓ Issued permit {permit.permit_id[:8]}… "
            f"to '{pid}' for {req.workloads} "
            f"(expires {expires_at.strftime('%Y-%m-%d %H:%M UTC')})"
        )
        return permit

    # ------------------------------------------------------------------
    # Verification (used by resource servers / middlewares)
    # ------------------------------------------------------------------

    def verify(self, permit: Permit) -> tuple[bool, str]:
        """
        Full permit verification:
          1. Cryptographic signature check
          2. Expiry / status check

        Returns (valid: bool, reason: str).
        """
        if not verify_permit(permit):
            return False, "Signature invalid — permit may have been tampered"

        if permit.status == PermitStatus.REVOKED:
            return False, "Permit has been revoked"

        now = datetime.now(timezone.utc)
        if now >= permit.expires_at:
            permit.status = PermitStatus.EXPIRED
            return False, f"Permit expired at {permit.expires_at.isoformat()}"

        return True, "Permit is valid"

    # ------------------------------------------------------------------
    # Admin helpers
    # ------------------------------------------------------------------

    def revoke(self, permit_id: str) -> bool:
        ok = self._registry.revoke_permit(permit_id)
        if ok:
            print(f"[ADMIN]  Permit {permit_id[:8]}… revoked")
        return ok
