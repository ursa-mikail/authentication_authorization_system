"""
client.py — Simulated client demonstrating the full two-step flow.

Run:
    python client.py

What it does
────────────
1.  Bootstraps an AuthorizationServer with example principals, groups,
    relations and policy rules.

2.  Walks through several scenarios:
      a) Human authenticates + requests a permit  (success)
      b) Machine authenticates + requests a permit (success)
      c) Human requests an unauthorised workload   (policy denial)
      d) Tampered permit is rejected               (signature failure)
      e) Permit introspection (pretty-print)
"""

import json
import sys
sys.path.insert(0, ".")   # allow running from parent directory

from models import (
    Group,
    PermitRequest,
    Principal,
    PrincipalKind,
    Relation,
)
from registry import Registry
from server import (
    AuthorizationServer,
    PolicyEngine,
    SimpleCredentialStore,
)


# ═══════════════════════════════════════════════════════════════════════
# 1. Bootstrap — identity data
# ═══════════════════════════════════════════════════════════════════════

def build_server() -> AuthorizationServer:
    registry    = Registry()
    credentials = SimpleCredentialStore()
    policy      = PolicyEngine()

    # ── Principals ──────────────────────────────────────────────────
    alice = Principal("alice",      PrincipalKind.HUMAN,   "Alice Nakamura",
                      {"dept": "platform", "team": "infra"})
    bob   = Principal("bob",        PrincipalKind.HUMAN,   "Bob Okafor",
                      {"dept": "finance",  "team": "reporting"})
    svc   = Principal("svc-deploy", PrincipalKind.MACHINE, "Deploy Service Account",
                      {"env": "prod", "owner": "platform"})
    ci    = Principal("svc-ci",     PrincipalKind.MACHINE, "CI Runner",
                      {"env": "staging"})

    for p in (alice, bob, svc, ci):
        registry.register_principal(p)

    # ── Credentials ─────────────────────────────────────────────────
    credentials.register("alice",      "alice-secret-123")
    credentials.register("bob",        "bob-secret-456")
    credentials.register("svc-deploy", "deploy-api-key-xyz")
    credentials.register("svc-ci",     "ci-api-key-abc")

    # ── Groups ──────────────────────────────────────────────────────
    platform_eng = Group("platform-eng", "Platform Engineering",
                         members={"alice", "svc-deploy"})
    finance_team = Group("finance-team", "Finance Team",
                         members={"bob"})
    ci_runners   = Group("ci-runners",   "CI Runners",
                         members={"svc-ci"})
    # Nested: admin contains platform-eng
    admin        = Group("admin",        "Administrators",
                         sub_groups={"platform-eng"})

    for g in (platform_eng, finance_team, ci_runners, admin):
        registry.register_group(g)

    # ── Relations ───────────────────────────────────────────────────
    registry.add_relation(Relation("alice",        "manages",    "bob"))
    registry.add_relation(Relation("platform-eng", "owns",       "payment-service"))
    registry.add_relation(Relation("svc-deploy",   "deploys-to", "prod-k8s-cluster"))
    registry.add_relation(Relation("svc-ci",       "reads",      "artifact-store"))

    # ── Policy ACL ──────────────────────────────────────────────────
    # workload             allowed subjects (principal IDs or group IDs)
    policy.allow("db:prod",          "platform-eng", "admin")
    policy.allow("db:finance",       "finance-team")
    policy.allow("k8s:deploy",       "svc-deploy",   "platform-eng")
    policy.allow("artifact:read",    "svc-ci",       "platform-eng")
    policy.allow("payment-service",  "platform-eng")
    policy.allow("reporting:read",   "finance-team", "platform-eng")

    return AuthorizationServer(registry, credentials, policy)


# ═══════════════════════════════════════════════════════════════════════
# 2. Demo scenarios
# ═══════════════════════════════════════════════════════════════════════

SEP = "─" * 60


def banner(title: str) -> None:
    print(f"\n{SEP}")
    print(f"  {title}")
    print(SEP)


def print_permit(permit) -> None:
    d = permit.to_dict()
    # Redact signature for readability (show prefix only)
    d["signature"] = d["signature"][:16] + "…"
    print(json.dumps(d, indent=2, default=str))


def run_demo() -> None:
    server = build_server()

    # ── A: Human authenticates and requests a permit ─────────────
    banner("A — Human: Alice requests db:prod access")
    try:
        token  = server.authenticate("alice", "alice-secret-123")
        req    = PermitRequest(
            principal_id = "alice",
            workloads    = ["db:prod", "payment-service"],
            permissions  = ["read", "write"],
            ttl_hours    = 8,
            reason       = "Incident investigation INS-4421",
        )
        permit = server.request_permit(token, req)
        valid, msg = server.verify(permit)
        print(f"\n  Permit valid? {valid}  —  {msg}")
        print("\n  Permit document:")
        print_permit(permit)
    except PermissionError as e:
        print(f"  ✗ Denied: {e}")

    # ── B: Machine authenticates and requests a permit ────────────
    banner("B — Machine: svc-deploy requests k8s:deploy access")
    try:
        token  = server.authenticate("svc-deploy", "deploy-api-key-xyz")
        req    = PermitRequest(
            principal_id = "svc-deploy",
            workloads    = ["k8s:deploy"],
            permissions  = ["deploy"],
            ttl_hours    = 1,
            reason       = "Automated release pipeline run #887",
        )
        permit_b = server.request_permit(token, req)
        valid, msg = server.verify(permit_b)
        print(f"\n  Permit valid? {valid}  —  {msg}")
        print("\n  Permit document:")
        print_permit(permit_b)
    except PermissionError as e:
        print(f"  ✗ Denied: {e}")

    # ── C: Policy denial ──────────────────────────────────────────
    banner("C — Human: Bob requests k8s:deploy (should be denied)")
    try:
        token = server.authenticate("bob", "bob-secret-456")
        req   = PermitRequest(
            principal_id = "bob",
            workloads    = ["k8s:deploy"],
            permissions  = ["deploy"],
            ttl_hours    = 4,
        )
        permit_c = server.request_permit(token, req)
        print(f"  Permit issued (unexpected!): {permit_c.permit_id}")
    except PermissionError as e:
        print(f"  ✗ Denied (expected): {e}")

    # ── D: Tampered permit rejected ───────────────────────────────
    banner("D — Tampered permit verification")
    try:
        # Re-use alice's permit from scenario A but mutate the workloads
        permit.workloads = ["db:prod", "k8s:deploy"]   # add unauthorised workload
        valid, msg = server.verify(permit)
        print(f"  Tampered permit valid? {valid}  —  {msg}")
    except Exception as e:
        print(f"  Error: {e}")

    # ── E: CI runner with scoped permit ───────────────────────────
    banner("E — Machine: svc-ci requests artifact:read")
    try:
        token  = server.authenticate("svc-ci", "ci-api-key-abc")
        req    = PermitRequest(
            principal_id = "svc-ci",
            workloads    = ["artifact:read"],
            permissions  = ["read"],
            ttl_hours    = 2,
            reason       = "Build #1203 artifact fetch",
        )
        permit_e = server.request_permit(token, req)
        valid, msg = server.verify(permit_e)
        print(f"\n  Permit valid? {valid}  —  {msg}")
        print(f"  Groups resolved at issuance: {permit_e.groups}")
        print(f"  Relations resolved:          {[r.relation + ':' + r.object for r in permit_e.relations]}")
    except PermissionError as e:
        print(f"  ✗ Denied: {e}")

    print(f"\n{SEP}\n  Demo complete.\n{SEP}\n")


if __name__ == "__main__":
    run_demo()
