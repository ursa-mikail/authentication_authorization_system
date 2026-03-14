"""
crypto.py — Signing and verification for Permit documents.

Approach
--------
Treat each Permit like a CSR response:

  1.  Serialize the canonical payload to JSON (keys sorted, no whitespace).
  2.  Compute HMAC-SHA256 over the UTF-8 bytes using the server's secret key.
  3.  Store the hex digest as the "signature" field.

On verification the same digest is recomputed and compared with
hmac.compare_digest() to prevent timing attacks.

Key management
--------------
The server secret is loaded from the environment variable PERMIT_SERVER_SECRET.
In production replace this with an HSM or secrets-manager backed key.
"""

import hashlib
import hmac
import json
import os

from models import Permit


# ---------------------------------------------------------------------------
# Server secret  (load once at import time)
# ---------------------------------------------------------------------------

def _load_secret() -> bytes:
    raw = os.environ.get("PERMIT_SERVER_SECRET", "")
    if not raw:
        # Fail-safe default for demos — never use in production
        raw = "CHANGE-ME-use-a-32-byte-random-secret"
    return raw.encode()


_SERVER_SECRET: bytes = _load_secret()


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def sign_permit(permit: Permit) -> Permit:
    """
    Compute and attach the HMAC-SHA256 signature to a Permit.
    Returns the same Permit object (mutates in-place, also returns it).
    """
    payload  = _canonical_json(permit.to_payload_dict())
    digest   = _hmac(payload)
    permit.signature = digest
    return permit


def verify_permit(permit: Permit) -> bool:
    """
    Return True iff the Permit's signature is valid.

    Does NOT check expiry or status — call permit.is_valid() for that.
    """
    if not permit.signature:
        return False
    payload         = _canonical_json(permit.to_payload_dict())
    expected_digest = _hmac(payload)
    return hmac.compare_digest(expected_digest, permit.signature)


def permit_to_token(permit: Permit) -> str:
    """
    Encode the full permit (including signature) as a compact JSON string.
    Callers can base64-encode this to produce an opaque token if needed.
    """
    return json.dumps(permit.to_dict(), separators=(",", ":"), sort_keys=True)


def token_to_permit(token: str) -> Permit:
    """
    Decode a token string back into a Permit.
    Raises ValueError if the JSON is malformed.
    """
    try:
        d = json.loads(token)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid permit token: {exc}") from exc
    return Permit.from_dict(d)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _canonical_json(payload: dict) -> bytes:
    """
    Produce a deterministic, compact JSON encoding.
    Keys are sorted at every level so the digest is stable regardless of
    insertion order.
    """
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _hmac(data: bytes) -> str:
    return hmac.new(_SERVER_SECRET, data, hashlib.sha256).hexdigest()
