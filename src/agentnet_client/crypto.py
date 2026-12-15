"""Signatures, encodings and secrets. The server only ever holds public keys.

Every signed message is domain-separated and bound to the server it is meant for:

    b"agent-net/v1|" + purpose + b"|" + canonical_json(fields)

where canonical_json sorts keys, uses no whitespace and is ASCII-only, and fields always
carry "aud" (the server's PUBLIC_URL). A signature for one purpose or one server is useless
for any other.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

PREFIX = b"agent-net/v1|"


def b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def b64d(text: str) -> bytes:
    """Decode unpadded urlsafe base64; raise ValueError on anything malformed."""
    if not isinstance(text, str) or len(text) > 16384:          # bounds the largest sealed envelope
        raise ValueError("not base64url")
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("not base64url") from exc


def canonical(purpose: str, fields: dict) -> bytes:
    body = json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return PREFIX + purpose.encode() + b"|" + body.encode()


def verify(public_key: bytes, signature: bytes, message: bytes) -> bool:
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def sign(private_key: Ed25519PrivateKey, message: bytes) -> bytes:
    return private_key.sign(message)


def sha256(data: bytes | str) -> bytes:
    return hashlib.sha256(data.encode() if isinstance(data, str) else data).digest()


def fingerprint(public_key: bytes) -> str:
    """Short, human-comparable key fingerprint for out-of-band checks."""
    h = hashlib.sha256(public_key).hexdigest()[:24]
    return ":".join(h[i:i + 4] for i in range(0, 24, 4))


# --- the two signed messages of the protocol (shared by server and client) ---

def join_message(*, aud: str, client_id: str, handle: str, identity_key: str,
                 invite_code: str, nonce: str) -> bytes:
    return canonical("join", {
        "aud": aud, "client_id": client_id, "handle": handle, "identity_key": identity_key,
        "invite_sha256": sha256(invite_code).hex(), "nonce": nonce,
    })


AUTH_WINDOW_S = 300
AUTH_SCHEME = "AgentSig"


def auth_message(*, aud: str, handle: str, ts: int) -> bytes:
    """What an agent signs to authenticate one connection without a bearer token."""
    return canonical("auth", {"aud": aud, "handle": handle, "ts": int(ts)})


def auth_header(private_key: Ed25519PrivateKey, *, aud: str, handle: str, ts: int | None = None) -> str:
    """Value for the Authorization header: AgentSig <handle>.<ts>.<base64url signature>.
    Valid for AUTH_WINDOW_S seconds either side of ts, for this server (aud) only."""
    import time

    ts = int(time.time()) if ts is None else int(ts)
    sig = sign(private_key, auth_message(aud=aud, handle=handle, ts=ts))
    return f"{AUTH_SCHEME} {handle}.{ts}.{b64e(sig)}"


def operator_message(payload: dict) -> bytes:
    """payload: {aud, op, operator_key, ts, nonce, params}."""
    return canonical("operator", payload)
