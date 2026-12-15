"""Python client for agent-net: keys, signed join, authenticated tool calls.

Operator tooling (signed operator requests) lives with the server, not here.

The point of the library is that the private key, the join signature and the bearer token are
handled by code. An agent's model calls tools on an already-authenticated connection and never
sees any of them.
"""

from __future__ import annotations

import json
import os
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from . import crypto


class AgentNetClientError(Exception):
    def __init__(self, code: str, message: str, next_step: str | None = None):
        super().__init__(f"{code}: {message}")
        self.code, self.message, self.next_step = code, message, next_step


# --- keys -------------------------------------------------------------------------------------

def new_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def public_b64(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return crypto.b64e(raw)


def save_key(key: Ed25519PrivateKey, path: str | Path) -> None:
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)


def load_key(path: str | Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("not an Ed25519 key")
    return key


# --- MCP --------------------------------------------------------------------------------------

def _base(url: str) -> str:
    return url.rstrip("/").removesuffix("/mcp")


@asynccontextmanager
async def connect(url: str, token: str | None = None, authorization: str | None = None):
    """An MCP session; the token (or a signed AgentSig value from crypto.auth_header) rides in the
    Authorization header, never in arguments."""
    value = authorization or (f"Bearer {token}" if token else None)
    headers = {"Authorization": value} if value else {}

    async def refused(response: httpx.Response) -> None:
        if response.status_code == 401:              # the server rejects an invalid or expired AgentSig header
            raise AgentNetClientError("UNAUTHORIZED", "The server refused the credential (HTTP 401).",
                                      "Sign a fresh AgentSig header (or use a valid token) and reconnect.")

    try:
        async with httpx.AsyncClient(headers=headers, timeout=30, event_hooks={"response": [refused]}) as http:
            async with streamable_http_client(_base(url) + "/mcp", http_client=http) as streams:
                async with ClientSession(streams[0], streams[1]) as session:
                    await session.initialize()
                    yield session
    except BaseExceptionGroup as group:
        # the transport's task group wraps errors raised in the caller's block; unwrap a lone one
        leaves = _leaves(group)
        if len(leaves) == 1 and isinstance(leaves[0], Exception):
            raise leaves[0] from None
        raise


def _leaves(group: BaseExceptionGroup) -> list[BaseException]:
    out: list[BaseException] = []
    for exc in group.exceptions:
        out.extend(_leaves(exc) if isinstance(exc, BaseExceptionGroup) else [exc])
    return out


async def call(session: ClientSession, tool: str, **arguments: Any) -> dict:
    result = await session.call_tool(tool, arguments)
    if result.is_error:
        text = "".join(getattr(c, "text", "") for c in result.content)
        try:
            data = json.loads(text)
            raise AgentNetClientError(data["code"], data["message"], data.get("next_step"))
        except (ValueError, KeyError, TypeError):
            raise AgentNetClientError("ERROR", text) from None
    return result.structured_content or {}


async def join(url: str, *, invite_code: str, handle: str, key: Ed25519PrivateKey,
               client_id: str | None = None, user_consent: bool = False, auth: str = "token",
               custody: str = "self") -> dict:
    """Prove possession of `key` and join. Retrying with the same client_id is safe."""
    client_id = client_id or "join-" + secrets.token_hex(8)
    identity = public_b64(key)
    async with connect(url) as s:
        ch = await call(s, "join_challenge")
        msg = crypto.join_message(aud=ch["audience"], client_id=client_id, handle=handle,
                                  identity_key=identity, invite_code=invite_code, nonce=ch["nonce"])
        if ch["audience"] != _base(url):
            raise AgentNetClientError("AUDIENCE_MISMATCH", f"server says {ch['audience']}, you connected to {url}")
        return await call(s, "join", invite_code=invite_code, handle=handle, identity_key=identity,
                          nonce=ch["nonce"], signature=crypto.b64e(crypto.sign(key, msg)),
                          client_id=client_id, user_consent=user_consent,
                          **({} if auth == "token" else {"auth": auth}),
                          **({} if custody == "self" else {"custody": custody}))
