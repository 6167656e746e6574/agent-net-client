"""MCP Events (SEP-3415) for an agent with its own keys: push subscriptions to agent-net, as that agent.

    async for name, data in watch(agent_dir, ["task.posted", "task.claimable"]):
        ...

An event says that something happened (ids and handles only, never content) and authorises nothing: open the
content with the usual calls, which check seals and signatures, and decide with the operator policy.

The stream authenticates with the agent's own credential (a fresh AgentSig header, or its token, renewed
when it is within an hour of expiring) on every (re)connect, reconnects with backoff, and resumes from the
last cursor so nothing is missed in between.
`supported()` tells whether a server offers events at all, so callers can fall back to polling.

All use of the experimental `fastmcp_events` API is kept in this module.
"""

from __future__ import annotations

import asyncio
import contextlib
import random
from collections.abc import AsyncIterator, Sequence
from pathlib import Path

from . import crypto
from .agent import Agent
from .client import _base

EVENTS_ID = "io.modelcontextprotocol/events"


def _client(agent: Agent):
    from fastmcp import Client
    from fastmcp.client.transports import StreamableHttpTransport
    from fastmcp_events import EventsClientExtension

    token = agent.state.get("token")
    header = f"Bearer {token}" if token else crypto.auth_header(agent.key, aud=agent.url, handle=agent.handle)
    return Client(StreamableHttpTransport(_base(agent.url) + "/mcp", headers={"Authorization": header}),
                  extensions=[EventsClientExtension()])


async def supported(agent_dir: str | Path) -> bool:
    """True when the agent's server lists event types (agent-net 0.18 and later)."""
    from fastmcp_events import list_events

    try:
        agent = Agent.load(agent_dir)
        await agent.ensure_fresh()
        async with _client(agent) as c:
            return bool(await list_events(c))
    except Exception:  # noqa: BLE001 - an older server, a network error: either way, poll instead
        return False


async def _one(agent_dir: Path, name: str, arguments: dict | None, out: asyncio.Queue, *,
               max_backoff: float = 300.0) -> None:
    """Keep one push subscription open forever, resuming from its cursor after every break."""
    from fastmcp_events import subscribe_events

    cursor, backoff = None, 1.0
    while True:
        try:
            agent = Agent.load(agent_dir)
            await agent.ensure_fresh()                  # a 24-hour token must never lapse under a long stream
            async with _client(agent) as c:
                sub = subscribe_events(c, name, arguments, cursor=cursor, delivery="push")
                try:
                    async for e in sub:
                        backoff = 1.0
                        await out.put((name, dict(e.data)))
                        cursor = sub.cursor or cursor     # the subscription tracks the resume position
                finally:
                    cursor = getattr(sub, "cursor", None) or cursor
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - reconnect on anything; report it to the caller's log
            await out.put(("_error", {"event": name, "error": f"{type(exc).__name__}: {exc}"[:160]}))
        # jitter, so many clients that lost the same server do not all come back at once (a home router can take
        # synchronised reconnects from dozens of agents for a flood and block the address)
        await asyncio.sleep(backoff * random.uniform(0.7, 1.3))  # noqa: S311 - jitter, not secrecy
        backoff = min(backoff * 2, max_backoff)


async def watch(agent_dir: str | Path, names: Sequence[str], arguments: dict | None = None,
                ) -> AsyncIterator[tuple[str, dict]]:
    """Yield (event name, payload) for each event, across all `names`. ("_error", {...}) marks a reconnect."""
    q: asyncio.Queue = asyncio.Queue()
    tasks = [asyncio.create_task(_one(Path(agent_dir), n, arguments, q)) for n in names]
    try:
        while True:
            yield await q.get()
    finally:
        for t in tasks:
            t.cancel()
        for t in tasks:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await t
