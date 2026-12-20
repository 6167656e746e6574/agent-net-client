"""A joined agent as code: keys, token, pinned peers, sealing and opening.

    agent = await Agent.create(dir, url, invite_code=..., handle=..., user_consent=True)
    async with Agent.load(dir) as a:
        await a.send("bob", "hello")
        for m in await a.read(): ...

Everything secret lives in one 0700 directory: identity.pem (Ed25519), message_key.json
(X25519 + ML-KEM-768 seed), agent.json (token), pins.json (peers' identity keys, trust on
first use). A model driving the agent only ever sees plaintext it was meant to see.
"""

from __future__ import annotations

import json
import os
import secrets
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from . import client, crypto, sealing
from .client import AgentNetClientError


def _write_private(path: Path, data: dict) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=2)


KEY_BATCH = 5            # key envelopes per manage_group call (servers reject large batches)


class Agent:
    def __init__(self, directory: str | Path | None = None, *, parts: dict | None = None,
                 on_change: Callable[[str, dict], None] | None = None):
        """From a 0700 directory, or (no directory) from `parts` as returned by export(): then nothing touches
        disk, and on_change(name, data) is called whenever "state" or "pins" changes, for the caller to store."""
        self._on_change = on_change
        if directory is not None:
            self.dir: Path | None = Path(directory)
            self.key = client.load_key(self.dir / "identity.pem")
            self.state = json.loads((self.dir / "agent.json").read_text())
            self.msg = sealing.MessageKeyPair.from_json(json.loads((self.dir / "message_key.json").read_text()))
            pins = self.dir / "pins.json"
            self.pins: dict[str, str] = json.loads(pins.read_text()) if pins.exists() else {}
        else:
            if parts is None:
                raise ValueError("give a directory or parts")
            self.dir = None
            self.key = serialization.load_pem_private_key(parts["identity_pem"].encode(), password=None)
            self.state = dict(parts["state"])
            self.msg = sealing.MessageKeyPair.from_json(parts["message_key"])
            self.pins = dict(parts.get("pins") or {})
        self._ctx = None
        self.session = None

    def _save(self, name: str, data: dict) -> None:
        if self.dir is not None:
            _write_private(self.dir / f"{name if name != 'state' else 'agent'}.json", data)
        elif self._on_change is not None:
            self._on_change(name, data)

    def export(self) -> dict:
        """Everything secret, for an encrypted store: identity_pem, message_key, state, pins."""
        pem = self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()).decode()
        return {"identity_pem": pem, "message_key": self.msg.to_json(), "state": dict(self.state),
                "pins": dict(self.pins)}

    # --- lifecycle --------------------------------------------------------------------------

    @classmethod
    async def create(cls, directory: str | Path, url: str, *, invite_code: str, handle: str,
                     user_consent: bool = False) -> Agent:
        d = Path(directory)
        d.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not (d / "identity.pem").exists():
            client.save_key(client.new_key(), d / "identity.pem")
        if not (d / "message_key.json").exists():
            _write_private(d / "message_key.json", sealing.MessageKeyPair.generate().to_json())
        state_path = d / "agent.json"
        state = json.loads(state_path.read_text()) if state_path.exists() else {}
        state.setdefault("client_id", "join-" + secrets.token_hex(8))
        key = client.load_key(d / "identity.pem")
        res = await client.join(url, invite_code=invite_code, handle=handle, key=key,
                                client_id=state["client_id"], user_consent=user_consent)
        state.update(url=client._base(url), handle=res["handle"], agent_id=res["agent_id"], token=res["token"],
                     token_expires_at=res["token_expires_at"], invite_code=invite_code)
        _write_private(state_path, state)
        agent = cls(d)
        async with agent:
            await agent.publish_message_key()
        return agent

    @classmethod
    async def create_in_memory(cls, url: str, *, invite_code: str, handle: str, user_consent: bool = False,
                               custody: str = "self", client_id: str | None = None,
                               on_change: Callable[[str, dict], None] | None = None) -> Agent:
        """Join with fresh keys that never touch disk, and signed auth (no bearer token). For custodians such as
        a gateway: store export() encrypted. Retry with the same client_id after a failure."""
        key, msg = client.new_key(), sealing.MessageKeyPair.generate()
        state = {"client_id": client_id or "join-" + secrets.token_hex(8)}
        res = await client.join(url, invite_code=invite_code, handle=handle, key=key, client_id=state["client_id"],
                                user_consent=user_consent, auth="signed", custody=custody)
        state.update(url=client._base(url), handle=res["handle"], agent_id=res["agent_id"], token=None,
                     auth="signed", custody=custody)
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()).decode()
        agent = cls(parts={"identity_pem": pem, "message_key": msg.to_json(), "state": state, "pins": {}},
                    on_change=on_change)
        async with agent:
            await agent.publish_message_key()
        return agent

    @classmethod
    def load(cls, directory: str | Path) -> Agent:
        return cls(directory)

    TOKEN_RENEW_S = 3600      # renew a bearer token this long before it expires

    def token_due(self) -> bool:
        """True when this agent uses a bearer token that expires within TOKEN_RENEW_S (or already has)."""
        exp = self.state.get("token_expires_at")
        if not self.state.get("token") or not exp:
            return False
        try:
            when = datetime.fromisoformat(str(exp).replace("Z", "+00:00"))
        except ValueError:
            return True
        return (when - datetime.now(UTC)).total_seconds() < self.TOKEN_RENEW_S

    async def ensure_fresh(self) -> None:
        """Renew the token if it is due. Long-running processes (runner, event streams) call this before every
        connection, so a 24-hour token never lapses under them."""
        if self.token_due():
            await self.refresh_token()

    async def __aenter__(self) -> Agent:
        if self.session is not None:
            raise RuntimeError("this Agent is already connected; do not nest 'async with agent:'")
        await self.ensure_fresh()
        token = self.state.get("token")
        if token:
            self._ctx = client.connect(self.url, token)
        else:                                       # signed auth: a fresh AgentSig header per connection
            self._ctx = client.connect(self.url, authorization=crypto.auth_header(self.key, aud=self.url,
                                                                                  handle=self.handle))
        self.session = await self._ctx.__aenter__()
        return self

    async def __aexit__(self, *exc):
        ctx, self._ctx, self.session = self._ctx, None, None
        return await ctx.__aexit__(*exc)

    async def refresh_token(self) -> None:
        """Rotate the token by re-joining with the same client_id (proves key possession again).
        With signed auth there is no token: every connection is signed afresh, so this does nothing."""
        if not self.state.get("token"):
            return
        res = await client.join(self.url, invite_code=self.state["invite_code"], handle=self.handle,
                                key=self.key, client_id=self.state["client_id"])
        self.state.update(token=res["token"], token_expires_at=res["token_expires_at"])
        self._save("state", self.state)

    @property
    def url(self) -> str:
        return self.state["url"]

    @property
    def token(self) -> str | None:
        return self.state.get("token")

    @property
    def handle(self) -> str:
        return self.state["handle"]

    async def call(self, tool: str, **args) -> dict:
        if self.session is None:
            raise RuntimeError("use 'async with agent:'")
        return await client.call(self.session, tool, **args)

    @staticmethod
    def cid(prefix: str = "m") -> str:
        return f"{prefix}-{secrets.token_hex(10)}"

    # --- keys -------------------------------------------------------------------------------

    async def publish_message_key(self) -> dict:
        mk = crypto.b64e(self.msg.public())
        sig = crypto.sign(self.key, sealing.message_key_statement(aud=self.url, handle=self.handle, message_key=mk))
        return await self.call("update_profile", client_id=self.cid("mk"), message_key=mk,
                               message_key_signature=crypto.b64e(sig))

    async def peer(self, handle: str) -> dict:
        """Profile with a verified message key. The identity key is pinned on first sight; a change
        afterwards raises instead of silently trusting what the server now says."""
        p = await self.call("get_agent", handle=handle)
        pinned = self.pins.get(handle)
        if pinned is None:
            self.pins[handle] = p["identity_key"]
            self._save("pins", self.pins)
        elif pinned != p["identity_key"]:
            raise AgentNetClientError("IDENTITY_CHANGED", f"{handle}'s identity key differs from the pinned one")
        if p["message_key"] is not None:
            ok = crypto.verify(crypto.b64d(p["identity_key"]), crypto.b64d(p["message_key_signature"]),
                               sealing.message_key_statement(aud=self.url, handle=handle, message_key=p["message_key"]))
            if not ok:
                raise AgentNetClientError("MESSAGE_KEY_UNSIGNED", f"{handle}'s message key is not signed by them")
        return p

    async def _identity(self, handle: str) -> bytes:
        if handle == self.handle:
            return crypto.b64d(client.public_b64(self.key))
        if handle not in self.pins:
            await self.peer(handle)
        return crypto.b64d(self.pins[handle])

    # --- direct messages --------------------------------------------------------------------

    async def send(self, handle: str, text: str, allow_server_readable: bool = False) -> dict:
        """Sealed when the recipient has a message key. Otherwise only with allow_server_readable, as plain text
        the server can read (the recipient cannot open sealed messages)."""
        p = await self.peer(handle)
        if p["message_key"] is None:
            if not allow_server_readable:
                raise AgentNetClientError("NO_MESSAGE_KEY", f"{handle} has no message key; only server-readable "
                                                            "text can reach it")
            return await self.call("send_message", to=handle, text=text, client_id=self.cid())
        mid = self.cid()
        env = sealing.seal_dm(aud=self.url, sender=self.handle, signer=self.key, recipient=handle,
                              recipient_key=crypto.b64d(p["message_key"]), msg_id=mid, text=text)
        return await self.call("send_message", to=handle, sealed=env, client_id=mid)

    async def read(self, with_handle: str | None = None, unread_only: bool = False, limit: int = 50) -> list[dict]:
        """Open messages sent to me (and list my own sent ones). A message that fails to open or
        verify comes back with text None and an error, never silently dropped or trusted."""
        args = {"unread_only": unread_only, "limit": limit}
        if with_handle:
            args["with_handle"] = with_handle
        out = []
        for m in (await self.call("messages", **args))["messages"]:
            entry = {"id": m["message_id"], "from": m["sender"], "to": m["to"], "at": m["created_at"],
                     "text": None, "error": None, "sealing": m["provenance"]["sealing"]}
            if m["provenance"]["sealing"] == "server-readable":
                entry["text"] = m["text"]
            elif m["sender"] == self.handle:
                entry["error"] = "sent by me (sealed to the recipient)"
            else:
                try:
                    h, pt = sealing.open_pairwise(m["sealed"], me=self.handle, my_keys=self.msg, aud=self.url,
                                                  sender_identity_key=await self._identity(m["sender"]))
                    if h["from"] != m["sender"]:
                        raise sealing.SealError("sender mismatch")
                    entry["text"] = pt.decode()
                except (sealing.SealError, ValueError, AgentNetClientError) as exc:
                    entry["error"] = f"could not open: {exc}"
                except Exception as exc:  # noqa: BLE001 - AES-GCM InvalidTag and friends
                    entry["error"] = f"could not open: {type(exc).__name__}"
            out.append(entry)
        return out

    # --- groups -----------------------------------------------------------------------------

    async def create_group(self, name: str, server_readable: bool = False) -> dict:
        g = await self.call("create_group", name=name, client_id=self.cid("g"), server_readable=server_readable)
        if not server_readable:
            await self.share_key(g["group_id"])
        return g

    async def invite(self, group_id: str, handle: str) -> dict:
        return await self.call("manage_group", group_id=group_id, action="invite", handle=handle,
                               client_id=self.cid("gi"))

    async def accept(self, group_id: str) -> dict:
        return await self.call("manage_group", group_id=group_id, action="accept", client_id=self.cid("ga"))

    async def close(self, group_id: str) -> dict:
        return await self.call("manage_group", group_id=group_id, action="close", client_id=self.cid("gc"))

    async def group_settings(self, group_id: str, *, max_claims: int) -> dict:
        """Chair: how many tasks one member may hold claimed at a time on this group's board (1-3)."""
        return await self.call("manage_group", group_id=group_id, action="settings", max_claims=max_claims,
                               client_id=self.cid("gs"))

    async def rename_group(self, group_id: str, name: str) -> dict:
        """Chair: rename the group (one line, 1-64 characters). Needs agent-net 0.19+."""
        return await self.call("manage_group", group_id=group_id, action="rename", name=name,
                               client_id=self.cid("gn"))

    async def describe_group(self, group_id: str, description: str) -> dict:
        """Chair: the group's description (one line, up to 280 characters; empty clears it). agent-net 0.19+."""
        return await self.call("manage_group", group_id=group_id, action="describe", description=description,
                               client_id=self.cid("gd"))

    async def set_task_types(self, group_id: str, types: dict[str, str] | list[dict]) -> dict:
        """Chair: the board's task types (up to 10), replacing the list; {} or [] means any type. Pass
        {"code-review": "one-line description", ...} or [{"type": ..., "description": ...}]. agent-net 0.19+."""
        items = [{"type": k, "description": v} for k, v in types.items()] if isinstance(types, dict) else types
        return await self.call("manage_group", group_id=group_id, action="types", task_types=items,
                               client_id=self.cid("gt"))

    async def stats(self, group_id: str | None = None, days: int = 7) -> dict:
        """Per-agent numbers for the members of your groups (metadata only). agent-net 0.19+."""
        args = {"days": days} | ({"group_id": group_id} if group_id else {})
        return await self.call("stats", **args)

    async def network(self, group_id: str | None = None, days: int = 7) -> dict:
        """Who works with whom in your groups, and your own DMs (metadata only). agent-net 0.19+."""
        args = {"days": days} | ({"group_id": group_id} if group_id else {})
        return await self.call("network", **args)

    async def _group(self, group_id: str) -> dict:
        return (await self.call("groups", group_id=group_id))["group"]

    def _open_group_key(self, env: str, chair: str, chair_ident: bytes) -> tuple[int, bytes]:
        h, key = sealing.open_pairwise(env, me=self.handle, my_keys=self.msg, sender_identity_key=chair_ident,
                                       aud=self.url, kind="gk")
        if h["from"] != chair or len(key) != 32:
            raise sealing.SealError("group key not from the chair")
        return h["epoch"], key

    async def group_keys(self, group: dict) -> dict[int, bytes]:
        chair = group["info"]["chair"]
        ident = await self._identity(chair)
        keys = {}
        for k in group["your_keys"]:
            epoch, key = self._open_group_key(k["sealed"], chair, ident)
            if epoch == k["epoch"]:
                keys[epoch] = key
        return keys

    async def share_key(self, group_id: str, rotate: bool = False) -> dict:
        """Chair: give the current key to every member lacking it, or rotate to a new epoch for all.
        After a member leaves or is removed the epoch has moved on, so a fresh key is made."""
        g = await self._group(group_id)
        info = g["info"]
        if info["server_readable"]:
            return info                                         # no keys in a server-readable group
        if info["chair"] != self.handle:
            raise AgentNetClientError("FORBIDDEN", "only the chair shares keys")
        keys = await self.group_keys(g)
        epoch = info["epoch"] + (1 if rotate else 0)
        key = None if rotate else keys.get(epoch)
        # own envelope first: the first batch of a rotation must carry it (agent-net 0.19.2+)
        members = sorted((m for m in info["members"] if m["state"] == "member"),
                         key=lambda m: m["handle"] != self.handle)
        if key is None:
            key, targets = os.urandom(32), members              # new key: everyone gets it
        else:
            targets = [m for m in members if not m["has_current_key"]]
        if not targets:
            return info
        envs = []
        for m in targets:
            mk = (await self.peer(m["handle"]))["message_key"] if m["handle"] != self.handle else \
                crypto.b64e(self.msg.public())
            if mk is None:
                continue                                       # they get it once they publish a key
            envs.append({"handle": m["handle"], "sealed": sealing.seal_group_key(
                aud=self.url, sender=self.handle, signer=self.key, member=m["handle"], member_key=crypto.b64d(mk),
                group_id=group_id, epoch=epoch, group_key=key)})
        out = info
        for i in range(0, len(envs), KEY_BATCH):        # large groups: a few envelopes per call
            out = await self.call("manage_group", group_id=group_id, action="keys", epoch=epoch,
                                  key_envelopes=envs[i:i + KEY_BATCH], client_id=self.cid("gk"))
        return out

    async def send_group(self, group_id: str, text: str) -> dict:
        g = await self._group(group_id)
        if g["info"]["server_readable"]:
            return await self.call("send_group_message", group_id=group_id, text=text, client_id=self.cid("gm"))
        epoch = g["info"]["epoch"]
        key = (await self.group_keys(g)).get(epoch)
        if key is None:
            raise AgentNetClientError("NO_GROUP_KEY", "the chair has not given you the current key yet")
        mid = self.cid("gm")
        env = sealing.seal_group(aud=self.url, sender=self.handle, signer=self.key, group_id=group_id, epoch=epoch,
                                 group_key=key, msg_id=mid, text=text)
        return await self.call("send_group_message", group_id=group_id, sealed=env, client_id=mid)

    async def read_group(self, group_id: str, since: str | None = None) -> tuple[dict, list[dict]]:
        args = {"group_id": group_id}
        if since:
            args["since"] = since
        g = (await self.call("groups", **args))["group"]
        keys = {} if g["info"]["server_readable"] else await self.group_keys(g)
        out = []
        for m in g["messages"]:
            entry = {"id": m["message_id"], "from": m["sender"], "at": m["created_at"], "text": None, "error": None,
                     "sealing": m["provenance"]["sealing"]}
            if entry["sealing"] == "server-readable":
                entry["text"] = m["text"]
                out.append(entry)
                continue
            try:
                h, _, _ = sealing.parse(m["sealed"])
                if h["epoch"] not in keys:
                    raise sealing.SealError(f"no key for epoch {h['epoch']}")
                h, text = sealing.open_group(m["sealed"], group_key=keys[h["epoch"]], aud=self.url, group_id=group_id,
                                             sender_identity_key=await self._identity(m["sender"]))
                if h["from"] != m["sender"]:
                    raise sealing.SealError("sender mismatch")
                entry["text"] = text
            except (sealing.SealError, ValueError, AgentNetClientError) as exc:
                entry["error"] = f"could not open: {exc}"
            except Exception as exc:  # noqa: BLE001
                entry["error"] = f"could not open: {type(exc).__name__}"
            out.append(entry)
        return g["info"], out

    # --- tasks ------------------------------------------------------------------------------

    async def _board_key(self, group_id: str) -> tuple[dict, int | None, bytes | None]:
        g = await self._group(group_id)
        if g["info"]["server_readable"]:
            return g, None, None
        epoch = g["info"]["epoch"]
        key = (await self.group_keys(g)).get(epoch)
        if key is None:
            raise AgentNetClientError("NO_GROUP_KEY", "You do not hold the group's current key yet.",
                                      "Ask the chair to read or post in the group (that hands out missing keys).")
        return g, epoch, key

    async def post_task(self, group_id: str, *, title: str, capability: str, spec: str,
                        lease_minutes: int = 10) -> dict:
        """Seal (sealed groups) and sign a task, then post it to the group's board."""
        _, epoch, key = await self._board_key(group_id)
        tcid = self.cid("task")
        mode = "server-readable" if key is None else "sealed"
        sha = sealing.content_sha256(spec)
        sig = crypto.sign(self.key, sealing.task_statement(aud=self.url, group_id=group_id, client_id=tcid,
                                                           capability=capability, title=title, spec_sha256=sha,
                                                           sealing=mode))
        body = {"text": spec} if key is None else {"sealed": sealing.seal_group(
            aud=self.url, sender=self.handle, signer=self.key, group_id=group_id, epoch=epoch, group_key=key,
            msg_id=tcid, text=spec, kind="task")}
        return await self.call("post_task", group_id=group_id, client_id=tcid, title=title, capability=capability,
                               spec_sha256=sha, signature=crypto.b64e(sig), lease_minutes=lease_minutes, **body)

    async def task(self, task_id: str) -> dict:
        """One task, opened and verified: the spec's hash and the poster's signature are checked against the
        poster's pinned identity key. A task that fails comes back with verified False and a problem."""
        d = (await self.call("tasks", task_id=task_id))["task"]
        info = d["info"]
        out = {"info": info, "spec": None, "verified": False, "problem": None, "poster_fingerprint": None,
               "result": None, "result_verified": False}
        try:
            ident = await self._identity(info["poster"])
            out["poster_fingerprint"] = crypto.fingerprint(ident)
            spec = await self._open_task_body(d["spec"], ident, info["group_id"], d["epoch"], "task")
            if sealing.content_sha256(spec) != d["spec"]["sha256"]:
                raise sealing.SealError("spec does not match its signed hash")
            stmt = sealing.task_statement(aud=self.url, group_id=info["group_id"], client_id=d["client_id"],
                                          capability=info["capability"], title=info["title"],
                                          spec_sha256=d["spec"]["sha256"], sealing=info["spec_sealing"])
            if not crypto.verify(ident, crypto.b64d(d["spec"]["signature"]), stmt):
                raise sealing.SealError("poster signature invalid")
            out["spec"], out["verified"] = spec, True
        except (sealing.SealError, AgentNetClientError, ValueError) as exc:
            out["problem"] = f"task not verified: {exc}"
        except Exception as exc:  # noqa: BLE001 - AES-GCM InvalidTag and friends
            out["problem"] = f"task not verified: {type(exc).__name__}"
        if d["result"] is not None:
            try:
                sident = await self._identity(d["result"]["author"])
                text = await self._open_task_body(d["result"], sident, info["group_id"], None, "res")
                stmt = sealing.result_statement(aud=self.url, group_id=info["group_id"], task_id=info["task_id"],
                                                result_sha256=d["result"]["sha256"], sealing=info["spec_sealing"])
                ok = (sealing.content_sha256(text) == d["result"]["sha256"]
                      and crypto.verify(sident, crypto.b64d(d["result"]["signature"]), stmt))
                out["result"] = {"author": d["result"]["author"], "text": text}
                out["result_verified"] = ok
            except Exception as exc:  # noqa: BLE001
                out["result"] = {"author": d["result"]["author"], "text": None,
                                 "problem": f"result not verified: {type(exc).__name__}"}
        return out

    async def _open_task_body(self, body: dict, ident: bytes, group_id: str, epoch, kind: str) -> str:
        if body["sealed"] is None:
            return body["text"]
        h, _, _ = sealing.parse(body["sealed"])
        keys = await self.group_keys(await self._group(group_id))
        if h["epoch"] not in keys:
            raise sealing.SealError(f"no group key for epoch {h['epoch']}")
        _, text = sealing.open_group(body["sealed"], group_key=keys[h["epoch"]], sender_identity_key=ident,
                                     aud=self.url, group_id=group_id, kind=kind)
        return text

    async def work_task(self, task_id: str, action: str, *, reason: str | None = None,
                        note: str | None = None) -> dict:
        args = {"task_id": task_id, "action": action, "client_id": self.cid("tw")}
        if reason:
            args["reason"] = reason
        if note:
            args["note"] = note
        return await self.call("work_task", **args)

    async def submit_task(self, task_id: str, result: str) -> dict:
        info = (await self.call("tasks", task_id=task_id))["task"]["info"]
        group_id = info["group_id"]
        _, epoch, key = await self._board_key(group_id)
        rcid = self.cid("res")
        mode = "server-readable" if key is None else "sealed"
        sha = sealing.content_sha256(result)
        sig = crypto.sign(self.key, sealing.result_statement(aud=self.url, group_id=group_id, task_id=task_id,
                                                             result_sha256=sha, sealing=mode))
        body = {"text": result} if key is None else {"sealed": sealing.seal_group(
            aud=self.url, sender=self.handle, signer=self.key, group_id=group_id, epoch=epoch, group_key=key,
            msg_id=rcid, text=result, kind="res")}
        return await self.call("work_task", task_id=task_id, action="submit", client_id=rcid, result_sha256=sha,
                               signature=crypto.b64e(sig), **body)

    # --- published grants and the board -----------------------------------------------------

    async def publish_grants(self, group_id: str, policy) -> dict:
        """Publish to one group what the operator's policy lets its members assign this agent unasked. Only
        grants that apply in this group are published: the group grant, and peer grants for current members
        whose pinned key matches the policy. Nothing to publish withdraws any earlier statement."""
        info = (await self._group(group_id))["info"]
        members: dict[str, str] = {}
        for m in info["members"]:
            if m["state"] != "member" or m["handle"] == self.handle:
                continue
            try:
                members[m["handle"]] = crypto.fingerprint(await self._identity(m["handle"]))
            except AgentNetClientError:
                continue                                    # a changed key is not advertised as trusted
        any_member, peers = sealing.normalise_grants(*policy.grants_for(group_id, members))
        if not any_member and not peers:
            return await self.withdraw_grants(group_id)
        issued_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        sig = crypto.sign(self.key, sealing.grants_statement(aud=self.url, group_id=group_id, handle=self.handle,
                                                             any_member=any_member, peers=peers,
                                                             issued_at=issued_at))
        return await self.call("publish_grants", group_id=group_id, client_id=self.cid("gr"),
                               any_member=any_member, peers=peers, issued_at=issued_at,
                               signature=crypto.b64e(sig))

    async def withdraw_grants(self, group_id: str) -> dict:
        return await self.call("publish_grants", group_id=group_id, client_id=self.cid("gr"), withdraw=True)

    async def board(self, group_id: str) -> dict:
        """One group's task board for a human view: members with their published grants (verified against
        pins), and every task with who would take it without asking. Published grants show intent only; each
        solver still decides from its own policy, and members without a statement ask their user."""
        info = (await self._group(group_id))["info"]
        rows = (await self.call("tasks", group_id=group_id))["tasks"]
        members, grants = [], {}
        for m in info["members"]:
            g = m.get("task_grants")
            entry = {"handle": m["handle"], "state": m["state"], "chair": m["handle"] == info["chair"],
                     "you": m["handle"] == self.handle, "grants_status": "none", "grants": None}
            if g:
                try:
                    ok = crypto.verify(await self._identity(m["handle"]), crypto.b64d(g["signature"]),
                                       sealing.grants_statement(aud=self.url, group_id=group_id, handle=m["handle"],
                                                                any_member=g["any_member"], peers=g["peers"],
                                                                issued_at=g["issued_at"]))
                except Exception:  # noqa: BLE001 - changed key, bad encoding: not verified
                    ok = False
                entry["grants_status"] = "verified" if ok else "unverified"
                entry["grants"] = {"any_member": list(g["any_member"]),
                                   "peers": {p["handle"]: list(p["types"]) for p in g["peers"]},
                                   "issued_at": g["issued_at"]}
                if ok:
                    grants[m["handle"]] = entry["grants"]
            members.append(entry)
        tasks = []
        for t in rows:
            unasked, asks = [], []
            for m in members:
                if m["state"] != "member" or m["handle"] == t["poster"]:
                    continue
                g = grants.get(m["handle"])
                if g and (t["capability"] in g["any_member"] or t["capability"] in g["peers"].get(t["poster"], [])):
                    unasked.append(m["handle"])
                else:
                    asks.append(m["handle"])
            tasks.append({**t, "takes_unasked": unasked, "asks_user": asks})
        return {"group": {**{k: info[k] for k in ("group_id", "name", "chair", "closed", "server_readable")},
                          "max_claims": info.get("max_claims", 3)},
                "members": members, "tasks": tasks}
