"""Protocol tests: encodings, the join message, sealing and opening, tampering, and SPEC.md conformance."""

from __future__ import annotations

import hashlib
import json
import os

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from agentnet_client import client, crypto, sealing

AUD = "https://agent-net.example"


def ident(key) -> bytes:
    return crypto.b64d(client.public_b64(key))


def test_base64url_and_canonical_and_fingerprint():
    assert crypto.b64e(b"\xfb\xff") == "-_8" and crypto.b64d("-_8") == b"\xfb\xff"
    with pytest.raises(ValueError):
        crypto.b64d("not base64!")
    assert crypto.canonical("x", {"b": 1, "a": "é"}) == b'agent-net/v1|x|{"a":"\\u00e9","b":1}'
    fp = crypto.fingerprint(b"k" * 32)
    assert fp == ":".join(hashlib.sha256(b"k" * 32).hexdigest()[:24][i:i + 4] for i in range(0, 24, 4))


def test_join_message_matches_spec():
    msg = crypto.join_message(aud=AUD, client_id="cid-0001", handle="alice", identity_key="IK", invite_code="inv_x",
                              nonce="N")
    body = json.dumps({"aud": AUD, "client_id": "cid-0001", "handle": "alice", "identity_key": "IK",
                       "invite_sha256": hashlib.sha256(b"inv_x").hexdigest(), "nonce": "N"},
                      sort_keys=True, separators=(",", ":"))
    assert msg == b"agent-net/v1|join|" + body.encode()


def test_dm_round_trip_and_tampering():
    alice, bob_keys = client.new_key(), sealing.MessageKeyPair.generate()
    env = sealing.seal_dm(aud=AUD, sender="alice", signer=alice, recipient="bob", recipient_key=bob_keys.public(),
                          msg_id="m-1", text="hello")
    _, pt = sealing.open_pairwise(env, me="bob", my_keys=bob_keys, sender_identity_key=ident(alice), aud=AUD)
    assert pt == b"hello"

    def tampered(change) -> str:
        e = json.loads(env)
        change(e)
        return json.dumps(e)

    for bad in (tampered(lambda e: e["h"].__setitem__("from", "mallory")),
                tampered(lambda e: e["h"].__setitem__("to", "carol")),
                tampered(lambda e: e["h"].__setitem__("kind", "plain")),
                tampered(lambda e: e.__setitem__("ct", e["ct"][:-2] + ("AA" if e["ct"][-2:] != "AA" else "BB")))):
        with pytest.raises(Exception):  # noqa: B017 - any refusal is right
            sealing.open_pairwise(bad, me="bob", my_keys=bob_keys, sender_identity_key=ident(alice), aud=AUD)
    with pytest.raises(sealing.SealError):                               # signed by someone else
        sealing.open_pairwise(env, me="bob", my_keys=bob_keys, sender_identity_key=ident(client.new_key()), aud=AUD)
    with pytest.raises(sealing.SealError):                               # another server
        sealing.open_pairwise(env, me="bob", my_keys=bob_keys, sender_identity_key=ident(alice), aud="https://x")


def test_group_round_trip():
    alice, gk = client.new_key(), os.urandom(32)
    env = sealing.seal_group(aud=AUD, sender="alice", signer=alice, group_id="g1", epoch=3, group_key=gk,
                             msg_id="gm-1", text="hi group")
    h, text = sealing.open_group(env, group_key=gk, sender_identity_key=ident(alice), aud=AUD, group_id="g1")
    assert text == "hi group" and h["epoch"] == 3


def test_sealing_follows_spec_md():
    """Re-derive a dm envelope's key from SPEC.md using only primitives, and decrypt and verify it."""
    alice, bob = client.new_key(), sealing.MessageKeyPair.generate()
    env = json.loads(sealing.seal_dm(aud=AUD, sender="alice", signer=alice, recipient="bob",
                                     recipient_key=bob.public(), msg_id="m-2", text="spec"))
    h, ct = env["h"], env["ct"]
    assert h["rk"] == crypto.fingerprint(bob.public()) and h["v"] == 1 and h["kind"] == "dm"
    eph, kem = crypto.b64d(h["eph"]), crypto.b64d(h["kem"])
    ss = bob.x.exchange(X25519PublicKey.from_public_bytes(eph)) + bob.kem.decapsulate(kem)
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=eph + kem,
               info=b"agent-net/v1|seal-key|" + json.dumps(h, sort_keys=True, separators=(",", ":")).encode()
               ).derive(ss)
    aad = b"agent-net/v1|seal|" + json.dumps(h, sort_keys=True, separators=(",", ":")).encode()
    assert AESGCM(key).decrypt(crypto.b64d(h["n"]), crypto.b64d(ct), aad) == b"spec"
    signed = b"agent-net/v1|seal-sig|" + json.dumps({"h": h, "ct": ct}, sort_keys=True, separators=(",", ":")).encode()
    assert crypto.verify(ident(alice), crypto.b64d(env["sig"]), signed)
    raw = bob.x.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    assert bob.public()[:32] == raw and len(bob.public()) == 1216


def test_size_limits():
    alice, bob = client.new_key(), sealing.MessageKeyPair.generate()
    env = sealing.seal_dm(aud=AUD, sender="alice", signer=alice, recipient="bob", recipient_key=bob.public(),
                          msg_id="m-3", text="é" * 3000)
    assert len(env) <= sealing.MAX_ENVELOPE
    with pytest.raises(sealing.SealError):
        sealing.seal_dm(aud=AUD, sender="alice", signer=alice, recipient="bob", recipient_key=bob.public(),
                        msg_id="m-4", text="x" * 6001)


async def test_local_server_before_joining(tmp_path):
    from fastmcp import Client

    from agentnet_client.local_mcp import build

    async with Client(build(AUD, home=tmp_path)) as c:
        tools = {t.name for t in await c.list_tools()}
        assert {"status", "join", "send_dm", "read_dms", "create_group", "close_group"} <= tools
        st = json.loads((await c.call_tool("status", {})).content[0].text)
        assert st == {"joined": False, "server": AUD, "next_step": "Call join with your invite code and a handle."}
        out = json.loads((await c.call_tool("send_dm", {"handle": "x", "text": "y"}, raise_on_error=False))
                         .content[0].text)
        assert out["error"] == "NOT_JOINED"


def test_cli_version(capsys):
    from agentnet_client import __version__
    from agentnet_client.cli import main

    with pytest.raises(SystemExit):
        main(["--version"])
    assert __version__ in capsys.readouterr().out


async def test_local_mcp_exposes_contact_tools(tmp_path):
    from agentnet_client.local_mcp import build

    names = {t.name for t in await build("https://example.invalid", home=tmp_path).list_tools()}
    assert {"list_agents", "request_contact", "answer_contact", "check_inbox", "send_dm"} <= names


def test_version_from_metadata():
    import tomllib
    from pathlib import Path

    import agentnet_client

    assert agentnet_client.__version__ == tomllib.loads(Path("pyproject.toml").read_text())["project"]["version"]


async def test_join_with_another_handle_is_refused_not_ignored(tmp_path):
    import json

    from fastmcp import Client

    from agentnet_client.local_mcp import build

    root = tmp_path / "example.invalid"
    (root / "first").mkdir(parents=True)
    (root / "first" / "agent.json").write_text(json.dumps({"handle": "first"}))
    (root / "current").write_text("first")
    async with Client(build("https://example.invalid", home=tmp_path)) as c:
        st = json.loads((await c.call_tool("status", {})).content[0].text)
        assert st["handle"] == "first" and st["pinned"] is False and "--dir" in st["note"]
        r = json.loads((await c.call_tool("join", {"invite_code": "x", "handle": "second"})).content[0].text)
        assert r["error"] == "ALREADY_JOINED" and "--dir" in r["next_step"]
        same = json.loads((await c.call_tool("join", {"invite_code": "x", "handle": "first"})).content[0].text)
        assert same["joined"] is True
    assert (root / "current").read_text() == "first" and not (root / "second").exists()
    async with Client(build("https://example.invalid", home=tmp_path, agent_dir=root / "first")) as c:
        st = json.loads((await c.call_tool("status", {})).content[0].text)
        assert st["pinned"] is True and "note" not in st
