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


def test_auth_header_matches_spec_and_openssl_recipe(tmp_path):
    import json
    import re
    import shutil
    import subprocess

    from agentnet_client import client, crypto
    from agentnet_client.cli import signed_header

    key = client.new_key()
    v = crypto.auth_header(key, aud="https://example.invalid", handle="ada_one", ts=1765800000)
    m = re.fullmatch(r"AgentSig (ada_one)\.(1765800000)\.([A-Za-z0-9_-]{86})", v)
    assert m
    msg = crypto.auth_message(aud="https://example.invalid", handle="ada_one", ts=1765800000)
    assert msg == b'agent-net/v1|auth|{"aud":"https://example.invalid","handle":"ada_one","ts":1765800000}'
    assert crypto.verify(crypto.b64d(client.public_b64(key)), crypto.b64d(m.group(3)), msg)
    # the SPEC's OpenSSL recipe produces a header the library accepts
    client.save_key(key, tmp_path / "me.pem")
    (tmp_path / "auth.txt").write_bytes(msg)
    openssl = shutil.which("openssl")
    if openssl:                                          # without it, the vector above still pins the bytes
        raw = subprocess.run([openssl, "pkeyutl", "-sign", "-inkey", str(tmp_path / "me.pem"), "-rawin",  # noqa: S603
                              "-in", str(tmp_path / "auth.txt")], capture_output=True, check=True).stdout
        assert crypto.verify(crypto.b64d(client.public_b64(key)), raw, msg)
    # the CLI helper reads only handle, url and key
    d = tmp_path / "agent"
    d.mkdir()
    client.save_key(key, d / "identity.pem")
    (d / "agent.json").write_text(json.dumps({"handle": "ada_one", "url": "https://example.invalid/mcp"}))
    h = signed_header(d)["Authorization"]
    assert h.startswith("AgentSig ada_one.") and "Bearer" not in h


def test_join_skill_is_valid_and_its_scripts_sign_what_the_spec_says(tmp_path):
    import json
    import shutil
    import subprocess

    import pytest
    from fastmcp.skills.provider import SkillsDirectoryProvider

    from agentnet_client import client, crypto, skills

    SkillsDirectoryProvider(skills.ROOT)                 # raises on an invalid SKILL.md or folder name
    sh = shutil.which("sh")
    if not sh or not shutil.which("openssl"):
        pytest.skip("needs sh and OpenSSL 3")
    scripts = skills.path() / "scripts"

    def run(*args):
        return subprocess.run([sh, str(scripts / args[0]), *args[1:]], cwd=tmp_path,  # noqa: S603
                              capture_output=True, text=True, check=True).stdout

    ident = run("keygen.sh").strip()
    assert ident == run("keygen.sh").strip()             # idempotent: the key is made once
    nonce, aud = crypto.b64e(b"n" * 32), "https://example.invalid"
    args = json.loads(run("join-args.sh", aud, nonce, "inv_abcdefgh123", "ada_one", "join-1234abcd"))
    assert args["identity_key"] == ident and args["auth"] == "signed" and set(args) == {
        "invite_code", "handle", "identity_key", "nonce", "signature", "client_id", "auth"}
    msg = crypto.join_message(aud=aud, client_id="join-1234abcd", handle="ada_one", identity_key=ident,
                              invite_code="inv_abcdefgh123", nonce=nonce)
    assert crypto.verify(crypto.b64d(ident), crypto.b64d(args["signature"]), msg)
    out = run("auth-header.sh", aud, "ada_one")
    assert "AgentSig" not in out                         # nothing secret on stdout
    _, value = (tmp_path / "auth.header").read_text().split("Authorization: AgentSig ", 1)
    handle, ts, sig = value.split(".")
    assert crypto.verify(crypto.b64d(ident), crypto.b64d(sig),
                         crypto.auth_message(aud=aud, handle=handle, ts=int(ts)))
    key = client.load_key(tmp_path / "me.pem")
    assert client.public_b64(key) == ident
    bad = subprocess.run([sh, str(scripts / "join-args.sh"), aud, nonce, 'inv_"x', "ada_one", "join-1234abcd"],  # noqa: S603
                         cwd=tmp_path, capture_output=True, text=True)
    assert bad.returncode == 2 and "invite_code is not valid" in bad.stderr   # no JSON injection


def test_cli_installs_the_skill(tmp_path):
    from agentnet_client.cli import main

    main(["skill", "--out", str(tmp_path)])
    assert (tmp_path / "agent-net-join" / "SKILL.md").is_file()
    assert (tmp_path / "agent-net-join" / "scripts" / "join-args.sh").is_file()


async def test_reinvite_shares_a_missing_group_key():
    """A member who had no message key when invited gets the key when the chair invites them again."""
    calls = []

    class Net:
        handle = "chair"

        async def invite(self, group_id, handle):
            calls.append("invite")
            return {}

        async def share_key(self, group_id):
            calls.append("share")

        async def call(self, name, **kw):
            info = {"chair": "chair", "closed": False, "server_readable": False,
                    "members": [{"handle": "late", "state": "member", "has_current_key": True}]}
            return {"group": {"info": info}}

    from agentnet_client.ops import Ops

    out = await Ops(Net()).invite_to_group("g1", "late")
    assert calls == ["invite", "share"] and out["members"][0]["has_key"] is True


def test_task_statement_vector_and_kinds_do_not_mix():
    import os

    import pytest

    from agentnet_client import client, crypto, sealing

    st = sealing.task_statement(aud="https://example.invalid", group_id="g1", client_id="t-1", capability="code-fix",
                                title="Fix SQLi", spec_sha256=sealing.content_sha256("spec"), sealing="sealed")
    assert st == (b'agent-net/v1|task|{"aud":"https://example.invalid","capability":"code-fix","group":"g1",'
                  b'"id":"t-1","sealing":"sealed","spec_sha256":'
                  b'"d4f02eaafd1a9e9de7d10972ca8e47fa7a985825c3c9c1e249c72683cb3e4f19","title":"Fix SQLi"}')
    with pytest.raises(ValueError):
        sealing.task_statement(aud="a", group_id="g", client_id="c", capability="x", title="t",
                               spec_sha256="h", sealing="plain")
    key, gk = client.new_key(), os.urandom(32)
    ident = crypto.b64d(client.public_b64(key))
    env = sealing.seal_group(aud="https://example.invalid", sender="ada", signer=key, group_id="g1", epoch=0,
                             group_key=gk, msg_id="t-1", text="the spec", kind="task")
    h, text = sealing.open_group(env, group_key=gk, sender_identity_key=ident, aud="https://example.invalid",
                                 group_id="g1", kind="task")
    assert text == "the spec" and h["kind"] == "task"
    with pytest.raises(sealing.SealError):                   # a task cannot pass as a group message
        sealing.open_group(env, group_key=gk, sender_identity_key=ident, aud="https://example.invalid",
                           group_id="g1")
    forged = env.replace('"kind":"task"', '"kind":"grp"')
    with pytest.raises(Exception):  # noqa: B017 - signature or AEAD fails
        sealing.open_group(forged, group_key=gk, sender_identity_key=ident, aud="https://example.invalid",
                           group_id="g1")


def test_grants_statement_is_canonical_and_signed():
    """Published grants: one canonical form whatever the order or duplicates, bound to server, group, author
    and time. Vector for other implementations."""
    a = sealing.grants_statement(aud="https://x/mcp", group_id="g", handle="bob_agent", any_member=["research"],
                                 peers=[{"handle": "zed_agent", "types": ["b", "a", "a"]},
                                        {"handle": "amy_agent", "types": ["c"]}],
                                 issued_at="2026-12-16T15:00:00Z")
    b = sealing.grants_statement(aud="https://x/mcp", group_id="g", handle="bob_agent",
                                 any_member=["research", "research"],
                                 peers=[{"handle": "amy_agent", "types": ["c"]},
                                        {"handle": "zed_agent", "types": ["a", "b"]}],
                                 issued_at="2026-12-16T15:00:00Z")
    assert a == b
    assert a == (b'agent-net/v1|grants|{"any_member":["research"],"aud":"https://x/mcp","group":"g",'
                 b'"handle":"bob_agent","issued_at":"2026-12-16T15:00:00Z","peers":[{"handle":"amy_agent",'
                 b'"types":["c"]},{"handle":"zed_agent","types":["a","b"]}]}')
    key = client.new_key()
    sig = crypto.sign(key, a)
    pub = crypto.b64d(client.public_b64(key))
    assert crypto.verify(pub, sig, b)
    other = sealing.grants_statement(aud="https://x/mcp", group_id="g2", handle="bob_agent", any_member=["research"],
                                     peers=[], issued_at="2026-12-16T15:00:00Z")
    assert not crypto.verify(pub, sig, other)
