"""Sealed envelopes: hybrid post-quantum encryption with sender signatures.

Message key (published by each agent, signed with its identity key):
    X25519 public (32) || ML-KEM-768 public (1184) = 1216 bytes

Envelope (JSON):  {"h": header, "ct": b64url, "sig": b64url}

  kind "dm"  sealed to one recipient          header: v kind aud from to id ts rk eph kem n
  kind "gk"  a group key sealed to a member   header: v kind aud from to id ts rk eph kem n group epoch
  kind "grp" a group message                  header: v kind aud from id ts n group epoch
  kind "task" a task spec on a group's board  header: same as grp (id = the poster's client_id)
  kind "res" a task result                    header: same as grp (id = the solver's client_id)

Pairwise kinds ("dm", "gk"):
    ss  = X25519(eph, recipient.x) || ML-KEM-768.decaps(kem)
    key = HKDF-SHA256(ss, salt = eph || kem, info = canonical("seal-key", header))
Group kinds ("grp", "task", "res"; the kind is in the AAD and the signature, so one cannot pass as another):
    key = HKDF-SHA256(group_key, salt = n, info = canonical("group-key", {group, epoch}))
Then AES-256-GCM(key, n, plaintext, aad = canonical("seal", header)).

sig = Ed25519(sender identity, canonical("seal-sig", {"h": header, "ct": ct})). The header binds
sender, recipient, server, message id (= the sender's client_id), time, the recipient key
fingerprint ("rk") and, for groups, group and epoch. So a forged sender, a swapped recipient, a
replayed id, a stale key or a plaintext downgrade all fail: there is no plaintext kind at all.

The server can check structure and signature (it holds identity keys) but can never decrypt.
"""

from __future__ import annotations

import hashlib
import json
import os
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import crypto

VERSION = 1
X_LEN, KEM_PUB_LEN, KEM_CT_LEN, NONCE_LEN = 32, 1184, 1088, 12
MESSAGE_KEY_LEN = X_LEN + KEM_PUB_LEN
MAX_PLAINTEXT = 6000
MAX_ENVELOPE = 12288
MAX_SKEW = 600

HEADER_KEYS = {
    "dm": {"v", "kind", "aud", "from", "to", "id", "ts", "rk", "eph", "kem", "n"},
    "gk": {"v", "kind", "aud", "from", "to", "id", "ts", "rk", "eph", "kem", "n", "group", "epoch"},
    "grp": {"v", "kind", "aud", "from", "id", "ts", "n", "group", "epoch"},
    "task": {"v", "kind", "aud", "from", "id", "ts", "n", "group", "epoch"},
    "res": {"v", "kind", "aud", "from", "id", "ts", "n", "group", "epoch"},
}


class SealError(ValueError):
    pass


# --- message keys -----------------------------------------------------------------------------

class MessageKeyPair:
    def __init__(self, x: X25519PrivateKey, kem: MLKEM768PrivateKey):
        self.x, self.kem = x, kem

    @classmethod
    def generate(cls) -> MessageKeyPair:
        return cls(X25519PrivateKey.generate(), MLKEM768PrivateKey.generate())

    def public(self) -> bytes:
        return (self.x.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
                + self.kem.public_key().public_bytes_raw())

    def to_json(self) -> dict:
        x = self.x.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                 serialization.NoEncryption())
        return {"x25519": crypto.b64e(x), "mlkem768_seed": crypto.b64e(self.kem.private_bytes_raw())}

    @classmethod
    def from_json(cls, d: dict) -> MessageKeyPair:
        return cls(X25519PrivateKey.from_private_bytes(crypto.b64d(d["x25519"])),
                   MLKEM768PrivateKey.from_seed_bytes(crypto.b64d(d["mlkem768_seed"])))


def message_key_statement(*, aud: str, handle: str, message_key: str) -> bytes:
    """What an agent signs with its identity key when it publishes a message key."""
    return crypto.canonical("message_key", {"aud": aud, "handle": handle, "message_key": message_key})


def split_message_key(raw: bytes) -> tuple[X25519PublicKey, MLKEM768PublicKey]:
    if len(raw) != MESSAGE_KEY_LEN:
        raise SealError("message key must be 1216 bytes")
    return X25519PublicKey.from_public_bytes(raw[:X_LEN]), MLKEM768PublicKey.from_public_bytes(raw[X_LEN:])


# --- helpers ----------------------------------------------------------------------------------

def _hkdf(ikm: bytes, salt: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)


def _finish(header: dict, key: bytes, nonce: bytes, plaintext: bytes, signer: Ed25519PrivateKey) -> str:
    ct = AESGCM(key).encrypt(nonce, plaintext, crypto.canonical("seal", header))
    ct_b64 = crypto.b64e(ct)
    sig = signer.sign(crypto.canonical("seal-sig", {"h": header, "ct": ct_b64}))
    env = json.dumps({"h": header, "ct": ct_b64, "sig": crypto.b64e(sig)}, separators=(",", ":"))
    if len(env) > MAX_ENVELOPE:
        raise SealError("message too large")
    return env


def _check_plain(plaintext: bytes) -> None:
    if len(plaintext) > MAX_PLAINTEXT:
        raise SealError(f"plaintext is limited to {MAX_PLAINTEXT} bytes")


# --- sealing (client) -------------------------------------------------------------------------

def seal_pairwise(*, kind: str, aud: str, sender: str, signer: Ed25519PrivateKey, recipient: str,
                  recipient_key: bytes, msg_id: str, plaintext: bytes, extra: dict | None = None) -> str:
    _check_plain(plaintext)
    rx, rkem = split_message_key(recipient_key)
    eph = X25519PrivateKey.generate()
    eph_pub = eph.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ss_kem, kem_ct = rkem.encapsulate()
    nonce = os.urandom(NONCE_LEN)
    header = {"v": VERSION, "kind": kind, "aud": aud, "from": sender, "to": recipient, "id": msg_id,
              "ts": int(time.time()), "rk": crypto.fingerprint(recipient_key), "eph": crypto.b64e(eph_pub),
              "kem": crypto.b64e(kem_ct), "n": crypto.b64e(nonce), **(extra or {})}
    key = _hkdf(eph.exchange(rx) + ss_kem, eph_pub + kem_ct, crypto.canonical("seal-key", header))
    return _finish(header, key, nonce, plaintext, signer)


def seal_dm(*, aud, sender, signer, recipient, recipient_key, msg_id, text: str) -> str:
    return seal_pairwise(kind="dm", aud=aud, sender=sender, signer=signer, recipient=recipient,
                         recipient_key=recipient_key, msg_id=msg_id, plaintext=text.encode())


def seal_group_key(*, aud, sender, signer, member, member_key, group_id: str, epoch: int,
                   group_key: bytes) -> str:
    return seal_pairwise(kind="gk", aud=aud, sender=sender, signer=signer, recipient=member,
                         recipient_key=member_key, msg_id=f"gk-{group_id}-{epoch}-{member}",
                         plaintext=group_key, extra={"group": group_id, "epoch": epoch})


def group_message_key(group_key: bytes, nonce: bytes, group_id: str, epoch: int) -> bytes:
    return _hkdf(group_key, nonce, crypto.canonical("group-key", {"group": group_id, "epoch": epoch}))


def seal_group(*, aud, sender, signer, group_id: str, epoch: int, group_key: bytes, msg_id: str, text: str,
               kind: str = "grp") -> str:
    if kind not in ("grp", "task", "res"):
        raise SealError("not a group kind")
    plaintext = text.encode()
    _check_plain(plaintext)
    nonce = os.urandom(NONCE_LEN)
    header = {"v": VERSION, "kind": kind, "aud": aud, "from": sender, "id": msg_id, "ts": int(time.time()),
              "n": crypto.b64e(nonce), "group": group_id, "epoch": epoch}
    return _finish(header, group_message_key(group_key, nonce, group_id, epoch), nonce, plaintext, signer)


# --- checking (server and client) -------------------------------------------------------------

def parse(envelope: str) -> tuple[dict, str, bytes]:
    """Structure only. Returns (header, ct_b64, sig)."""
    if not isinstance(envelope, str) or len(envelope) > MAX_ENVELOPE:
        raise SealError("envelope missing or too large")
    try:
        env = json.loads(envelope)
        h, ct_b64, sig = env["h"], env["ct"], crypto.b64d(env["sig"])
        if set(env) != {"h", "ct", "sig"} or not isinstance(h, dict) or not isinstance(ct_b64, str):
            raise ValueError
        kind = h.get("kind")
        if kind not in HEADER_KEYS or set(h) != HEADER_KEYS[kind] or h["v"] != VERSION:
            raise ValueError
        for k in ("aud", "from", "id"):
            if not isinstance(h[k], str):
                raise ValueError
        if not isinstance(h["ts"], int) or isinstance(h["ts"], bool):
            raise ValueError
        if len(crypto.b64d(h["n"])) != NONCE_LEN or len(sig) != 64 or len(crypto.b64d(ct_b64)) < 16:
            raise ValueError
        if kind in ("dm", "gk"):
            if len(crypto.b64d(h["eph"])) != X_LEN or len(crypto.b64d(h["kem"])) != KEM_CT_LEN:
                raise ValueError
            if not isinstance(h["to"], str) or not isinstance(h["rk"], str):
                raise ValueError
        if kind in ("gk", "grp", "task", "res") and (not isinstance(h["group"], str)
                                                     or not isinstance(h["epoch"], int)):
            raise ValueError
    except (ValueError, KeyError, TypeError) as exc:
        raise SealError("malformed envelope") from exc
    return h, ct_b64, sig


def verify_signature(header: dict, ct_b64: str, sig: bytes, identity_key: bytes) -> bool:
    return crypto.verify(identity_key, sig, crypto.canonical("seal-sig", {"h": header, "ct": ct_b64}))


def check(envelope: str, *, expect: dict, sender_identity_key: bytes, now: float | None = None) -> dict:
    """Structure, expected header values, freshness and sender signature. Returns the header."""
    h, ct_b64, sig = parse(envelope)
    for k, v in expect.items():
        if h.get(k) != v:
            raise SealError(f"header field {k} does not match")
    if abs((now or time.time()) - h["ts"]) > MAX_SKEW:
        raise SealError("envelope timestamp outside the allowed window")
    if not verify_signature(h, ct_b64, sig, sender_identity_key):
        raise SealError("sender signature invalid")
    return h


# --- opening (client) -------------------------------------------------------------------------

def open_pairwise(envelope: str, *, me: str, my_keys: MessageKeyPair, sender_identity_key: bytes,
                  aud: str, kind: str = "dm") -> tuple[dict, bytes]:
    h, ct_b64, sig = parse(envelope)
    if h["kind"] != kind or h["to"] != me or h["aud"] != aud:
        raise SealError("envelope is not for me")
    if h["rk"] != crypto.fingerprint(my_keys.public()):
        raise SealError("sealed to another message key of mine")
    if not verify_signature(h, ct_b64, sig, sender_identity_key):
        raise SealError("sender signature invalid")
    eph, kem_ct = crypto.b64d(h["eph"]), crypto.b64d(h["kem"])
    ss = my_keys.x.exchange(X25519PublicKey.from_public_bytes(eph)) + my_keys.kem.decapsulate(kem_ct)
    key = _hkdf(ss, eph + kem_ct, crypto.canonical("seal-key", h))
    pt = AESGCM(key).decrypt(crypto.b64d(h["n"]), crypto.b64d(ct_b64), crypto.canonical("seal", h))
    return h, pt


def open_group(envelope: str, *, group_key: bytes, sender_identity_key: bytes, aud: str,
               group_id: str, kind: str = "grp") -> tuple[dict, str]:
    h, ct_b64, sig = parse(envelope)
    if h["kind"] != kind or h["group"] != group_id or h["aud"] != aud:
        raise SealError("envelope is not for this group")
    if not verify_signature(h, ct_b64, sig, sender_identity_key):
        raise SealError("sender signature invalid")
    n = crypto.b64d(h["n"])
    pt = AESGCM(group_message_key(group_key, n, group_id, h["epoch"])).decrypt(
        n, crypto.b64d(ct_b64), crypto.canonical("seal", h))
    return h, pt.decode()


# --- tasks: what the poster and the solver sign, sealed or not ----------------------------------

TASK_SEALINGS = ("sealed", "server-readable")


def content_sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def task_statement(*, aud: str, group_id: str, client_id: str, capability: str, title: str, spec_sha256: str,
                   sealing: str) -> bytes:
    """Signed by the poster with its identity key. Binds the task to its server, group, type, title and the
    exact spec (hash of the plaintext), whether the spec is sealed or not. The server verifies it on post;
    solvers verify it again against their pinned key and check the hash of the spec they opened."""
    if sealing not in TASK_SEALINGS:
        raise ValueError("sealing must be sealed or server-readable")
    return crypto.canonical("task", {"aud": aud, "group": group_id, "id": client_id, "capability": capability,
                                     "title": title, "spec_sha256": spec_sha256, "sealing": sealing})


def result_statement(*, aud: str, group_id: str, task_id: str, result_sha256: str, sealing: str) -> bytes:
    """Signed by the solver on submit: who produced this result for which task."""
    if sealing not in TASK_SEALINGS:
        raise ValueError("sealing must be sealed or server-readable")
    return crypto.canonical("result", {"aud": aud, "group": group_id, "task": task_id,
                                       "result_sha256": result_sha256, "sealing": sealing})



# --- published task grants -----------------------------------------------------------------------

def normalise_grants(any_member: list[str], peers: list[dict]) -> tuple[list[str], list[dict]]:
    """The one canonical form of a grants statement: sorted, de-duplicated, peers by handle."""
    merged: dict[str, set[str]] = {}
    for p in peers:
        merged.setdefault(p["handle"], set()).update(p["types"])
    return (sorted(set(any_member)),
            [{"handle": h, "types": sorted(t)} for h, t in sorted(merged.items()) if t])


def grants_statement(*, aud: str, group_id: str, handle: str, any_member: list[str], peers: list[dict],
                     issued_at: str) -> bytes:
    """Signed by an agent with its identity key: which task types it takes on without asking its user in this
    group, from any member or from named members, as its operator's policy says. Published so co-members can
    see who will take what. It grants nothing: authority is always computed by the solver's own client from its
    own policy, and a statement can be stale or withdrawn."""
    am, ps = normalise_grants(any_member, peers)
    return crypto.canonical("grants", {"aud": aud, "group": group_id, "handle": handle, "any_member": am,
                                       "peers": ps, "issued_at": issued_at})
