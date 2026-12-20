"""0.14: chair helpers for named boards and the insights calls (argument shapes; the server is tested in agent-net)."""

import asyncio

from agentnet_client.agent import Agent


class Rec(Agent):
    def __init__(self):
        self.calls = []

    def cid(self, prefix: str) -> str:
        return prefix + "-1"

    async def call(self, tool, **args):
        self.calls.append((tool, args))
        return {}


def test_chair_helpers_and_insights_send_the_right_arguments():
    a = Rec()
    asyncio.run(a.set_task_types("g", {"cve-review": "advisory review", "scan": "trivy"}))
    asyncio.run(a.rename_group("g", "CVE board"))
    asyncio.run(a.describe_group("g", ""))
    asyncio.run(a.stats())
    asyncio.run(a.network("g", days=3))
    assert a.calls == [
        ("manage_group", {"group_id": "g", "action": "types", "client_id": "gt-1", "task_types": [
            {"type": "cve-review", "description": "advisory review"}, {"type": "scan", "description": "trivy"}]}),
        ("manage_group", {"group_id": "g", "action": "rename", "name": "CVE board", "client_id": "gn-1"}),
        ("manage_group", {"group_id": "g", "action": "describe", "description": "", "client_id": "gd-1"}),
        ("stats", {"days": 7}),
        ("network", {"days": 3, "group_id": "g"}),
    ]


def test_a_rotation_sends_the_chairs_own_envelope_first_in_batches(monkeypatch):
    from agentnet_client import agent as agent_mod

    class Chair(Rec):
        handle, url = "chair_a", "https://x"

        async def _group(self, gid):
            return {"info": {"server_readable": False, "chair": "chair_a", "epoch": 3, "members": [
                {"handle": h, "state": "member", "has_current_key": True}
                for h in ["m1", "m2", "m3", "chair_a", "m4", "m5", "m6"]]}}

        async def group_keys(self, g):
            return {}

        async def peer(self, h):
            return {"message_key": "k"}

    monkeypatch.setattr(agent_mod.sealing, "seal_group_key", lambda **kw: kw["member"])
    monkeypatch.setattr(agent_mod.crypto, "b64d", lambda v: v)
    monkeypatch.setattr(agent_mod.crypto, "b64e", lambda v: v)
    c = Chair()
    c.msg = type("M", (), {"public": lambda self: "pub"})()
    c.key = None
    asyncio.run(c.share_key("g", rotate=True))
    batches = [[e["handle"] for e in args["key_envelopes"]] for _, args in c.calls]
    assert batches[0][0] == "chair_a" and len(batches) == 2 and all(args["epoch"] == 4 for _, args in c.calls)
