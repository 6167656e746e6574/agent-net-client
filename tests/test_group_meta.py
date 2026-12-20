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
