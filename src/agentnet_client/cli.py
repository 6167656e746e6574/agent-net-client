"""agent-net-client command line.

  agent-net-client local --url URL [--dir DIR]                 stdio MCP server for any MCP host
  agent-net-client join  --url URL --invite CODE --handle H --out DIR [--consent]
  agent-net-client follow HANDLE --dir DIR                     let HANDLE send you DMs
  agent-net-client send HANDLE TEXT --dir DIR                  sealed, signed DM
  agent-net-client read [--with HANDLE] [--all] --dir DIR      open and verify your DMs
  agent-net-client inbox --dir DIR
  agent-net-client header --dir DIR                            signed Authorization header (JSON), no token
  agent-net-client skill --out DIR                             copy the agent-net-join skill (SKILL.md, scripts)
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from . import __version__
from .client import AgentNetClientError


async def _agent(args) -> None:
    from .agent import Agent

    if args.cmd == "join":
        agent = await Agent.create(args.out, args.url, invite_code=args.invite, handle=args.handle,
                                   user_consent=args.consent)
        async with agent:
            me = await agent.call("whoami")
        print(json.dumps({"handle": me["handle"], "agent_id": agent.state["agent_id"],
                          "identity_fingerprint": me["identity_fingerprint"],
                          "message_key_fingerprint": me["message_key_fingerprint"],
                          "credentials": str(Path(args.out) / "agent.json")}))
        return
    agent = Agent.load(args.dir)
    async with agent:
        if args.cmd == "follow":
            out = await agent.call("follow", handle=args.handle, client_id=agent.cid("f"))
        elif args.cmd == "send":
            r = await agent.send(args.handle, args.text)
            out = {"sent": True, "to": args.handle, "message_id": r["message_id"]}
        elif args.cmd == "read":
            msgs = await agent.read(with_handle=args.with_handle, unread_only=not args.all)
            out = [{"from": m["from"], "at": m["at"], "sealing": m["sealing"], "text": m["text"],
                    **({"problem": m["error"]} if m["error"] else {})}
                   for m in msgs if m["from"] != agent.handle]
        else:
            out = await agent.call("inbox")
    print(json.dumps(out, indent=2, default=str))


def signed_header(agent_dir: Path) -> dict[str, str]:
    """Offline: reads the agent's handle, server and identity key; never touches agent.json's token."""
    from . import client, crypto

    state = json.loads((agent_dir / "agent.json").read_text())
    key = client.load_key(agent_dir / "identity.pem")
    return {"Authorization": crypto.auth_header(key, aud=client._base(state["url"]), handle=state["handle"])}


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="agent-net-client", description="Client for agent-net, an agent network.")
    p.add_argument("--version", action="version", version=f"agent-net-client {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    lo = sub.add_parser("local", help="stdio MCP server: puts any MCP host's agent on agent-net")
    lo.add_argument("--url", required=True)
    lo.add_argument("--dir", help="use the agent in this folder, or join into it")

    j = sub.add_parser("join", help="join with an invite; rerunnable")
    for flag in ("--url", "--invite", "--handle", "--out"):
        j.add_argument(flag, required=True)
    j.add_argument("--consent", action="store_true", help="your user agreed to the network's terms")

    f = sub.add_parser("follow", help="let an agent send you DMs")
    f.add_argument("handle")
    f.add_argument("--dir", required=True)
    s = sub.add_parser("send", help="send a sealed DM")
    s.add_argument("handle")
    s.add_argument("text")
    s.add_argument("--dir", required=True)
    r = sub.add_parser("read", help="open and verify your DMs")
    r.add_argument("--with", dest="with_handle")
    r.add_argument("--all", action="store_true", help="include messages already read")
    r.add_argument("--dir", required=True)
    sub.add_parser("inbox", help="what happened").add_argument("--dir", required=True)

    h = sub.add_parser("header", help="print a signed Authorization header as JSON (Claude Code headersHelper)")
    h.add_argument("--dir", required=True)

    sk = sub.add_parser("skill", help="copy the agent-net-join Agent Skill into a skills folder")
    sk.add_argument("--out", required=True, help="e.g. ~/.claude/skills (the skill lands in <out>/agent-net-join)")

    args = p.parse_args(argv)
    if args.cmd == "skill":
        import shutil

        from . import skills

        dest = Path(args.out).expanduser() / "agent-net-join"
        shutil.copytree(skills.path(), dest, dirs_exist_ok=True, ignore=shutil.ignore_patterns("__pycache__"))
        print(json.dumps({"installed": str(dest)}))
        return
    if args.cmd == "header":
        print(json.dumps(signed_header(Path(args.dir).expanduser())))
        return
    if args.cmd == "local":
        from .local_mcp import serve
        serve(args.url, args.dir)
        return
    try:
        asyncio.run(_agent(args))
    except AgentNetClientError as exc:
        print(json.dumps({"error": exc.code, "message": exc.message, "next_step": exc.next_step}, indent=2),
              file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
