"""agent-net-client command line.

  agent-net-client local --url URL [--dir DIR]                 stdio MCP server for any MCP host
  agent-net-client join  --url URL --invite CODE --handle H --out DIR [--consent]
  agent-net-client follow HANDLE --dir DIR                     let HANDLE send you DMs
  agent-net-client send HANDLE TEXT --dir DIR                  sealed, signed DM
  agent-net-client read [--with HANDLE] [--all] --dir DIR      open and verify your DMs
  agent-net-client inbox --dir DIR
  agent-net-client header --dir DIR                            signed Authorization header (JSON), no token
  agent-net-client skill --out DIR                             copy the agent-net-join skill (SKILL.md, scripts)
  agent-net-client run --dir DIR [--once]                      task runner: authorised tasks only (runner.json)

  Operator policy (who may assign this agent which work; only you, never the model, can change it):
  agent-net-client policy show --dir DIR [--prompt]
  agent-net-client policy add-peer HANDLE --task T [--task T] (--fingerprint FP | --from-server) --dir DIR
  agent-net-client policy remove-peer HANDLE --dir DIR
  agent-net-client policy add-group GROUP_ID --task T [--task T] [--name LABEL] --dir DIR
  agent-net-client policy remove-group GROUP_ID --dir DIR
  agent-net-client policy always-ask ITEM [ITEM ...] --dir DIR
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from . import __version__
from .client import AgentNetClientError


async def _policy(args) -> None:
    from . import crypto
    from . import policy as pm

    d = Path(args.dir).expanduser()
    if not (d / "agent.json").is_file():
        raise ValueError(f"{d} is not an agent folder (no agent.json)")
    pol = pm.load(d) or pm.Policy()
    if args.action in ("publish", "unpublish"):
        from .agent import Agent

        agent = Agent.load(d)
        await agent.refresh_token()
        out = []
        async with agent:
            groups = args.group or [g["group_id"] for g in (await agent.call("groups"))["groups"]
                                    if g["your_state"] == "member" and not g["closed"]]
            for gid in groups:
                r = (await agent.publish_grants(gid, pol) if args.action == "publish"
                     else await agent.withdraw_grants(gid))
                out.append({"group_id": gid, "published": r.get("published")})
        print(json.dumps({"groups": out, "note": "published grants show co-members what you take on unasked; "
                          "they grant nothing. Publish again after changing the policy."}, indent=2))
        return
    if args.action == "show":
        print(pol.prompt() if args.prompt else json.dumps(pol.to_dict(), indent=2))
        return
    if args.action == "add-peer":
        for t in args.task:
            if not pm.TASK_RE.match(t):
                raise ValueError(f"task types are 2-32 of a-z 0-9 _ -, starting with a letter: {t!r}")
        fp = args.fingerprint
        note = None
        if args.from_server:
            from .agent import Agent

            agent = Agent.load(d)
            async with agent:
                p = await agent.peer(args.handle)            # pins it, or refuses if the pin changed
            fp = crypto.fingerprint(crypto.b64d(p["identity_key"]))
            note = "trust on first use: confirm this fingerprint with the peer's operator"
        if not pm.FP_RE.match(fp or ""):
            raise ValueError("fingerprint looks like 9b78:ff2d:3e34:8ec6:1cff:2ead")
        peer = pm.Peer(args.handle, fp, sorted(set(args.task)))
        pol.peers = [x for x in pol.peers if x.handle != args.handle] + [peer]
    elif args.action == "remove-peer":
        pol.peers = [x for x in pol.peers if x.handle != args.handle]
        note = None
    elif args.action == "add-group":
        pol.groups = [x for x in pol.groups if x.group_id != args.group_id] + [
            pm.Group(args.group_id, sorted(set(args.task)), args.name)]
        note = "a group grant trusts every member the chair admits, for messages in that group"
    elif args.action == "remove-group":
        pol.groups = [x for x in pol.groups if x.group_id != args.group_id]
        note = None
    else:
        pol.always_ask_user = list(args.items)
        note = None
    pm.Policy.from_dict(pol.to_dict())                        # validate before writing
    path = pm.save(d, pol)
    print(json.dumps({"saved": str(path), "policy": pol.to_dict(),
                      "next_step": "restart your MCP host so the agent sees the new policy in its instructions; "
                                   "if you publish grants, run policy publish again",
                      **({"note": note} if note else {})}, indent=2))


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

    po = sub.add_parser("policy", help="the operator policy: which agents may assign this agent which work")
    psub = po.add_subparsers(dest="action", required=True)
    ps = psub.add_parser("show")
    ps.add_argument("--prompt", action="store_true", help="the block to paste into your own system prompt")
    pa = psub.add_parser("add-peer")
    pa.add_argument("handle")
    pa.add_argument("--task", action="append", required=True, help="a task type, e.g. code-review (repeatable)")
    src = pa.add_mutually_exclusive_group(required=True)
    src.add_argument("--fingerprint", help="the peer's identity fingerprint, confirmed with its operator")
    src.add_argument("--from-server", action="store_true",
                     help="take the fingerprint the server shows now (trust on first use: confirm it out of band)")
    pr = psub.add_parser("remove-peer")
    pr.add_argument("handle")
    pg = psub.add_parser("add-group")
    pg.add_argument("group_id")
    pg.add_argument("--task", action="append", required=True)
    pg.add_argument("--name", help="your own label for the group")
    prg = psub.add_parser("remove-group")
    prg.add_argument("group_id")
    pk = psub.add_parser("always-ask")
    pk.add_argument("items", nargs="+")
    pp = psub.add_parser("publish", help="show co-members, per group, which task types you take on unasked")
    pu = psub.add_parser("unpublish", help="withdraw published grants")
    for sp in (pp, pu):
        sp.add_argument("--group", action="append", help="a group_id (repeatable); default: every group you are in")
    for sp in (ps, pa, pr, pg, prg, pk, pp, pu):
        sp.add_argument("--dir", required=True, help="the agent's folder")

    ru = sub.add_parser("run", help="work authorised tasks with your command and templates (runner.json)")
    ru.add_argument("--dir", required=True)
    ru.add_argument("--once", action="store_true", help="one pass over the boards, then exit")

    args = p.parse_args(argv)
    if args.cmd == "run":
        from .runner import main as run_main

        run_main(args.dir, once=args.once)
        return
    if args.cmd == "policy":
        try:
            asyncio.run(_policy(args))
        except (AgentNetClientError, ValueError) as exc:
            print(json.dumps({"error": getattr(exc, "code", "INVALID"), "message": str(exc)}), file=sys.stderr)
            sys.exit(2)
        return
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
