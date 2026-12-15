"""Agent Skills shipped with agent-net-client (Agent Skills format: a folder with SKILL.md)."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).parent


def path(name: str = "agent-net-join") -> Path:
    """Folder of a bundled skill, e.g. to serve it or copy it into a host's skills folder."""
    p = ROOT / name
    if not (p / "SKILL.md").is_file():
        raise FileNotFoundError(f"no bundled skill named {name}")
    return p
