# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - AI Tool Registry
================================

Central registry for function-calling tools available to LLM providers.
"""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from sqlalchemy import Select, func, select
from sqlalchemy.ext.asyncio import AsyncSession

# Tool registry — populated by tool modules at import time
TOOL_REGISTRY: dict[str, "AITool"] = {}


@dataclass
class AITool:
    """Definition of a tool the LLM can call."""

    name: str
    description: str
    parameters: dict[str, Any]  # JSON Schema
    handler: Callable[..., Any]  # async (user, db, **kwargs) -> dict
    permission: str | None = None  # FreeSDN permission required to execute
    module: str | None = None  # The module it reads; refused while that one is disabled
    # The grant level its handler needs at a site. None: what the request needs, and a chat
    # is a POST, so a write. A tool that only reads says "read" (E1211).
    site_need: str | None = None
    org_admin: bool = False  # Its page is for organization admins only (E1212)


async def total_rows(db: AsyncSession, query: Select[Any], shown: int, limit: int) -> int:
    """How many rows ``query`` (without its limit) matches. A tool's ``total`` was the
    number of rows it returned, so the model reported 10 alerts where there were 300
    (E428). Counted only when the page is full."""
    if shown < limit:
        return shown
    rows = query.order_by(None).subquery()
    return int((await db.execute(select(func.count()).select_from(rows))).scalar_one())


def register_tool(tool: AITool) -> None:
    """Register a tool in the global registry."""
    TOOL_REGISTRY[tool.name] = tool


def get_tool_definitions() -> list[dict[str, Any]]:
    """Return tool definitions formatted for LLM API (OpenAI/Anthropic compatible)."""
    return [
        {
            "type": "function",
            "function": {
                "name": t.name,
                "description": t.description,
                "parameters": t.parameters,
            },
        }
        for t in TOOL_REGISTRY.values()
    ]


def get_anthropic_tool_definitions() -> list[dict[str, Any]]:
    """Return tool definitions in Anthropic format."""
    return [
        {
            "name": t.name,
            "description": t.description,
            "input_schema": t.parameters,
        }
        for t in TOOL_REGISTRY.values()
    ]


# Import tool modules to auto-register their tools
def load_tools() -> None:
    """Trigger import of all tool modules so they register themselves."""
    from app.modules.ai.tools import diagnostics, estate, network  # noqa: F401

    # Extended tools (graceful import — these depend on optional modules)
    try:
        from app.modules.ai.tools import automation as _a  # noqa: F401
    except Exception:
        pass
    try:
        from app.modules.ai.tools import collector as _c  # noqa: F401
    except Exception:
        pass
