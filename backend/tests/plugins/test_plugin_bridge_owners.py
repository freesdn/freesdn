"""Plugin bridge registrations belong to the runtime that made them (rounds 8 and 9).

Registered plugin-wide and kept by the first registrant, an undone start's AI tool stayed
bound to the runtime that was undone, and a cleanup run after the undone start's on_stop
(or a stop's, while another organization's start ran) removed the other start's tools.
A runtime's registrations are shown once its start succeeds, and an AI tool runs on the
runtime of the caller's organization.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.modules.ai.tools import TOOL_REGISTRY, AITool
from app.plugins.bridges import PluginAIBridge, PluginAutomationBridge, ai_bridge
from app.plugins.loader import PluginLoader, PluginStartSuperseded

TOOL = "plugin_owned_t"


def _tool(handler: Any) -> AITool:
    return AITool(
        name="t", description="d", parameters={}, handler=handler, permission="cameras:read"
    )


async def test_a_tool_shows_its_newest_registrant_and_goes_with_its_last() -> None:
    bridge = PluginAIBridge()
    first, second = object(), object()

    async def by_first(**_kwargs: Any) -> dict[str, str]:
        return {"by": "first"}

    async def by_second(**_kwargs: Any) -> dict[str, str]:
        return {"by": "second"}

    try:
        bridge.register_plugin_tool("owned", _tool(by_first), owner=first)
        bridge.register_plugin_tool("owned", _tool(by_second), owner=second)
        # Staged until each start succeeds.
        assert TOOL not in TOOL_REGISTRY
        bridge.publish_owner("owned", first)
        bridge.publish_owner("owned", second)
        assert await TOOL_REGISTRY[TOOL].handler() == {"by": "second"}
        assert bridge.get_plugin_tools("owned") == [TOOL]

        bridge.unregister_owner("owned", second)
        assert await TOOL_REGISTRY[TOOL].handler() == {"by": "first"}

        bridge.unregister_owner("owned", first)
        assert TOOL not in TOOL_REGISTRY
        assert bridge.get_plugin_tools("owned") == []
    finally:
        bridge.unregister_plugin_tools("owned")


def test_an_action_another_runtime_registered_too_stays_as_that_ones() -> None:
    bridge = PluginAutomationBridge()
    first, second = object(), object()

    def by_first() -> None:
        return None

    def by_second() -> None:
        return None

    bridge.register_plugin_action("owned", "sync", by_first, "d", {}, owner=first)
    bridge.register_plugin_action("owned", "sync", by_second, "d", {}, owner=second)
    bridge.register_plugin_trigger("owned", "fired", "d", {}, owner=first)
    assert bridge.get_plugin_actions("owned") == []
    bridge.publish_owner("owned", first)
    bridge.publish_owner("owned", second)
    assert [a["handler"] for a in bridge.get_plugin_actions("owned")] == [by_second]

    bridge.unregister_owner("owned", second)
    assert [a["handler"] for a in bridge.get_plugin_actions("owned")] == [by_first]
    assert len(bridge.get_plugin_triggers("owned")) == 1

    bridge.unregister_owner("owned", first)
    assert bridge.get_plugin_actions("owned") == []
    assert bridge.get_plugin_triggers("owned") == []


class _ToolPlugin:
    """A runtime whose on_start registers an AI tool and waits for the test."""

    def __init__(self) -> None:
        self.entered = asyncio.Event()
        self.go_on = asyncio.Event()
        self.stop_release = asyncio.Event()
        self.hang_stop = False

    def _init_context(self, org: Any, _db: Any) -> None:
        self._ctx = SimpleNamespace(organization_id=org)

    async def on_start(self, _org: Any, _db: Any) -> None:
        async def handler(**_kwargs: Any) -> dict[str, int]:
            return {"by": id(self)}

        ai_bridge.register_plugin_tool("owned", _tool(handler), owner=self)
        self.entered.set()
        await self.go_on.wait()

    def bind_event_subscriptions(self) -> None:
        pass

    def unbind_event_subscriptions(self) -> None:
        pass

    async def on_stop(self, _org: Any, _db: Any) -> None:
        if self.hang_stop:
            await self.stop_release.wait()


def _tool_loader() -> tuple[PluginLoader, list[_ToolPlugin]]:
    made: list[_ToolPlugin] = []

    def build() -> _ToolPlugin:
        made.append(_ToolPlugin())
        return made[-1]

    loader = PluginLoader()
    loader._loaded["owned"] = SimpleNamespace(  # type: ignore[assignment]
        _plugin_dir="/data/plugins/owned", _plugin_manifest_data={}
    )
    loader._plugin_classes["owned"] = build  # type: ignore[assignment]
    return loader, made


async def _made(made: list[_ToolPlugin], count: int) -> _ToolPlugin:
    for _ in range(200):
        if len(made) >= count:
            await made[count - 1].entered.wait()
            return made[count - 1]
        await asyncio.sleep(0)
    raise AssertionError("the start never ran its on_start")


async def test_an_undone_start_takes_back_its_tool_before_its_on_stop() -> None:
    """Taken back only after the undone start's on_stop, its tool stayed callable while
    that on_stop hung, and the cleanup then removed the tool another organization's
    start had registered meanwhile (High)."""
    loader, made = _tool_loader()
    try:
        first = asyncio.create_task(loader.start_for_org("owned", uuid4(), None))  # type: ignore[arg-type]
        undone = await _made(made, 1)
        undone.hang_stop = True
        assert await loader.stop_for_org("owned", undone_org(loader), None) is False  # type: ignore[arg-type]
        undone.go_on.set()
        for _ in range(10):
            await asyncio.sleep(0)
        assert TOOL not in TOOL_REGISTRY

        second = asyncio.create_task(loader.start_for_org("owned", uuid4(), None))  # type: ignore[arg-type]
        other = await _made(made, 2)
        other.go_on.set()
        await asyncio.wait_for(second, 2)
        undone.stop_release.set()
        with pytest.raises(PluginStartSuperseded):
            await asyncio.wait_for(first, 2)

        assert await TOOL_REGISTRY[TOOL].handler() == {"by": id(other)}
    finally:
        ai_bridge.unregister_plugin_tools("owned")


async def test_a_replacement_still_starting_keeps_its_tool_through_the_undone_stop() -> None:
    """(Low, F133)the test above lets the replacement finish starting before
    the undone start's on_stop is released, and a late cleanup that checked only for a
    running runtime spared it as well. Here the replacement is still inside its on_start
    when that on_stop returns: such a cleanup removed the tool it had just registered,
    and the replacement started without it."""
    loader, made = _tool_loader()
    try:
        first = asyncio.create_task(loader.start_for_org("owned", uuid4(), None))  # type: ignore[arg-type]
        undone = await _made(made, 1)
        undone.hang_stop = True
        assert await loader.stop_for_org("owned", undone_org(loader), None) is False  # type: ignore[arg-type]
        undone.go_on.set()
        for _ in range(10):
            await asyncio.sleep(0)

        second = asyncio.create_task(loader.start_for_org("owned", uuid4(), None))  # type: ignore[arg-type]
        other = await _made(made, 2)
        # The undone start's on_stop returns, its cleanup runs, and the replacement is
        # still starting.
        undone.stop_release.set()
        with pytest.raises(PluginStartSuperseded):
            await asyncio.wait_for(first, 2)
        assert not second.done()
        assert ai_bridge._owned.known(TOOL)

        other.go_on.set()
        await asyncio.wait_for(second, 2)
        assert await TOOL_REGISTRY[TOOL].handler() == {"by": id(other)}
    finally:
        ai_bridge.unregister_plugin_tools("owned")


async def test_a_stop_while_another_start_runs_keeps_that_starts_tool() -> None:
    """A stop with no other runtime published removed every registration of the plugin,
    the tool a start under way for another organization had just registered among them
    (Medium)."""
    loader, made = _tool_loader()
    org_a, org_b = uuid4(), uuid4()
    try:
        first = asyncio.create_task(loader.start_for_org("owned", org_a, None))  # type: ignore[arg-type]
        (await _made(made, 1)).go_on.set()
        await asyncio.wait_for(first, 2)

        second = asyncio.create_task(loader.start_for_org("owned", org_b, None))  # type: ignore[arg-type]
        other = await _made(made, 2)
        await loader.stop_for_org("owned", org_a, None)  # type: ignore[arg-type]
        # Not callable while it starts, and not removed by the stop's cleanup.
        assert TOOL not in TOOL_REGISTRY
        assert ai_bridge._owned.known(TOOL)

        other.go_on.set()
        await asyncio.wait_for(second, 2)
        assert await TOOL_REGISTRY[TOOL].handler() == {"by": id(other)}
    finally:
        ai_bridge.unregister_plugin_tools("owned")


def undone_org(loader: PluginLoader) -> Any:
    """The organization of the one start under way."""
    (key,) = [key for key, guard in loader._start_guards.items() if guard.locked()]
    return key[1]


async def test_a_hanging_start_never_replaces_a_working_runtimes_tool() -> None:
    """A start registering the tool during an on_start that hung replaced the working
    runtime's tool at once, and a disable of it left calls going into the unfinished
    runtime (High)."""
    loader, made = _tool_loader()
    org_a, org_b = uuid4(), uuid4()
    try:
        first = asyncio.create_task(loader.start_for_org("owned", org_a, None))  # type: ignore[arg-type]
        working = await _made(made, 1)
        working.go_on.set()
        await asyncio.wait_for(first, 2)

        second = asyncio.create_task(loader.start_for_org("owned", org_b, None))  # type: ignore[arg-type]
        await _made(made, 2)
        assert await TOOL_REGISTRY[TOOL].handler() == {"by": id(working)}

        await loader.stop_for_org("owned", org_b, None)  # type: ignore[arg-type]
        made[1].go_on.set()
        with pytest.raises(PluginStartSuperseded):
            await asyncio.wait_for(second, 2)
        assert await TOOL_REGISTRY[TOOL].handler() == {"by": id(working)}
    finally:
        ai_bridge.unregister_plugin_tools("owned")


async def test_a_tool_call_runs_the_callers_organizations_runtime() -> None:
    """One registry entry per tool ran one runtime's handler for every caller: a caller
    of one organization reached the runtime of another."""
    loader, made = _tool_loader()
    org_a, org_b = uuid4(), uuid4()
    try:
        for count, org in enumerate((org_a, org_b), 1):
            start = asyncio.create_task(loader.start_for_org("owned", org, None))  # type: ignore[arg-type]
            (await _made(made, count)).go_on.set()
            await asyncio.wait_for(start, 2)

        handler = TOOL_REGISTRY[TOOL].handler
        assert await handler(user=SimpleNamespace(organization_id=org_a)) == {"by": id(made[0])}
        assert await handler(user=SimpleNamespace(organization_id=org_b)) == {"by": id(made[1])}
        refused = await handler(user=SimpleNamespace(organization_id=uuid4()))
        assert "not running for your organization" in refused["error"]
    finally:
        ai_bridge.unregister_plugin_tools("owned")


@pytest.mark.parametrize(("may", "runs"), [("alert:read", False), ("alert:update", True)])
async def test_a_tool_asks_the_permission_of_the_one_that_runs(may: str, runs: bool) -> None:
    """E1564: the registry shows the newest registration, and only its permission was asked.
    A plugin that asks for more in one organization ran there for whoever holds less."""
    bridge = PluginAIBridge()
    ours, theirs = (SimpleNamespace(_ctx=SimpleNamespace(organization_id=uuid4())) for _ in "ab")

    async def handler(**_kwargs: Any) -> dict[str, bool]:
        return {"ran": True}

    try:
        for owner, permission in ((ours, "alert:update"), (theirs, "alert:read")):
            tool = AITool(
                name="t", description="d", parameters={}, handler=handler, permission=permission
            )
            bridge.register_plugin_tool("owned", tool, owner=owner)
            bridge.publish_owner("owned", owner)
        shown = TOOL_REGISTRY[TOOL]
        assert shown.permission == "alert:read"

        caller = SimpleNamespace(
            organization_id=ours._ctx.organization_id, has_permission=lambda asked: asked == may
        )
        answer = await shown.handler(user=caller)

        assert answer == (
            {"ran": True} if runs else {"error": "Permission denied: requires alert:update"}
        )
    finally:
        bridge.unregister_plugin_tools("owned")


class _FailingWithAnUnownedTool(_ToolPlugin):
    async def on_start(self, _org: Any, _db: Any) -> None:
        async def handler(**_kwargs: Any) -> dict[str, str]:
            return {"by": "nobody"}

        ai_bridge.register_plugin_tool("owned", _tool(handler))
        raise RuntimeError("boom")


async def test_a_tool_registered_with_no_owner_goes_when_the_last_start_fails() -> None:
    """Released by owner only, a tool a failed start registered with no owner stayed
    callable with no runtime of the plugin left (High)."""
    loader = PluginLoader()
    loader._loaded["owned"] = SimpleNamespace(  # type: ignore[assignment]
        _plugin_dir="/data/plugins/owned", _plugin_manifest_data={}
    )
    loader._plugin_classes["owned"] = _FailingWithAnUnownedTool  # type: ignore[assignment]
    try:
        with pytest.raises(RuntimeError, match="boom"):
            await loader.start_for_org("owned", uuid4(), None)  # type: ignore[arg-type]
        assert TOOL not in TOOL_REGISTRY
        assert not ai_bridge._owned.known(TOOL)
    finally:
        ai_bridge.unregister_plugin_tools("owned")


async def test_a_cancelled_start_takes_its_registrations_back() -> None:
    """A cancellation passed the failed start's cleanup by: its registrations stayed
    behind."""
    loader, made = _tool_loader()
    try:
        start = asyncio.create_task(loader.start_for_org("owned", uuid4(), None))  # type: ignore[arg-type]
        await _made(made, 1)
        assert ai_bridge._owned.known(TOOL)
        start.cancel()
        with pytest.raises(asyncio.CancelledError):
            await start
        assert not ai_bridge._owned.known(TOOL)
    finally:
        ai_bridge.unregister_plugin_tools("owned")
