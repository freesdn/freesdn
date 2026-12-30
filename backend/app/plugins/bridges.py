# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Plugin Bridges
==============================

Bridges that connect plugins to the automation engine and AI tool system.

- ``PluginAutomationBridge``: Lets plugins register custom triggers and actions
- ``PluginAIBridge``: Lets plugins register AI tools

These are singletons created at module level, imported by sdk.py and loader.py.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from app.core.url_secrets import reply_text

logger = logging.getLogger(__name__)

#: Maximum registrations per plugin (prevents resource exhaustion)
MAX_TRIGGERS_PER_PLUGIN = 50
MAX_ACTIONS_PER_PLUGIN = 50
MAX_TOOLS_PER_PLUGIN = 20
# Cap a plugin AI-tool's SUCCESS-path return (the error path is already bounded).
# Symmetry with the Fabric executor's bounded plugin output — a plugin must not be
# able to push an unbounded blob back through the AI tool channel.
_MAX_TOOL_RESULT_BYTES = 256 * 1024

# SECURITY (PS-11): permission assigned to a plugin AI tool that declares NONE.
# No role grants this string (it is not in any role's permission set), so
# has_permission() returns True only for super_admin (implicit-grant) — i.e. an
# undeclared plugin tool is super_admin-only rather than ungated-for-everyone.
_UNDECLARED_PLUGIN_TOOL_PERMISSION = "plugin:undeclared_ai_tool"

#: Allowed pattern for trigger/action type names
_TYPE_NAME_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]{0,98}[a-z0-9]$")


@dataclass
class _Registration:
    owner: object | None
    value: Any
    live: bool


def _organization_of(owner: object | None) -> str | None:
    ctx = getattr(owner, "_ctx", None)
    organization_id = getattr(ctx, "organization_id", None)
    return str(organization_id) if organization_id is not None else None


class _Owned:
    """Who registered each entry: the runtimes (one per organization) whose on_start
    registered it, oldest first. A runtime's registrations are staged until its start
    succeeds (:meth:`publish`), so a start that hangs or is undone never replaces a
    working runtime's entry; one with no owner is live at once. An entry shows
    its newest live registrant's value and goes with its last registrant. Kept
    plugin-wide by the first registrant, an undone start's AI tool stayed bound to the
    runtime that was undone, and a late plugin-wide cleanup removed a replacement
    start's entries."""

    def __init__(self) -> None:
        self._by_key: dict[str, list[_Registration]] = {}
        self._plugin_of: dict[str, str] = {}

    def add(self, plugin_id: str, key: str, owner: object | None, value: Any) -> bool:
        """Register ``value`` for ``owner``; False when that owner already has."""
        stack = self._by_key.setdefault(key, [])
        if any(registration.owner is owner for registration in stack):
            return False
        stack.append(_Registration(owner, value, live=owner is None))
        self._plugin_of[key] = plugin_id
        return True

    def known(self, key: str) -> bool:
        return key in self._by_key

    def keys_of(self, plugin_id: str) -> list[str]:
        return [key for key, owner_plugin in self._plugin_of.items() if owner_plugin == plugin_id]

    def live(self, key: str) -> list[_Registration]:
        return [registration for registration in self._by_key.get(key, []) if registration.live]

    def shown(self, key: str) -> Any | None:
        live = self.live(key)
        return live[-1].value if live else None

    def for_caller(self, key: str, organization_id: str | None) -> _Registration | None:
        """The live registration a caller of ``organization_id`` reaches: its own
        organization's runtime, else one with no owner; a caller of no organization
        reaches the newest."""
        live = self.live(key)
        if organization_id is None:
            return live[-1] if live else None
        for registration in reversed(live):
            if _organization_of(registration.owner) == organization_id:
                return registration
        for registration in reversed(live):
            if registration.owner is None:
                return registration
        return None

    def publish(self, keys: list[str], owner: object) -> None:
        for key in keys:
            for registration in self._by_key.get(key, []):
                if registration.owner is owner:
                    registration.live = True

    def remove_owner(self, keys: list[str], owner: object | None) -> None:
        for key in keys:
            stack = self._by_key.get(key)
            if not stack:
                continue
            kept = [registration for registration in stack if registration.owner is not owner]
            if kept:
                self._by_key[key] = kept
            else:
                del self._by_key[key]
                self._plugin_of.pop(key, None)

    def drop(self, keys: list[str]) -> None:
        for key in keys:
            self._by_key.pop(key, None)
            self._plugin_of.pop(key, None)

    def clear(self) -> None:
        self._by_key.clear()
        self._plugin_of.clear()


def _listed(listing: dict[str, list[dict[str, Any]]], plugin_id: str, owned: _Owned) -> None:
    """Make the plugin's listing what its registrations show now, in order."""
    entries = listing.setdefault(plugin_id, [])
    keys = owned.keys_of(plugin_id)
    present = {entry.get("type") for entry in entries}
    for key in keys:
        shown = owned.shown(key)
        if key not in present and shown is not None:
            entries.append(shown)
    for at in range(len(entries) - 1, -1, -1):
        value = owned.shown(entries[at].get("type", ""))
        if value is None:
            del entries[at]
        else:
            entries[at] = value
    if not entries:
        listing.pop(plugin_id, None)


class PluginAutomationBridge:
    """
    Allows plugins to register custom triggers and actions with the
    automation engine.

    Triggers are registered as event patterns that the automation engine
    listens for. Actions are registered as handler functions that execute
    when a rule fires.
    """

    def __init__(self) -> None:
        # plugin_id -> list of registered trigger type strings
        self._plugin_triggers: dict[str, list[dict[str, Any]]] = {}
        # plugin_id -> list of registered action type strings
        self._plugin_actions: dict[str, list[dict[str, Any]]] = {}
        self._triggers_owned = _Owned()
        self._actions_owned = _Owned()

    def register_plugin_trigger(
        self,
        plugin_id: str,
        trigger_type: str,
        description: str,
        schema: dict[str, Any],
        owner: object | None = None,
    ) -> None:
        """
        Register a plugin event type as an automation trigger.

        The trigger fires when the plugin emits an event matching
        ``plugin.{plugin_id}.{trigger_type}``.
        """
        if not _TYPE_NAME_PATTERN.match(trigger_type):
            raise ValueError(f"Invalid trigger_type: '{trigger_type}'")

        full_type = f"plugin.{plugin_id}.{trigger_type}"
        owned = self._triggers_owned
        if not owned.known(full_type) and len(owned.keys_of(plugin_id)) >= (
            MAX_TRIGGERS_PER_PLUGIN
        ):
            raise ValueError(
                f"Plugin {plugin_id} exceeded max triggers ({MAX_TRIGGERS_PER_PLUGIN})"
            )
        entry = {
            "type": full_type,
            "short_type": trigger_type,
            "description": description[:500],
            "schema": schema,
            "plugin_id": plugin_id,
        }
        if not owned.add(plugin_id, full_type, owner, entry):
            logger.debug("Plugin %s trigger already registered: %s", plugin_id, full_type)
            return
        _listed(self._plugin_triggers, plugin_id, owned)
        logger.info("Plugin %s registered trigger: %s", plugin_id, full_type)

    def register_plugin_action(
        self,
        plugin_id: str,
        action_type: str,
        handler: Callable[..., Any],
        description: str,
        params_schema: dict[str, Any],
        owner: object | None = None,
    ) -> None:
        """
        Publish a plugin function to the Fabric catalogue as an action.

        NOT to the automation engine. This docstring used to say "when an
        automation rule uses this action type, the handler is called with the
        action params and execution context", which no rule could do -- see the
        note at the end of this method for why, and what to use instead.
        """
        if not _TYPE_NAME_PATTERN.match(action_type):
            raise ValueError(f"Invalid action_type: '{action_type}'")

        full_type = f"plugin.{plugin_id}.{action_type}"
        owned = self._actions_owned
        if not owned.known(full_type) and len(owned.keys_of(plugin_id)) >= MAX_ACTIONS_PER_PLUGIN:
            raise ValueError(f"Plugin {plugin_id} exceeded max actions ({MAX_ACTIONS_PER_PLUGIN})")
        entry = {
            "type": full_type,
            "short_type": action_type,
            "description": description[:500],
            "params_schema": params_schema,
            "handler": handler,
            "plugin_id": plugin_id,
        }
        if not owned.add(plugin_id, full_type, owner, entry):
            logger.debug("Plugin %s action already registered: %s", plugin_id, full_type)
            return
        _listed(self._plugin_actions, plugin_id, owned)

        # DELIBERATELY NOT registered into the automation engine.
        #
        # This used to write ``automation_engine._action_handlers[full_type] =
        # handler``, and that write was dead in a way that actively broke
        # things. The engine looks handlers up by ``action.action_type``, which
        # ``Action.from_dict`` builds with ``ActionType(...)`` -- a closed
        # StrEnum. ``ActionType("plugin.x.y")`` raises, so a rule can never NAME
        # the key, so the handler could never be reached.
        #
        # What it did do: put a plain ``str`` into a dict typed
        # ``dict[ActionType, ...]``. ``implemented_action_types()`` returns that
        # dict's keys, and the rule-create endpoint formats them with
        # ``t.value`` when rejecting an unsupported action -- which raised
        # AttributeError on the str, turning a helpful 422 into a 500. Installing
        # any plugin that registered one action broke that error path for every
        # rule in the process.
        #
        # And it was a loaded gun. If ``ActionType`` ever grew a ``_missing_``,
        # or the lookup moved to raw strings, this entry would instantly become
        # a REACHABLE cross-tenant execution path: one handler, captured from
        # whichever organization started the plugin first, callable by a rule in
        # any other. That is the same tenancy hazard the Fabric tier gate exists
        # to prevent (see ``services/automation.py``).
        #
        # The action still reaches the Fabric catalogue through
        # ``get_plugin_actions()`` above, which is the discovery path that works.
        logger.info("Plugin %s registered action: %s", plugin_id, full_type)

    def publish_owner(self, plugin_id: str, owner: object) -> None:
        """Show the triggers and actions ``owner`` registered: its start succeeded."""
        for listing, owned in (
            (self._plugin_triggers, self._triggers_owned),
            (self._plugin_actions, self._actions_owned),
        ):
            owned.publish(owned.keys_of(plugin_id), owner)
            _listed(listing, plugin_id, owned)

    def unregister_owner(self, plugin_id: str, owner: object | None) -> None:
        """Take back the triggers and actions ``owner`` registered for the plugin; an
        entry another runtime registered too stays, as that runtime's."""
        for listing, owned in (
            (self._plugin_triggers, self._triggers_owned),
            (self._plugin_actions, self._actions_owned),
        ):
            owned.remove_owner(owned.keys_of(plugin_id), owner)
            _listed(listing, plugin_id, owned)

    def unregister_plugin(self, plugin_id: str) -> None:
        """Remove all triggers and actions for a plugin."""
        # Clean up triggers
        self._plugin_triggers.pop(plugin_id, None)
        self._triggers_owned.drop(self._triggers_owned.keys_of(plugin_id))

        # Nothing to unwind in the automation engine: registration never puts
        # anything there. See the note in register_plugin_action.
        actions = self._plugin_actions.pop(plugin_id, [])
        self._actions_owned.drop(self._actions_owned.keys_of(plugin_id))
        if actions:
            logger.info("Unregistered %d actions for plugin %s", len(actions), plugin_id)

    def get_plugin_triggers(self, plugin_id: str | None = None) -> list[dict[str, Any]]:
        """Get registered triggers for a plugin, or all plugins."""
        if plugin_id:
            return list(self._plugin_triggers.get(plugin_id, []))
        return [t for triggers in self._plugin_triggers.values() for t in triggers]

    def get_plugin_actions(self, plugin_id: str | None = None) -> list[dict[str, Any]]:
        """Get registered actions for a plugin, or all plugins."""
        if plugin_id:
            return list(self._plugin_actions.get(plugin_id, []))
        result = []
        for actions in self._plugin_actions.values():
            for a in actions:
                result.append({k: v for k, v in a.items() if k != "handler"})
        return result


class PluginAIBridge:
    """
    Allows plugins to register tools that the AI assistant can call.

    Tools are prefixed with ``plugin_{plugin_id}_`` to avoid name collisions
    with built-in tools.
    """

    def __init__(self) -> None:
        # plugin_id -> list of registered tool names
        self._plugin_tools: dict[str, list[str]] = {}
        self._owned = _Owned()

    def register_plugin_tool(self, plugin_id: str, tool: Any, owner: object | None = None) -> None:
        """
        Register a plugin tool with the AI tool registry.

        The tool name is auto-prefixed with ``plugin_{plugin_id}_``.
        """
        from app.modules.ai.tools import TOOL_REGISTRY, AITool

        prefixed_name = f"plugin_{plugin_id}_{tool.name}"
        if not self._owned.known(prefixed_name) and len(self._owned.keys_of(plugin_id)) >= (
            MAX_TOOLS_PER_PLUGIN
        ):
            raise ValueError(f"Plugin {plugin_id} exceeded max AI tools ({MAX_TOOLS_PER_PLUGIN})")

        # Prevent overwriting built-in tools (and another bridge's): one of this
        # bridge's own takes another registrant.
        if prefixed_name in TOOL_REGISTRY and not self._owned.known(prefixed_name):
            logger.warning(
                "AI tool '%s' already registered, skipping for plugin %s",
                prefixed_name,
                plugin_id,
            )
            return

        # SECURITY (PS-11): a plugin-registered AI tool MUST be gated by a
        # permission. _execute_tool (modules/ai/service.py) SKIPS the RBAC check
        # when ``tool.permission`` is falsy, and a plugin tool's handler runs with
        # the calling user's RAW user+db (it is NOT SDK-org-scoped), so an
        # undeclared permission = an ungated privileged action invocable by ANY
        # chat user. Fail closed: coerce a missing permission to a sentinel that
        # no role grants, so an undeclared tool is super_admin-only until the
        # author declares a real permission in plugin.yaml.
        effective_permission = tool.permission or _UNDECLARED_PLUGIN_TOOL_PERMISSION
        if not tool.permission:
            logger.warning(
                "Plugin %s registered AI tool '%s' with NO permission; gating it "
                "super_admin-only (%s). Declare a permission in plugin.yaml to "
                "make it usable by the intended roles.",
                plugin_id,
                tool.name,
                _UNDECLARED_PLUGIN_TOOL_PERMISSION,
            )

        # Wrap the handler to add error sanitization
        original_handler = tool.handler

        async def wrapped_handler(**kwargs: Any) -> dict[str, Any]:
            # Supervised like every other entry into plugin code. An AI tool is
            # the least predictable of them -- it runs on whatever an assistant
            # decided to call after reading a sentence a user typed -- and it
            # had no timeout at all before this.
            # Bind the caller into the request-scoped context for the duration
            # of the tool call.
            #
            # A plugin AI tool handler is invoked with the caller's RAW user and
            # session -- it is not routed through the org-scoped SDK the rest of
            # a plugin uses -- so tenancy was entirely the author's problem, and
            # the first plugin written against it (ai-ops-tools) got it wrong:
            # it filtered on ``user.site_ids``, an attribute that does not
            # exist, so a site-limited caller saw the whole organization.
            #
            # Binding here means the SDK works correctly INSIDE a tool handler:
            # ``site_ids_for_request()`` returns the caller's grants,
            # ``assert_site_access_for_request()`` enforces them, and
            # intersects the plugin's authority with the caller's. An author who
            # uses ``self.ctx`` now gets the right answer by default instead of
            # having to know it is not the default.
            from starlette.exceptions import HTTPException

            from app.core.site_access import current_user_var
            from app.plugins.sdk import (
                RequestRefused,
                bind_request_caller,
                reset_request_caller,
            )
            from app.plugins.supervision import PluginQuarantined, supervisor

            caller = kwargs.get("user")
            caller_token = bind_request_caller(caller) if caller is not None else None
            site_token = current_user_var.set(caller) if caller is not None else None

            try:
                async with supervisor.guard(plugin_id, "ai_tool") as limit:
                    try:
                        result: dict[str, Any] = await original_handler(**kwargs)
                    except (RequestRefused, HTTPException) as exc:
                        # What the SDK refuses the caller, or a site they do not reach: the
                        # answer, as a route's, and no failure of the plugin (E1040).
                        if isinstance(exc, HTTPException) and exc.status_code >= 500:
                            raise
                        said = exc.detail if isinstance(exc, HTTPException) else exc
                        return {"error": reply_text(said)}
            except PluginQuarantined as exc:
                # Tell the assistant plainly. A generic internal error would
                # invite it to retry, which is the one thing that must not
                # happen to a plugin already failing.
                return {"error": reply_text(exc), "retryable": False}
            except Exception as exc:
                # A TimeoutError of its own, of a request it made, is not the tool's (E1026).
                if isinstance(exc, TimeoutError) and limit.expired():
                    logger.warning("Plugin tool %s timed out", prefixed_name)
                    return {"error": f"Plugin tool {prefixed_name} timed out"}
                logger.exception("Plugin tool %s failed", prefixed_name)
                return {"error": f"Plugin tool {prefixed_name} encountered an internal error"}
            finally:
                # Reset in a finally, not after the call: an exception that
                # escaped would otherwise leave the caller bound in a context
                # that outlives the request and leak it into the next one.
                if caller_token is not None:
                    reset_request_caller(caller_token)
                if site_token is not None:
                    current_user_var.reset(site_token)
            # Bound the success-path return so a plugin can't emit an unbounded blob.
            try:
                import json as _json

                if len(_json.dumps(result, default=str)) > _MAX_TOOL_RESULT_BYTES:
                    logger.warning("Plugin tool %s result exceeded cap; dropped", prefixed_name)
                    return {"error": "Plugin tool result too large", "truncated": True}
            except (TypeError, ValueError):
                return {"error": "Plugin tool returned a non-serializable result"}
            return result

        built = AITool(
            name=prefixed_name,
            description=f"[Plugin: {plugin_id}] {tool.description}"[:500],
            parameters=tool.parameters,
            handler=wrapped_handler,
            permission=effective_permission,
        )
        if not self._owned.add(plugin_id, prefixed_name, owner, built):
            logger.debug("Plugin %s AI tool already registered: %s", plugin_id, prefixed_name)
            return
        self._expose(plugin_id)

        logger.info("Plugin %s registered AI tool: %s", plugin_id, prefixed_name)

    def _expose(self, plugin_id: str) -> None:
        """Make the registry hold the plugin's tools that have a live registrant, each
        one entry that runs the caller's organization's own: one registrant's
        handler for every caller ran another organization's runtime."""
        from app.modules.ai.tools import TOOL_REGISTRY, AITool, register_tool

        names = self._plugin_tools.setdefault(plugin_id, [])
        for name in self._owned.keys_of(plugin_id):
            newest = self._owned.shown(name)
            if newest is None:
                if name in names:
                    names.remove(name)
                    TOOL_REGISTRY.pop(name, None)
                continue
            register_tool(
                AITool(
                    name=name,
                    description=newest.description,
                    parameters=newest.parameters,
                    handler=self._dispatcher(name, newest.permission),
                    permission=newest.permission,
                )
            )
            if name not in names:
                names.append(name)
        for name in [name for name in names if not self._owned.known(name)]:
            names.remove(name)
            TOOL_REGISTRY.pop(name, None)
        if not names:
            self._plugin_tools.pop(plugin_id, None)

    def _dispatcher(self, name: str, asked: str | None) -> Callable[..., Any]:
        owned = self._owned

        async def dispatch(**kwargs: Any) -> dict[str, Any]:
            caller = kwargs.get("user")
            organization_id = getattr(caller, "organization_id", None)
            registration = owned.for_caller(
                name, str(organization_id) if organization_id is not None else None
            )
            if registration is None:
                return {
                    "error": f"Plugin tool {name} is not running for your organization",
                    "retryable": False,
                }
            # The chat asked for ``asked``, the newest registration's: the one that runs here
            # may need another, and its handler goes with the caller's own login (E1564).
            needed = registration.value.permission
            if needed != asked and (caller is None or not caller.has_permission(needed)):
                return {"error": f"Permission denied: requires {needed}"}
            result: dict[str, Any] = await registration.value.handler(**kwargs)
            return result

        return dispatch

    def publish_owner(self, plugin_id: str, owner: object) -> None:
        """Make the AI tools ``owner`` registered callable: its start succeeded."""
        self._owned.publish(self._owned.keys_of(plugin_id), owner)
        self._expose(plugin_id)

    def unregister_owner(self, plugin_id: str, owner: object | None) -> None:
        """Take back the AI tools ``owner`` registered for the plugin: a tool another
        runtime registered too stays, run for that runtime's organization."""
        self._owned.remove_owner(self._owned.keys_of(plugin_id), owner)
        self._expose(plugin_id)

    def unregister_plugin_tools(self, plugin_id: str) -> None:
        """Remove all AI tools for a plugin."""
        from app.modules.ai.tools import TOOL_REGISTRY

        tool_names = self._plugin_tools.pop(plugin_id, [])
        self._owned.drop(self._owned.keys_of(plugin_id))
        for name in tool_names:
            TOOL_REGISTRY.pop(name, None)

        if tool_names:
            logger.info("Unregistered %d AI tools for plugin %s", len(tool_names), plugin_id)

    def get_plugin_tools(self, plugin_id: str | None = None) -> list[str]:
        """Get registered tool names for a plugin, or all plugins."""
        if plugin_id:
            return list(self._plugin_tools.get(plugin_id, []))
        return [name for names in self._plugin_tools.values() for name in names]


# Module-level singletons
automation_bridge = PluginAutomationBridge()
ai_bridge = PluginAIBridge()
