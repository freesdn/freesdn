# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — Gateway MikroTik Interfaces service
==============================================

Read-and-stage for RouterOS interface configuration: physical
ethernet, bridge interfaces and bridge ports/VLAN tables, VLAN
sub-interfaces, plus enable/disable toggles. Mirrors the shape of
``adapter_opnsense_interfaces.py`` so the same Pending Changes UX
covers MikroTik L2 plumbing.

- Reads run live against the controller.
- Writes are STAGED in ``core.adapter_pending_changes``.
- Apply uses the existing dispatcher in ``gateway_vpn.apply_change``
  and the dual-gate (``ADAPTER_READ_ONLY=false`` AND ``force=true``).

Supported features::

    mikrotik.interfaces.toggle        create  (target_id=iface id, payload {enabled: bool})
    mikrotik.interfaces.vlan          create | update | delete
    mikrotik.interfaces.bridge        create | update | delete
    mikrotik.interfaces.bridge_vlan   create | delete

None of them may cut FreeSDN off: switching off or removing the interface FreeSDN reaches
the router through (or a VLAN it rides on), or giving that VLAN another ID or parent, is
refused (409, nothing written). The guard here goes by the address FreeSDN connects to;
``adapter_mikrotik_reach`` looks, before the apply, for the interface its connection comes
in by when that is another, and asks first about VLAN filtering, or a VLAN table entry, of
the bridge it comes in by.

Bridge VLAN entries are immutable on RouterOS — the canonical
"update" idiom is delete-then-recreate, so update is not exposed.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from fastapi import HTTPException

from app.adapters.mikrotik.adapter import _id_key
from app.services.adapter_base import GatewayServiceBase
from app.services.adapter_mikrotik_clears import refuse_emptied_fields
from app.services.adapter_redaction import redact_secrets

# (feature, operation) → bound MikroTik client method name. The
# applier dispatches by these tuples; entries that depend on payload
# (``toggle``) are resolved inline.
_APPLY: dict[tuple[str, str], str] = {
    # Toggle is a payload-driven enable/disable — applier picks the
    # exact method, this entry just acts as a presence marker.
    ("mikrotik.interfaces.toggle", "create"): "enable_interface",
    # VLAN sub-interfaces — full CRUD.
    ("mikrotik.interfaces.vlan", "create"): "add_vlan_interface",
    ("mikrotik.interfaces.vlan", "update"): "update_vlan_interface",
    ("mikrotik.interfaces.vlan", "delete"): "delete_vlan_interface",
    # Bridges — the Interfaces tab's create, edit and delete (before 27.01 the tab
    # staged them and every one was refused at apply: there was no entry here).
    ("mikrotik.interfaces.bridge", "create"): "add_bridge_interface",
    ("mikrotik.interfaces.bridge", "update"): "update_bridge_interface",
    ("mikrotik.interfaces.bridge", "delete"): "delete_bridge_interface",
    # Bridge VLANs — add+delete only (RouterOS doesn't natively
    # patch bridge/vlan rows).
    ("mikrotik.interfaces.bridge_vlan", "create"): "add_bridge_vlan",
    ("mikrotik.interfaces.bridge_vlan", "delete"): "delete_bridge_vlan",
}


def _strict_enabled(value: Any) -> bool:
    """The toggle's ``enabled``: a JSON boolean, or the strings "true" / "false".

    It was ``bool(payload.get("enabled", False))``: the string "false" switched the
    interface on, and a payload without the field switched it off (the router's uplink
    included). Anything else is refused before the router is contacted.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in ("true", "false"):
        return value.strip().lower() == "true"
    raise HTTPException(
        400,
        detail='interfaces.toggle needs "enabled": true or false; nothing was written',
    )


async def management_address(host: str) -> str | None:
    """The address FreeSDN reaches the router at: the host itself, or what it resolves to.

    None when the name does not resolve (then FreeSDN cannot reach the router either).
    """
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", host):
        return None
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        return None
    return str(infos[0][4][0]) if infos else None


def listed_row(rows: Any, target_id: str | None, what: str) -> dict[str, Any]:
    """The row a write names, found as RouterOS finds it: by its id in either case
    (``*a`` is ``*A``) or, on a menu whose rows have one, by its name.

    Refused (409) when the router does not list it. The guards compared the id as it was
    sent and let the write through when no row matched, so FreeSDN's own login went by
    ``*a`` or by its name (E258)."""
    wanted = str(target_id or "").strip()
    for row in rows if isinstance(rows, list) and wanted else []:
        if isinstance(row, dict) and (
            _id_key(str(row.get(".id") or "")) == _id_key(wanted) or row.get("name") == wanted
        ):
            return row
    raise HTTPException(
        409,
        detail=(
            f"The router does not list the {what} {wanted}, so FreeSDN cannot tell whether "
            "this change would cut it off. Nothing was changed; reload the page and try again"
        ),
    )


async def own_session_addresses(client: Any) -> set[str]:
    """Where the router sees FreeSDN come from: the addresses of the open API sessions
    of its login (the router lists the very request that asks). RouterOS 7.13 to 7.15 say
    ``(unknown)`` of a session over the REST API, so that counts too."""
    user = str(getattr(client, "username", None) or "").lower()
    return {
        str(row["address"]).strip()
        for row in await client.get_active_sessions()
        if isinstance(row, dict)
        and str(row.get("name") or "").lower() == user
        and any(via in str(row.get("via") or "unknown") for via in ("api", "unknown"))
        and row.get("address")
    }


async def refuse_management_lockout(
    client: Any,
    target_id: str,
    address: str | None,
    *,
    name: str | None = None,
    change: str = "disabling it",
) -> None:
    """Refuse to disable, remove or move the interface FreeSDN reaches the router through.

    That is the interface holding the address FreeSDN connects to, and, when that is a
    VLAN, the interface it rides on (and so on up). Disabling one cut FreeSDN off from
    the router with nothing to undo it but the router's own console. A bridge port is not
    judged: a bridge may have others (``adapter_mikrotik_reach`` asks). ``name`` is the
    interface's name when the caller has it (a VLAN or bridge row); otherwise it is read
    from the interface list.
    """
    if not address:
        return
    addresses = await client.get_ip_addresses()
    if ":" not in address and not (isinstance(addresses, list) and addresses):
        # FreeSDN reaches it over IPv4, so it has an address: the list was not read.
        raise HTTPException(
            409,
            detail=(
                "The router did not give its address list, so FreeSDN cannot tell whether "
                "this change would cut it off. Nothing was changed; try again"
            ),
        )
    held = {
        str(row.get("interface"))
        for row in addresses
        if isinstance(row, dict) and str(row.get("address", "")).split("/")[0] == address
    }
    if not held:
        return
    parents = {
        str(v.get("name")): str(v.get("interface"))
        for v in await client.get_vlan_interfaces()
        if isinstance(v, dict) and v.get("name") and v.get("interface")
    }
    path, frontier = set(held), list(held)
    while frontier:
        parent = parents.get(frontier.pop())
        if parent and parent not in path:
            path.add(parent)
            frontier.append(parent)
    if name is None:
        name = str((await client.get_interface(target_id)).get("name", ""))
    if name in path:
        raise HTTPException(
            409,
            detail=(
                f"FreeSDN reaches this router through {name}: {change} would cut "
                "FreeSDN off from the router. Nothing was changed; make this change on "
                "the router itself"
            ),
        )


def _switches_off(payload: dict[str, Any]) -> bool:
    value = payload.get("disabled")
    if isinstance(value, bool):
        return value
    return isinstance(value, str) and value.strip().lower() in ("true", "yes")


async def refuse_cutting_off(
    client: Any,
    rows: list[dict[str, Any]],
    target_id: str,
    address: str | None,
    *,
    operation: str,
    payload: dict[str, Any],
    moves: tuple[str, ...] = (),
) -> None:
    """The lockout guard for a VLAN or bridge write: removing the interface, switching it
    off, or (a VLAN) giving it another VLAN ID or parent. ``rows`` is that menu's table,
    for the interface's name and current values; an edit that resends the current values
    (the edit forms send the whole form) changes nothing and passes."""
    if not address:
        return
    row = listed_row(rows, target_id, "interface")
    if operation == "delete":
        change = "removing it"
    elif _switches_off(payload):
        change = "disabling it"
    elif any(k in payload and str(payload[k]) != str(row.get(k, "")) for k in moves):
        change = "changing its VLAN ID or parent"
    else:
        return
    await refuse_management_lockout(
        client, target_id, address, name=str(row.get("name", "")), change=change
    )


class GatewayMikrotikInterfacesService(GatewayServiceBase):
    """Live reads + staged writes for RouterOS interface config."""

    SUPPORTED_CONTROLLER_TYPE = "mikrotik"
    STAGED_WRITES = _APPLY
    ACTS_ON_TARGET = frozenset({"mikrotik.interfaces.toggle"})

    def prepare_staged_change(
        self,
        *,
        feature: str,
        operation: str,
        payload: dict[str, Any],
        target_id: str | None,
    ) -> tuple[dict[str, Any], str | None]:
        """Refuse an edit emptying a field RouterOS cannot clear (adapter_mikrotik_clears)."""
        payload, target_id = super().prepare_staged_change(
            feature=feature, operation=operation, payload=payload, target_id=target_id
        )
        refuse_emptied_fields(feature, operation, payload, staged=True)
        return payload, target_id

    # ── Live reads ───────────────────────────────────────────────────

    # Defensive redaction on every read — RouterOS interface
    # comments are operator scratch space and have been seen to
    # carry credentials.

    async def list_interfaces(
        self,
        controller_id: UUID,
        organization_id: UUID,
        *,
        is_superuser: bool = False,
    ) -> dict[str, Any]:
        ctrl = await self._resolve_controller_or_gateway(
            controller_id, organization_id, is_superuser=is_superuser
        )
        client = await self._get_client(ctrl)
        items = await client.get_interfaces()
        return {
            "controller_id": controller_id,
            "items": [redact_secrets(i) for i in items],
            "fetched_at": datetime.now(UTC),
        }

    async def list_ethernet(
        self,
        controller_id: UUID,
        organization_id: UUID,
        *,
        is_superuser: bool = False,
    ) -> dict[str, Any]:
        ctrl = await self._resolve_controller_or_gateway(
            controller_id, organization_id, is_superuser=is_superuser
        )
        client = await self._get_client(ctrl)
        items = await client.get_ethernet_interfaces()
        return {
            "controller_id": controller_id,
            "items": [redact_secrets(i) for i in items],
            "fetched_at": datetime.now(UTC),
        }

    async def list_bridges(
        self,
        controller_id: UUID,
        organization_id: UUID,
        *,
        is_superuser: bool = False,
    ) -> dict[str, Any]:
        ctrl = await self._resolve_controller_or_gateway(
            controller_id, organization_id, is_superuser=is_superuser
        )
        client = await self._get_client(ctrl)
        items = await client.get_bridge_interfaces()
        return {
            "controller_id": controller_id,
            "items": [redact_secrets(i) for i in items],
            "fetched_at": datetime.now(UTC),
        }

    async def list_bridge_ports(
        self,
        controller_id: UUID,
        organization_id: UUID,
        *,
        is_superuser: bool = False,
    ) -> dict[str, Any]:
        ctrl = await self._resolve_controller_or_gateway(
            controller_id, organization_id, is_superuser=is_superuser
        )
        client = await self._get_client(ctrl)
        items = await client.get_bridge_ports()
        return {
            "controller_id": controller_id,
            "items": [redact_secrets(i) for i in items],
            "fetched_at": datetime.now(UTC),
        }

    async def list_bridge_vlans(
        self,
        controller_id: UUID,
        organization_id: UUID,
        *,
        is_superuser: bool = False,
    ) -> dict[str, Any]:
        ctrl = await self._resolve_controller_or_gateway(
            controller_id, organization_id, is_superuser=is_superuser
        )
        client = await self._get_client(ctrl)
        items = await client.get_bridge_vlans()
        return {
            "controller_id": controller_id,
            "items": [redact_secrets(i) for i in items],
            "fetched_at": datetime.now(UTC),
        }

    async def list_vlans(
        self,
        controller_id: UUID,
        organization_id: UUID,
        *,
        is_superuser: bool = False,
    ) -> dict[str, Any]:
        ctrl = await self._resolve_controller_or_gateway(
            controller_id, organization_id, is_superuser=is_superuser
        )
        client = await self._get_client(ctrl)
        items = await client.get_vlan_interfaces()
        return {
            "controller_id": controller_id,
            "items": [redact_secrets(i) for i in items],
            "fetched_at": datetime.now(UTC),
        }

    # ── Apply path ───────────────────────────────────────────────────

    async def _management_address(self, client: Any) -> str | None:
        return await management_address(str(getattr(client, "host", "") or ""))

    def build_applier(self, change: Any) -> Any:
        """Return an awaitable that pushes ``change`` to the controller.

        Every call passes ``force=True`` so the client-layer
        read-only gate lets the write through. The high-level
        dual-gate already cleared at the apply endpoint.
        """

        async def _apply(c: Any) -> Any:
            ctrl = await self._resolve_controller_or_gateway(c.controller_id, c.organization_id)
            client = await self._get_client(ctrl)
            payload = c.payload or {}
            # A change staged before the stage-time check (adapter_mikrotik_clears).
            refuse_emptied_fields(c.feature, c.operation, payload, staged=False)
            target_id = c.target_id

            # Toggle is payload-driven — pick enable vs disable up
            # front instead of plumbing both into the dispatch table.
            if c.feature == "mikrotik.interfaces.toggle":
                if c.operation != "create":
                    raise HTTPException(
                        400,
                        detail=("interfaces.toggle only supports operation='create'"),
                    )
                if not target_id:
                    raise HTTPException(
                        400,
                        detail=("interfaces.toggle requires target_id (interface id)"),
                    )
                enabled = _strict_enabled(payload.get("enabled"))
                method_name = "enable_interface" if enabled else "disable_interface"
                method = getattr(client, method_name, None)
                if method is None:
                    raise HTTPException(
                        501,
                        detail=(f"MikroTik adapter has no method {method_name!r}"),
                    )
                if not enabled:
                    await refuse_management_lockout(
                        client, target_id, await self._management_address(client)
                    )
                return await method(target_id, force=True)

            method_name = _APPLY.get((c.feature, c.operation))
            if method_name is None:
                raise HTTPException(
                    400,
                    detail=(f"no applier for feature={c.feature!r} operation={c.operation!r}"),
                )
            method = getattr(client, method_name, None)
            if method is None:
                raise HTTPException(
                    501,
                    detail=(
                        f"MikroTik adapter has no method {method_name!r}; missing implementation"
                    ),
                )

            # Universal target_id guard — RouterOS PATCH/DELETE on a
            # missing id would interpolate ``None`` into the URL path.
            if c.operation in ("update", "delete") and not target_id:
                raise HTTPException(
                    400,
                    detail=(f"feature {c.feature!r} requires a target_id for {c.operation!r}"),
                )

            # VLAN sub-interfaces. ``add_vlan_interface`` takes
            # (name, vlan_id, interface, **kw) — destructure the
            # payload so callers can submit a flat dict the same way
            # OPNsense and Omada services accept.
            if c.feature == "mikrotik.interfaces.vlan":
                if c.operation == "create":
                    name = payload.get("name")
                    vlan_id = payload.get("vlan-id") or payload.get("vlan_id")
                    interface = payload.get("interface")
                    if not (name and vlan_id is not None and interface):
                        raise HTTPException(
                            400,
                            detail=("vlan create requires payload {name, vlan-id, interface}"),
                        )
                    # Drop ``force`` from the spread — the applier
                    # already passes force=True; if a staged payload
                    # includes it we'd hit "got multiple values".
                    extra = {
                        k: v
                        for k, v in payload.items()
                        if k
                        not in {
                            "name",
                            "vlan-id",
                            "vlan_id",
                            "interface",
                            "force",
                        }
                    }
                    return await method(name, int(vlan_id), interface, force=True, **extra)
                await refuse_cutting_off(
                    client,
                    await client.get_vlan_interfaces(),
                    target_id,
                    await self._management_address(client),
                    operation=c.operation,
                    payload=payload,
                    moves=("vlan-id", "interface"),
                )
                if c.operation == "update":
                    return await method(target_id, payload, force=True)
                if c.operation == "delete":
                    return await method(target_id, force=True)

            # Bridges: the Interfaces tab's form (name, comment, MTU), as given.
            if c.feature == "mikrotik.interfaces.bridge":
                if c.operation == "create":
                    if not str(payload.get("name") or "").strip():
                        raise HTTPException(
                            400,
                            detail="bridge create requires payload {name}; nothing was written",
                        )
                    return await method(payload, force=True)
                await refuse_cutting_off(
                    client,
                    await client.get_bridge_interfaces(),
                    target_id,
                    await self._management_address(client),
                    operation=c.operation,
                    payload=payload,
                )
                if c.operation == "update":
                    return await method(target_id, payload, force=True)
                return await method(target_id, force=True)

            # Bridge VLAN — add takes (bridge, vlan-ids, **kw),
            # delete takes the entry id.
            if c.feature == "mikrotik.interfaces.bridge_vlan":
                if c.operation == "create":
                    bridge = payload.get("bridge")
                    vlan_ids = payload.get("vlan-ids") or payload.get("vlan_ids")
                    if not (bridge and vlan_ids):
                        raise HTTPException(
                            400,
                            detail=("bridge_vlan create requires payload {bridge, vlan-ids}"),
                        )
                    extra = {
                        k: v
                        for k, v in payload.items()
                        if k not in {"bridge", "vlan-ids", "vlan_ids", "force"}
                    }
                    return await method(bridge, vlan_ids, force=True, **extra)
                if c.operation == "delete":
                    return await method(target_id, force=True)
            raise HTTPException(400, detail=f"unhandled feature={c.feature!r}")

        return _apply
