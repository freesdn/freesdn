# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — Gateway bulk-ops + cloning + templates service.

All operations here are mutations against the controller, so every
single request goes through the staging service. There is no live-
write codepath in this service even when callers pass force=true —
the apply step still runs through AdapterStagingService.apply_change.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import select

from app.adapters.apply_context import write_refused
from app.adapters.base import OUTCOME_UNKNOWN, AdapterPartsResult, AdapterResult
from app.adapters.omada.exceptions import OmadaNotSentError
from app.core.site_access import assert_site_access_for_request
from app.core.url_secrets import exception_text
from app.models.devices import Device, device_mac, device_mac_column
from app.services.adapter_base import GatewayServiceBase
from app.services.ztp import note_adopted, note_forgotten, says_waiting

# (feature, operation) → client method name
_APPLY: dict[tuple[str, str], str] = {
    # Bulk device ops
    ("bulk.device.adopt", "create"): "bulk_adopt_devices",
    ("bulk.device.forget", "create"): "bulk_forget_devices",
    ("bulk.device.reboot", "create"): "bulk_reboot_devices",
    ("bulk.device.locate", "create"): "bulk_locate_devices",
    ("bulk.device.move_site", "create"): "bulk_move_devices_to_site",
    # Bulk SSID + clients
    ("bulk.ssid.set_state", "create"): "bulk_set_ssid_state",
    ("bulk.client.block", "create"): "bulk_block_clients",
    ("bulk.client.unblock", "create"): "bulk_unblock_clients",
    ("bulk.client.kick", "create"): "bulk_kick_clients",
    # Site cloning + templates
    ("site.clone", "create"): "clone_site",
    ("site.template.delete", "delete"): "delete_site_template",
}


#: What no Omada controller has a command for (the routes and pages of 5.15.24.18 and
#: 6.3.0.111; -1600, lab 6.3.0.111, 2026-12-29), and why it is refused (E1615).
_NO_SUCH_COMMAND: dict[str, str] = {
    "bulk.device.factory_reset": (
        "An Omada controller has no command that resets a device and keeps it. Forget the "
        "device instead: the controller then removes it and resets it."
    ),
    "site.template.export": (
        "An Omada controller cannot make a site template from a site. Make the template on "
        "the controller."
    ),
    "site.template.apply": (
        "An Omada controller cannot apply a site template once. It can only bind a site to "
        "it, which replaces the settings of the site and has them follow the template from "
        "then on. Do that on the controller."
    ),
}


#: Those that the client sends for each device, SSID or client, and answers for each.
_FOR_EACH = frozenset(
    {
        "bulk.device.adopt",
        "bulk.device.forget",
        "bulk.device.reboot",
        "bulk.device.locate",
        "bulk.client.block",
        "bulk.client.unblock",
        "bulk.client.kick",
    }
)


def _of_each(done: dict[str, Exception | None]) -> AdapterResult:
    """One result for the ledger of what became of each device, SSID or client (E772)."""
    states: dict[str, str] = {}
    reasons: dict[str, list[str]] = {}
    for mac, exc in done.items():
        if exc is None:
            states[mac] = "done"
            continue
        if isinstance(exc, OmadaNotSentError):
            states[mac] = "not_sent"
        else:
            states[mac] = "failed" if write_refused(exc) else "unknown"
        reasons.setdefault(exception_text(exc).rstrip("."), []).append(mac)
    took = sum(state == "done" for state in states.values())
    said = f"{took} of {len(states)} took the command"
    if not reasons:
        return AdapterResult.ok({"results": states}, message=said)
    why = "; ".join(f"{', '.join(macs)}: {reason}" for reason, macs in reasons.items())
    return AdapterPartsResult(
        success=False,
        data={"results": states},
        error=f"{said}. Not {why}.",
        error_code=OUTCOME_UNKNOWN if took or "unknown" in states.values() else "REFUSED",
    )


class GatewayBulkService(GatewayServiceBase):
    """Stages every bulk operation. Reads (template list) run live."""

    SUPPORTED_CONTROLLER_TYPE = "omada"
    # A change the applier has no entry for is refused when staged, not left pending
    # for an apply that can only fail (lab sweep 2026-12-10).
    STAGED_WRITES = _APPLY
    NEEDS_FIELDS = {
        "bulk.ssid.set_state": ("ssid_ids",),
        "bulk.device.move_site": ("macs", "target_site_id"),
        "site.clone": ("new_name",),
        **dict.fromkeys(_FOR_EACH, ("macs",)),
    }

    def prepare_staged_change(
        self,
        *,
        feature: str,
        operation: str,
        payload: dict[str, Any],
        target_id: str | None,
    ) -> tuple[dict[str, Any], str | None]:
        """With the reason, for what no controller can do."""
        if feature in _NO_SUCH_COMMAND:
            raise HTTPException(400, detail=f"{_NO_SUCH_COMMAND[feature]} Nothing was staged.")
        if feature == "site.clone" and payload.get("copy_devices"):
            raise HTTPException(
                400,
                detail=(
                    "An Omada controller copies the settings of a site, and never its devices. "
                    "Nothing was staged."
                ),
            )
        return super().prepare_staged_change(
            feature=feature, operation=operation, payload=payload, target_id=target_id
        )

    async def list_site_templates(
        self, controller_id: UUID, organization_id: UUID, site_id: UUID
    ) -> dict[str, Any]:
        ctrl = await self._get_controller(controller_id, organization_id)
        client = await self._get_client(ctrl)
        items = await client.list_site_templates()
        return {
            "controller_id": controller_id,
            "site_id": site_id,
            "items": items,
            "fetched_at": datetime.now(UTC),
        }

    async def _refuse_devices_of_another_site(
        self, controller_id: UUID, site_id: UUID, omada_site_id: str, macs: list[str]
    ) -> None:
        """Refuse a batch that names a device FreeSDN knows in another site.

        A MAC is all that names a device here: whoever may write in one site named one of
        another site, and that one was noted as forgotten, or as adopted (E772). The Omada
        site of a device that waits for its adoption is not its own yet: every site lists it."""
        known = await self.db.scalars(
            select(Device).where(
                Device.deleted_at.is_(None),
                Device.controller_id == controller_id,
                device_mac_column().in_([device_mac(mac) for mac in macs]),
            )
        )
        elsewhere = set()
        for device in known:
            raw = device.device_metadata or {}
            its_own = None if says_waiting(raw) else raw.get("_omada_site_id")
            if device.site_id != site_id or its_own not in (None, "", omada_site_id):
                elsewhere.add(device_mac(device.mac_address))
        if elsewhere:
            named = ", ".join(mac for mac in macs if device_mac(mac) in elsewhere)
            raise HTTPException(
                404, detail=f"{named}: not a device of this site. Nothing was sent."
            )

    def build_applier(self, change: Any) -> Any:
        async def _apply(c: Any) -> Any:
            if c.feature in _NO_SUCH_COMMAND:  # staged by an earlier version
                raise HTTPException(400, detail=f"{_NO_SUCH_COMMAND[c.feature]} Nothing was sent.")
            ctrl = await self._get_controller(c.controller_id, c.organization_id)
            client = await self._get_client(ctrl)
            payload = c.payload or {}
            target_id = c.target_id

            method_name = _APPLY.get((c.feature, c.operation))
            if method_name is None:
                raise HTTPException(
                    400,
                    detail=(f"no applier for feature={c.feature!r} operation={c.operation!r}"),
                )
            method = self._client_method(ctrl, client, method_name)

            if c.feature == "site.template.delete":
                # A template belongs to the controller, not to one of its sites.
                if target_id is None:
                    raise HTTPException(400, detail="template delete needs target_id")
                return await method(target_id)

            self.refuse_missing_fields(c.feature, payload, "nothing was sent")

            # A change staged outside the Omada REST endpoints (e.g. by the Fabric
            # executor, which threads only the FreeSDN site_id) carries no
            # omada_site_id: it is resolved from the controller's site_mappings, so the
            # bulk write targets the correct Omada site instead of "".
            omada_site_id = await self._omada_site_of_change(ctrl, client, c)

            if c.feature.startswith("bulk.device."):
                site_id = c.site_id or (ctrl.site_mappings or {}).get(omada_site_id)
                site_id = UUID(str(site_id or ctrl.site_id))
                await self._refuse_devices_of_another_site(
                    ctrl.id, site_id, omada_site_id, payload["macs"]
                )

            if c.feature == "bulk.ssid.set_state":
                return _of_each(
                    await method(
                        omada_site_id, payload["ssid_ids"], enabled=payload.get("enabled", True)
                    )
                )

            if c.feature == "bulk.device.move_site":
                # Tenancy guard (two parts): the move target is an Omada-side
                # site id interpolated straight into the controller request.
                #   (1) It must be one of the controller's mapped Omada sites —
                #       otherwise a caller could move devices into an arbitrary
                #       Omada site id (no FreeSDN site / another tenant's site).
                #   (2) The FreeSDN site that Omada site maps to must be one the
                #       CALLER IS GRANTED. site_mappings is
                #       {omada_site_id: freesdn_site_uuid}, so a known KEY can
                #       still map to a non-granted sibling FreeSDN site B that
                #       merely shares this physical controller — the key-only
                #       check (1) does not cover that. Mirror controllers.py
                #       (_assert_mapping_targets_accessible), which
                #       grant-checks every mapping VALUE.
                target_site_id = payload["target_site_id"]
                mapped_freesdn_sid = (ctrl.site_mappings or {}).get(str(target_site_id))
                if mapped_freesdn_sid is None:
                    raise HTTPException(
                        400,
                        detail=(
                            "target_site_id is not a known site on this "
                            "controller (must be one of the controller's "
                            "mapped Omada sites)"
                        ),
                    )
                # Per-user site grant on the RESOLVED FreeSDN target site. Reads
                # the request's current_user_var (set during apply); no-op for
                # super_admin / org_admin / grant-less callers. Raises 404 so a
                # site-limited operator gets no existence oracle on sibling sites.
                assert_site_access_for_request(
                    UUID(str(mapped_freesdn_sid)),
                    detail="target site not found",
                )
                # The next sync puts its record into that site, too.
                return _of_each(
                    await method(omada_site_id, payload["macs"], target_site_id=target_site_id)
                )

            if c.feature in _FOR_EACH:
                done = await method(omada_site_id, payload["macs"])
                took = [device_mac(mac) for mac, exc in done.items() if exc is None]
                its_own = (
                    Device.controller_id == ctrl.id,
                    device_mac_column().in_(took),
                )
                if c.feature == "bulk.device.forget":
                    await note_forgotten(self.db, *its_own, Device.site_id == site_id)
                elif c.feature == "bulk.device.adopt":
                    # A user's word on them, after which a rule may, too (``unwanted_since``).
                    await note_adopted(self.db, *its_own, Device.site_id == site_id)
                return _of_each(done)

            # Site clone + templates
            if c.feature == "site.clone":
                return await method(
                    omada_site_id,
                    new_name=payload["new_name"],
                    copy_devices=payload.get("copy_devices", False),
                )

            raise HTTPException(400, detail=f"unhandled feature={c.feature!r}")

        return _apply
