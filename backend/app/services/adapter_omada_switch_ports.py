# SPDX-License-Identifier: AGPL-3.0-only
"""Staged, readback-verified administrative state, PoE changes and restarts of a port for Omada."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any, Literal
from uuid import UUID

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, StrictBool
from sqlalchemy import select

from app.adapters.exceptions import AdapterOutcomeUnknownError
from app.adapters.omada.exceptions import OmadaPortBounceError, OmadaRefusedError
from app.adapters.omada.utils import normalize_mac
from app.core.adapter_result import raise_for_adapter_result
from app.core.site_access import assert_site_access_for_request, current_user_var
from app.core.tenancy import tenant_filter
from app.core.url_secrets import reply_text
from app.models.core import Controller, Site
from app.models.devices import Device, DevicePort, DeviceType, PortStatus
from app.models.staging import AdapterPendingChange
from app.services.adapter_base import GatewayServiceBase
from app.services.adapter_factory import stays_in_its_site


class PortPayload(BaseModel):
    """A port to switch off and on again."""

    model_config = ConfigDict(extra="forbid")

    device_id: UUID
    port_index: int = Field(ge=0, le=127)


class PortStatePayload(PortPayload):
    enabled: StrictBool


_BOUNCE = "switch.port.bounce"


# (feature, operation) -> the Omada client method the applier calls: a verified port
# state, staged as an update by ``stage_state``.
_APPLY: dict[tuple[str, str], str] = {
    ("switch.port.enabled", "update"): "change_switch_port",
    ("switch.port.poe", "update"): "change_switch_port",
    (_BOUNCE, "update"): "bounce_switch_port",
}


class GatewaySwitchPortsService(GatewayServiceBase):
    SUPPORTED_CONTROLLER_TYPE = "omada"
    FEATURES = {feature for feature, _ in _APPLY}
    # A change the applier has no entry for is refused when staged, not left pending
    # for an apply that can only fail (lab sweep 2026-12-10).
    STAGED_WRITES = _APPLY
    NO_TARGET = frozenset({"switch.port.enabled", "switch.port.poe", _BOUNCE})

    @classmethod
    def _site_of_switch(cls, ctrl: Controller, site: Site | None, device: Device) -> str | None:
        """The Omada site of the switch, where it is the one its FreeSDN site is mapped to.
        One that a zero-touch rule keeps in its site is asked where it is: no sync moves it,
        so its ports could never be switched (as ``enter_record_site``)."""
        own = (device.device_metadata or {}).get("_omada_site_id")
        if own and stays_in_its_site(device):
            return str(own)
        mapped = cls._resolve_omada_site_id(ctrl, site)
        return mapped if not own or str(own) == mapped else None

    async def stage_state(
        self,
        device: Device,
        port_index: int,
        enabled: bool | None,
        kind: Literal["enabled", "poe", "bounce"],
        organization_id: UUID,
        actor_id: UUID,
    ) -> AdapterPendingChange:
        """Stage a port state, or for ``bounce``, which has no ``enabled``, a restart."""
        if device.controller_id is None or device.site_id is None:
            raise HTTPException(409, detail="Port changes require a controller and mapped site")
        ctrl = await self._get_controller(device.controller_id, organization_id)
        if str(ctrl.controller_type) != "omada":
            raise HTTPException(
                501, detail="Verified port-state changes require an Omada controller"
            )
        site = await self.db.get(Site, device.site_id)
        if site is None or site.organization_id != organization_id or site.deleted_at is not None:
            raise HTTPException(404, detail="site not found")
        assert_site_access_for_request(site.id, detail="site not found")
        native_site = self._site_of_switch(ctrl, site, device)
        if not native_site:
            raise HTTPException(409, detail="Reconcile the controller/device site mapping first")
        if not device.mac_address:
            raise HTTPException(409, detail="The switch has no controller MAC address")
        port = (
            await self.db.execute(
                select(DevicePort).where(
                    DevicePort.device_id == device.id,
                    DevicePort.port_number == port_index,
                )
            )
        ).scalar_one_or_none()
        if port is None:
            raise HTTPException(404, detail="Port not found")
        payload = (
            PortPayload(device_id=device.id, port_index=port_index)
            if enabled is None
            else PortStatePayload(device_id=device.id, port_index=port_index, enabled=enabled)
        )
        return await self.staging.stage_change(
            organization_id=organization_id,
            controller_id=ctrl.id,
            site_id=site.id,
            omada_site_id=native_site,
            feature=f"switch.port.{kind}",
            operation="update",
            target_id=normalize_mac(device.mac_address),
            payload=payload.model_dump(mode="json"),
            actor_id=actor_id,
        )

    @staticmethod
    async def _bounce(client: Any, native_site: str, mac: str, port: DevicePort) -> dict[str, Any]:
        """Off, a wait and on, in the one apply of the change."""
        number = port.port_number
        try:
            await client.bounce_switch_port(native_site, mac, number)
        except OmadaRefusedError as exc:
            raise HTTPException(409, detail=reply_text(exc)) from exc
        except OmadaPortBounceError as exc:
            if exc.left_off:
                # Shown as off until a sync has read it: to switch it on is what helps.
                port.is_enabled = False
                port.status = PortStatus.DISABLED
                port.port_metadata = {**(port.port_metadata or {}), "uncertain": True}
            raise
        port.is_enabled = True
        port.status = PortStatus.UNKNOWN
        return {
            "success": True,
            "readback_verified": True,
            "enabled": True,
            "port_index": number,
        }

    def build_applier(
        self,
        _change: Any,
    ) -> Callable[[AdapterPendingChange], Awaitable[dict[str, Any]]]:
        async def apply(c: AdapterPendingChange) -> dict[str, Any]:
            if (c.feature, c.operation) not in _APPLY:
                raise HTTPException(400, detail="Unsupported switch port state operation")
            if c.controller_id is None or c.site_id is None:
                raise HTTPException(400, detail="A staged port requires a controller and site")
            state = None if c.feature == _BOUNCE else PortStatePayload.model_validate(c.payload)
            payload = state or PortPayload.model_validate(c.payload)
            query = (
                select(Device)
                .join(Site)
                .where(
                    Device.id == payload.device_id,
                    Device.controller_id == c.controller_id,
                    Device.site_id == c.site_id,
                    Device.device_type == DeviceType.SWITCH,
                    Device.deleted_at.is_(None),
                    Site.deleted_at.is_(None),
                    Site.organization_id == c.organization_id,
                )
            )
            principal = current_user_var.get()
            if principal is not None:
                query = query.where(tenant_filter(Device, principal))
            device = (await self.db.execute(query)).scalar_one_or_none()
            if device is None or not device.mac_address:
                raise HTTPException(
                    404, detail="Staged switch target no longer exists in this site"
                )
            if normalize_mac(device.mac_address) != c.target_id:
                raise HTTPException(409, detail="Staged switch identity changed; reconcile first")
            ctrl = await self._get_controller(c.controller_id, c.organization_id)
            if str(ctrl.controller_type) != "omada":
                raise HTTPException(409, detail="Staged controller type changed")
            site = await self.db.get(Site, c.site_id)
            native_site = self._site_of_switch(ctrl, site, device)
            if not native_site or native_site != c.omada_site_id:
                raise HTTPException(409, detail="Staged controller/device site mapping changed")
            port = (
                await self.db.execute(
                    select(DevicePort).where(
                        DevicePort.device_id == device.id,
                        DevicePort.port_number == payload.port_index,
                    )
                )
            ).scalar_one_or_none()
            if port is None:
                raise HTTPException(404, detail="Staged port no longer exists")
            client = await self._get_client(ctrl)
            if state is None:
                return await self._bounce(client, native_site, c.target_id, port)
            by_state = c.feature == "switch.port.enabled"
            # The port as the controller shows it after the write (E571: it was sent and
            # read as ``enable`` and ``poe.enable``, which no controller has).
            after = await client.change_switch_port(
                native_site,
                c.target_id,
                payload.port_index,
                {"enabled" if by_state else "poe_enabled": state.enabled},
            )
            raise_for_adapter_result(after)
            value = after.get("disable" if by_state else "poe")
            # Missing/vendor-unknown values must not default to enabled.
            observed = None
            if isinstance(value, bool) or type(value) is int and value in (0, 1):
                observed = bool(value) is not by_state
            if observed is not state.enabled:
                raise AdapterOutcomeUnknownError("Port readback did not confirm requested state")
            if c.feature == "switch.port.enabled":
                port.is_enabled = observed
                # Administrative enablement alone does not establish a live link.
                port.status = PortStatus.UNKNOWN if observed else PortStatus.DISABLED
            else:
                port.is_poe_enabled = observed
            return {
                "success": True,
                "readback_verified": True,
                "enabled": observed,
                "port_index": payload.port_index,
            }

        return apply
