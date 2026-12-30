# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — Canonical Resource Service
=========================================

CRUD for platform-agnostic resources: VLANs, DHCP scopes,
DNS records, address groups.  Modifications trigger
distribution via the Distribution Service.
"""

from __future__ import annotations

import contextlib
import ipaddress
import logging
from collections.abc import Callable, Iterable
from datetime import UTC
from typing import Any
from uuid import UUID

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.required_fields import refuse_blank
from app.core.site_access import assert_can_access_site, site_scope_filter
from app.modules.gateway.managed_marker import managed_marker
from app.modules.gateway.models import (
    AddressGroupType,
    CanonicalAddressGroup,
    CanonicalDHCPReservation,
    CanonicalDHCPScope,
    CanonicalDNSRecord,
    CanonicalVLAN,
    DNSRecordType,
    VLANPurpose,
)
from app.modules.gateway.schemas import dhcp_domain

logger = logging.getLogger(__name__)

#: What a record made for a VLAN has from it, by the record's own fields.
_Values = Callable[[CanonicalVLAN], dict[str, Any]]


class CanonicalError(Exception):
    """Base canonical resource error."""


class VLANConflictError(CanonicalError):
    pass


class VLANNotFoundError(CanonicalError):
    def __init__(self, vlan_uuid: UUID):
        super().__init__(f"Canonical VLAN not found: {vlan_uuid}")


class CanonicalValueError(CanonicalError):
    """A value a new row, or a change of one, cannot have."""


class VLANRangeError(CanonicalValueError):
    """A VLAN whose gateway address or DHCP range would not be in its subnet."""


class DNSRecordConflictError(CanonicalError):
    pass


class DHCPReservationConflictError(CanonicalError):
    """The address or the device is reserved in this VLAN already."""


class DHCPReservationNotFoundError(CanonicalError):
    def __init__(self, reservation_id: UUID):
        super().__init__(f"DHCP reservation not found: {reservation_id}")


class VLANTemplateNotFoundError(CanonicalError):
    def __init__(self, template_id: UUID):
        super().__init__(f"VLAN template not found: {template_id}")


class DNSRecordNotFoundError(CanonicalError):
    def __init__(self, record_id: UUID):
        super().__init__(f"DNS record not found: {record_id}")


class SiteNotInOrgError(CanonicalError):
    def __init__(self, site_id: UUID):
        super().__init__(f"Site {site_id} not found in organization")


async def refuse_unknown_site(db: AsyncSession, site_id: UUID, org_id: UUID) -> None:
    """Refuse a site id from a request that is no site of the organization's. The foreign
    key only holds that some site has it: an unknown one was an error 500 (E1714)."""
    from app.models.core import Site

    exists = await db.scalar(
        select(Site.id).where(
            Site.id == site_id, Site.organization_id == org_id, Site.deleted_at.is_(None)
        )
    )
    if exists is None:
        raise SiteNotInOrgError(site_id)


def ends_before_it_starts(start: Any, end: Any) -> bool:
    """Whether a DHCP range is backwards. One that cannot be read is not said to be."""
    try:
        first, last = ipaddress.ip_address(start or ""), ipaddress.ip_address(end or "")
    except ValueError:
        return False
    return first.version == last.version and int(first) > int(last)


def in_subnet(subnet: str, addresses: Iterable[str]) -> bool:
    """Whether every one is an address in ``subnet``."""
    try:
        network = ipaddress.ip_network(subnet, strict=False)
        return all(ipaddress.ip_address(address) in network for address in addresses)
    except ValueError:
        return False


RANGE_ENDS = ("dhcp_range_start", "dhcp_range_end")


class CanonicalService:
    """CRUD for canonical (platform-agnostic) resources."""

    def __init__(self, db: AsyncSession, current_user: Any | None = None):
        self.db = db
        # the per-user site grant. When a
        # site-limited caller is threaded in, list queries are scoped to their
        # granted sites and object read/create-by-reference paths assert the
        # row's (or referenced VLAN's) site. Fall back to the request-scoped
        # contextvar so callers that construct CanonicalService(session) without
        # threading the user (e.g. distribution_api) are still enforced; ``None``
        # (system/background context, no request user) is a no-op — the org-scope
        # check upstream still applies.
        from app.core.site_access import current_user_var

        self.current_user = current_user if current_user is not None else current_user_var.get()

    async def _assert_site_in_org(self, site_id: UUID, org_id: UUID) -> None:
        """Reject a client-supplied site_id that doesn't belong to ``org_id``.

        create_vlan and create_dns_record stamp
        organization_id=org_id but accept a client-supplied site_id whose FK
        only validates existence, not org ownership. Without this a caller
        could plant a canonical row in their own org bound to a foreign site,
        breaking the (org, site) data-model invariant. Mirrors create_dhcp_scope
        which already derives site_id from an org-scoped get_vlan().
        """
        await refuse_unknown_site(self.db, site_id, org_id)

    # ═══════════════════════════════════════════════════════════════════════
    # Canonical VLANs
    # ═══════════════════════════════════════════════════════════════════════

    async def list_vlans(
        self,
        org_id: UUID,
        *,
        site_id: UUID | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[CanonicalVLAN], int]:
        scope = site_scope_filter(self.current_user, CanonicalVLAN.site_id)
        q = (
            select(CanonicalVLAN)
            .where(
                CanonicalVLAN.organization_id == org_id,
                CanonicalVLAN.deleted_at.is_(None),
                scope,
            )
            .order_by(CanonicalVLAN.vlan_id)
        )
        cq = (
            select(func.count())
            .select_from(CanonicalVLAN)
            .where(
                CanonicalVLAN.organization_id == org_id,
                CanonicalVLAN.deleted_at.is_(None),
                scope,
            )
        )
        if site_id:
            q = q.where(CanonicalVLAN.site_id == site_id)
            cq = cq.where(CanonicalVLAN.site_id == site_id)

        total = (await self.db.execute(cq)).scalar() or 0
        items = list((await self.db.execute(q.limit(limit).offset(offset))).scalars().all())
        return items, total

    async def get_vlan(
        self,
        vlan_uuid: UUID,
        *,
        org_id: UUID | None = None,
    ) -> CanonicalVLAN:
        q = (
            select(CanonicalVLAN)
            .options(
                selectinload(CanonicalVLAN.dhcp_scope),
                selectinload(CanonicalVLAN.dhcp_reservations),
            )
            .where(
                CanonicalVLAN.id == vlan_uuid,
                CanonicalVLAN.deleted_at.is_(None),
            )
        )
        if org_id is not None:
            q = q.where(CanonicalVLAN.organization_id == org_id)
        result = await self.db.execute(q)
        vlan = result.scalar_one_or_none()
        if vlan is None:
            raise VLANNotFoundError(vlan_uuid)
        # enforce the per-user site grant on the fetched row.
        # Raises 404 (existence-oracle-safe) for a site-limited caller lacking
        # the grant; no-op for super/org admins. Covers detail, update, delete,
        # and create-by-reference (create_dhcp_scope/reservation route here).
        if self.current_user is not None:
            try:
                assert_can_access_site(self.current_user, vlan.site_id, detail="VLAN not found")
            except Exception:
                raise VLANNotFoundError(vlan_uuid) from None
        return vlan

    async def create_vlan(
        self,
        org_id: UUID,
        **fields: Any,
    ) -> CanonicalVLAN:
        """Create a canonical VLAN.  Returns the new row; caller should
        trigger distribution separately if ``distribute=True``."""
        site_id = fields["site_id"]

        # ensure the supplied site_id belongs to the caller's org
        # before stamping a canonical VLAN against it.
        await self._assert_site_in_org(site_id, org_id)
        if (template_id := fields.get("template_id")) is not None:
            from app.modules.gateway.services.template_service import (
                TemplateNotFoundError,
                TemplateService,
            )

            try:
                await TemplateService(self.db).get_template(template_id, org_id=org_id)
            except TemplateNotFoundError:
                raise VLANTemplateNotFoundError(template_id) from None

        # Conflict check (org-scoped for defense-in-depth)
        existing = await self.db.execute(
            select(CanonicalVLAN).where(
                CanonicalVLAN.organization_id == org_id,
                CanonicalVLAN.site_id == site_id,
                CanonicalVLAN.vlan_id == fields["vlan_id"],
                CanonicalVLAN.deleted_at.is_(None),
            )
        )
        if existing.scalar_one_or_none():
            raise VLANConflictError(f"VLAN {fields['vlan_id']} already exists at this site")

        vlan = CanonicalVLAN(
            organization_id=org_id,
            site_id=site_id,
            vlan_id=fields["vlan_id"],
            name=fields["name"],
            description=fields.get("description"),
            subnet=fields["subnet"],
            gateway_ip=fields["gateway_ip"],
            dhcp_enabled=fields.get("dhcp_enabled", True),
            dhcp_range_start=fields.get("dhcp_range_start"),
            dhcp_range_end=fields.get("dhcp_range_end"),
            dhcp_lease_time=fields.get("dhcp_lease_time", 86400),
            dhcp_dns_servers=fields.get("dhcp_dns_servers", []),
            dhcp_domain=fields.get("dhcp_domain"),
            purpose=fields.get("purpose", "general"),
            template_id=fields.get("template_id"),
        )
        self._refuse_half_a_range(vlan, fields)
        self._refuse_outside_subnet(vlan, fields)
        self.db.add(vlan)
        await self.db.flush()

        # Auto-create DHCP scope if enabled
        if vlan.dhcp_enabled and vlan.dhcp_range_start and vlan.dhcp_range_end:
            scope = CanonicalDHCPScope(
                organization_id=org_id,
                site_id=site_id,
                vlan_id=vlan.id,
                **self._scope_values(vlan),
            )
            self.db.add(scope)

        # Auto-create address group for the subnet
        addr_group = CanonicalAddressGroup(
            organization_id=org_id,
            site_id=site_id,
            name=f"FreeSdn_VLAN{vlan.vlan_id}_net",
            group_type=AddressGroupType.NETWORK,
            **self._group_label(vlan),
            **self._group_members(vlan),
            auto_generated=True,
            source_vlan_id=vlan.id,
        )
        self.db.add(addr_group)

        await self.db.flush()
        await self.db.refresh(vlan)
        return vlan

    async def update_vlan(
        self,
        vlan_uuid: UUID,
        *,
        org_id: UUID | None = None,
        **fields: Any,
    ) -> CanonicalVLAN:
        vlan = await self.get_vlan(vlan_uuid, org_id=org_id)
        for key, what in (("vlan_id", "VLAN ID"), ("site_id", "site")):
            # It was left out without a word (E1726). A client may send the VLAN back whole.
            if fields.get(key) is not None and fields[key] != getattr(vlan, key):
                raise CanonicalValueError(
                    f"The {what} of a VLAN cannot be changed: make a new VLAN with the other "
                    "one and delete this one. Nothing was saved"
                )
        updatable = {
            "name",
            "description",
            "subnet",
            "gateway_ip",
            "dhcp_enabled",
            "dhcp_range_start",
            "dhcp_range_end",
            "dhcp_lease_time",
            "dhcp_dns_servers",
            "dhcp_domain",
            "purpose",
        }
        sent = {
            key: fields[key]
            for key in updatable & fields.keys()
            if fields[key] is not None or key in RANGE_ENDS
        }
        # What comes back as it is stored is no change: a client that sent the whole VLAN to
        # rename it was refused for a gateway address stored outside the subnet.
        changes = {
            key: value
            for key, value in sent.items()
            if (value or None) != (getattr(vlan, key) or None)
        }
        refuse_blank(changes, vlan, "name")
        if "purpose" in changes and changes["purpose"] not in set(VLANPurpose):
            raise CanonicalValueError(
                f"A VLAN's purpose is one of {', '.join(VLANPurpose)}. Nothing was saved"
            )
        self._refuse_half_a_range(vlan, changes)
        self._refuse_outside_subnet(vlan, changes)
        # None clears the DHCP range.
        if changes.keys() & set(RANGE_ENDS) and not any(self._range_after(vlan, changes)):
            changes |= dict.fromkeys(RANGE_ENDS)
            # Its scope records go too, also one changed by hand: with no range on the VLAN
            # a distribution takes the record's, and sent the old one.
            await self.db.execute(
                delete(CanonicalDHCPScope).where(CanonicalDHCPScope.vlan_id == vlan.id)
            )
        await self.change_vlan(vlan, changes)

        await self.db.flush()
        await self.db.refresh(vlan)
        return vlan

    async def change_vlan(self, vlan: CanonicalVLAN, changes: dict[str, Any]) -> None:
        """Set ``changes`` on ``vlan``, and take its DHCP scope and address group along."""
        followers = await self._made_for(vlan)
        for key, value in changes.items():
            setattr(vlan, key, value)
        for record, values in followers:
            for key, value in values(vlan).items():
                setattr(record, key, value)

    @staticmethod
    def _range_after(vlan: CanonicalVLAN, changes: dict[str, Any]) -> list[str | None]:
        """The two ends of the DHCP range as ``changes`` leave them on ``vlan``."""
        return [changes.get(end, getattr(vlan, end)) or None for end in RANGE_ENDS]

    @classmethod
    def _refuse_half_a_range(cls, vlan: CanonicalVLAN, changes: dict[str, Any]) -> None:
        """Refuse a new VLAN, or an edit of its DHCP range, that would store one end without
        the other, whichever of the two was sent: no gateway takes half a range. Half a
        range stored before holds up no other edit."""
        ends = cls._range_after(vlan, changes)
        if changes.keys() & set(RANGE_ENDS) and any(ends) and not all(ends):
            raise VLANRangeError(
                "A DHCP range has a start and an end: send both, or null for both to clear "
                "it. Nothing was saved"
            )
        if changes.keys() & set(RANGE_ENDS) and ends_before_it_starts(*ends):
            raise VLANRangeError(
                f"The DHCP range ends ({ends[1]}) before it starts ({ends[0]}). Nothing was saved"
            )

    @staticmethod
    def _refuse_outside_subnet(vlan: CanonicalVLAN, changes: dict[str, Any]) -> None:
        """Refuse a new VLAN, or an edit, that leaves the gateway address or the DHCP range
        outside the subnet: the gateway took the VLAN's subnet and then refused its range
        (E605, E635, E648). Each is held to it only by a change of it or of the subnet, the
        range also by one that turns DHCP on: what was stored so before holds up no other
        edit. ``changes`` of a new VLAN are the fields it was given."""

        def after(part: str) -> Any:
            return changes.get(part, getattr(vlan, part))

        subnet = after("subnet")
        outside: list[str] = []
        if changes.keys() & {"subnet", "gateway_ip"}:
            if not in_subnet(subnet, [after("gateway_ip")]):
                outside.append(f"gateway address ({after('gateway_ip') or 'none'})")
        ends = [end for end in (after("dhcp_range_start"), after("dhcp_range_end")) if end]
        if changes.keys() & {"subnet", "dhcp_enabled", "dhcp_range_start", "dhcp_range_end"}:
            if after("dhcp_enabled") and ends and not in_subnet(subnet, ends):
                outside.append(f"DHCP range ({' to '.join(ends)})")
        if outside:
            raise VLANRangeError(
                f"Not in the subnet {subnet}: the VLAN's {' and its '.join(outside)}. Nothing "
                "was saved; send a subnet, gateway address and range that fit together"
            )

    async def _made_for(self, vlan: CanonicalVLAN) -> list[tuple[Any, _Values]]:
        """The DHCP scopes and the address group of ``vlan`` that hold its values, each with
        what gives it them: they go along with an edit. They kept the old ones, and the
        drift check compared the brain with those (E634). One that holds anything else was
        changed by hand, and stays; a group's members and its label each by themselves, as
        older imports renamed the VLAN alone."""
        scopes = await self.db.scalars(
            select(CanonicalDHCPScope).where(CanonicalDHCPScope.vlan_id == vlan.id)
        )
        groups = await self.db.scalars(
            select(CanonicalAddressGroup).where(
                CanonicalAddressGroup.source_vlan_id == vlan.id,
                CanonicalAddressGroup.auto_generated.is_(True),
            )
        )
        made: list[tuple[Any, _Values]] = [(scope, self._scope_values) for scope in scopes]
        for group in groups:
            made += [(group, self._group_members), (group, self._group_label)]
        return [(record, values) for record, values in made if self._holds(record, values, vlan)]

    @staticmethod
    def _holds(record: Any, values: _Values, vlan: CanonicalVLAN) -> bool:
        try:
            wanted = values(vlan)
        except ValueError:  # a subnet an older version's edit stored unchecked (E635)
            return False
        return all(
            (getattr(record, key) or None) == (value or None) for key, value in wanted.items()
        )

    @classmethod
    def _scope_values(cls, vlan: CanonicalVLAN) -> dict[str, Any]:
        """What a DHCP scope record has from its VLAN."""
        return {
            "range_start": vlan.dhcp_range_start,
            "range_end": vlan.dhcp_range_end,
            "subnet_mask": cls._subnet_to_mask(vlan.subnet),
            "gateway": vlan.gateway_ip,
            "lease_time": vlan.dhcp_lease_time,
            "dns_servers": vlan.dhcp_dns_servers,
            "domain_name": vlan.dhcp_domain,
        }

    @staticmethod
    def _group_members(vlan: CanonicalVLAN) -> dict[str, Any]:
        """What the address group of a VLAN's subnet holds."""
        return {"members": [vlan.subnet]}

    @staticmethod
    def _group_label(vlan: CanonicalVLAN) -> dict[str, Any]:
        """What it is called for."""
        return {"description": managed_marker(f"{vlan.name} subnet")}

    async def delete_vlan(
        self,
        vlan_uuid: UUID,
        *,
        org_id: UUID | None = None,
    ) -> None:
        vlan = await self.get_vlan(vlan_uuid, org_id=org_id)
        from datetime import datetime

        vlan.deleted_at = datetime.now(UTC)
        await self.db.flush()

    # ═══════════════════════════════════════════════════════════════════════
    # DHCP Scopes
    # ═══════════════════════════════════════════════════════════════════════

    async def list_dhcp_scopes(
        self,
        org_id: UUID,
        *,
        site_id: UUID | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[CanonicalDHCPScope], int]:
        scope_filter = site_scope_filter(self.current_user, CanonicalDHCPScope.site_id)
        # A deleted VLAN keeps its record, and its scopes with it: they were listed for good,
        # with no route to delete them (E1721).
        of_a_vlan = CanonicalDHCPScope.vlan_id.in_(
            select(CanonicalVLAN.id).where(CanonicalVLAN.deleted_at.is_(None))
        )
        q = (
            select(CanonicalDHCPScope)
            .where(
                CanonicalDHCPScope.organization_id == org_id,
                of_a_vlan,
                scope_filter,
            )
            .order_by(CanonicalDHCPScope.created_at.desc(), CanonicalDHCPScope.id)
        )
        cq = (
            select(func.count())
            .select_from(CanonicalDHCPScope)
            .where(
                CanonicalDHCPScope.organization_id == org_id,
                of_a_vlan,
                scope_filter,
            )
        )
        if site_id:
            q = q.where(CanonicalDHCPScope.site_id == site_id)
            cq = cq.where(CanonicalDHCPScope.site_id == site_id)
        total = (await self.db.execute(cq)).scalar() or 0
        items = list((await self.db.execute(q.limit(limit).offset(offset))).scalars().all())
        return items, total

    async def create_dhcp_scope(self, org_id: UUID, **fields: Any) -> CanonicalDHCPScope:
        # Verify the VLAN belongs to the same organization
        vlan = await self.get_vlan(fields["vlan_id"], org_id=org_id)
        start, end = fields["range_start"], fields["range_end"]
        outside = [
            f"{what} ({address})"
            for what, address in (
                ("start of the range", start),
                ("end of the range", end),
                ("gateway address", fields["gateway"]),
            )
            if not in_subnet(vlan.subnet, [address])
        ]
        if outside:
            raise CanonicalValueError(
                f"Not in the VLAN's subnet {vlan.subnet}: the {', the '.join(outside)}. "
                "Nothing was saved"
            )
        if ends_before_it_starts(start, end):
            raise CanonicalValueError(
                f"The DHCP range ends ({end}) before it starts ({start}). Nothing was saved"
            )
        mask = self._subnet_to_mask(vlan.subnet)
        if ipaddress.ip_address(fields["subnet_mask"]) != ipaddress.ip_address(mask):
            raise CanonicalValueError(
                f"The subnet mask of {vlan.subnet} is {mask}, not {fields['subnet_mask']}. "
                "Nothing was saved"
            )
        scope = CanonicalDHCPScope(
            organization_id=org_id,
            site_id=vlan.site_id,
            **fields,
        )
        self.db.add(scope)
        await self.db.flush()
        await self.db.refresh(scope)
        return scope

    # ═══════════════════════════════════════════════════════════════════════
    # DHCP Reservations
    # ═══════════════════════════════════════════════════════════════════════

    async def create_dhcp_reservation(
        self,
        org_id: UUID,
        **fields: Any,
    ) -> CanonicalDHCPReservation:
        # validate the referenced vlan_id belongs to the caller's
        # org (sibling create_dhcp_scope already does this via get_vlan).
        # Without it, an attacker's reservation joins onto a foreign VLAN's
        # read view by vlan_id alone (cross-tenant view-injection).
        if fields.get("vlan_id") is not None:
            vlan = await self.get_vlan(fields["vlan_id"], org_id=org_id)
            if not in_subnet(vlan.subnet, [fields["ip_address"]]):
                raise CanonicalValueError(
                    f"{fields['ip_address']} is no address in the VLAN's subnet {vlan.subnet}. "
                    "Nothing was saved"
                )
            await self._refuse_a_second_reservation(vlan.id, **fields)
        res = CanonicalDHCPReservation(
            organization_id=org_id,
            **fields,
        )
        self.db.add(res)
        await self.db.flush()
        await self.db.refresh(res)
        return res

    async def _refuse_a_second_reservation(
        self, vlan: UUID, *, ip_address: str, mac_address: str, **_: Any
    ) -> None:
        """One address for one device: a gateway takes neither twice (E1742)."""
        address = ipaddress.ip_address(ip_address)
        # Two requests at the same moment: the second one waits here for the first.
        await self.db.execute(
            select(CanonicalVLAN.id)
            .where(CanonicalVLAN.id == vlan, CanonicalVLAN.deleted_at.is_(None))
            .with_for_update()
        )
        kept = await self.db.execute(
            select(CanonicalDHCPReservation.ip_address, CanonicalDHCPReservation.mac_address).where(
                CanonicalDHCPReservation.vlan_id == vlan
            )
        )
        for its_address, its_mac in kept:
            same = its_mac.lower() == mac_address.lower()
            with contextlib.suppress(ValueError):  # a row from before may hold any text
                same = same or ipaddress.ip_address(its_address) == address
            if same:
                raise DHCPReservationConflictError(
                    f"This VLAN reserves {its_address} for {its_mac} already. Nothing was saved"
                )

    async def delete_dhcp_reservation(
        self,
        res_id: UUID,
        *,
        org_id: UUID | None = None,
    ) -> None:
        # this delete-by-id path was org-only — a site-limited
        # caller could remove a reservation belonging to a sibling site. The
        # reservation has no site_id of its own, so resolve the parent VLAN's
        # site and assert the per-user grant. No-op for super/org
        # admins; falls back to the request-scoped current_user via __init__.
        q = (
            select(CanonicalDHCPReservation)
            .options(selectinload(CanonicalDHCPReservation.vlan))
            .where(
                CanonicalDHCPReservation.id == res_id,
            )
        )
        if org_id is not None:
            q = q.where(CanonicalDHCPReservation.organization_id == org_id)
        result = await self.db.execute(q)
        res = result.scalar_one_or_none()
        if res is None:
            raise DHCPReservationNotFoundError(res_id)
        if self.current_user is not None:
            site_id = res.vlan.site_id if res.vlan is not None else None
            assert_can_access_site(self.current_user, site_id, detail="DHCP reservation not found")
        await self.db.delete(res)
        await self.db.flush()

    # ═══════════════════════════════════════════════════════════════════════
    # DNS Records
    # ═══════════════════════════════════════════════════════════════════════

    async def list_dns_records(
        self,
        org_id: UUID,
        *,
        site_id: UUID | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[CanonicalDNSRecord], int]:
        scope_filter = site_scope_filter(self.current_user, CanonicalDNSRecord.site_id)
        q = (
            select(CanonicalDNSRecord)
            .where(
                CanonicalDNSRecord.organization_id == org_id,
                scope_filter,
            )
            .order_by(CanonicalDNSRecord.hostname, CanonicalDNSRecord.id)
        )
        cq = (
            select(func.count())
            .select_from(CanonicalDNSRecord)
            .where(
                CanonicalDNSRecord.organization_id == org_id,
                scope_filter,
            )
        )
        if site_id:
            q = q.where(CanonicalDNSRecord.site_id == site_id)
            cq = cq.where(CanonicalDNSRecord.site_id == site_id)
        total = (await self.db.execute(cq)).scalar() or 0
        items = list((await self.db.execute(q.limit(limit).offset(offset))).scalars().all())
        return items, total

    @staticmethod
    def _refuse_dns_value(record_type: str, value: str) -> None:
        """Refuse a value a record of this type cannot point to: any text was taken for an
        address (E1725). TXT and SRV have a form of their own, and are only not blank."""
        wanted = "a value"
        try:
            good = bool(value.strip())
            if record_type == DNSRecordType.A:
                wanted = "an IPv4 address"
                ipaddress.IPv4Address(value)
            elif record_type == DNSRecordType.AAAA:
                wanted = "an IPv6 address"
                ipaddress.IPv6Address(value)
            elif record_type in (DNSRecordType.CNAME, DNSRecordType.PTR, DNSRecordType.MX):
                wanted = "the name of a host"
                good = bool(dhcp_domain(value))
        except ValueError:
            good = False
        if not good:
            raise CanonicalValueError(
                f"The value of this {record_type} record has to be {wanted}. Nothing was saved"
            )

    async def _refuse_dns_twin(self, rec: CanonicalDNSRecord, value: str) -> None:
        """Refuse what the site has already: the same name and type with the same value."""
        held = CanonicalDNSRecord.value == value
        if rec.record_type != DNSRecordType.TXT:
            held = func.lower(CanonicalDNSRecord.value) == value.lower()
        twins = select(CanonicalDNSRecord.id).where(
            CanonicalDNSRecord.site_id == rec.site_id,
            CanonicalDNSRecord.record_type == rec.record_type,
            func.lower(CanonicalDNSRecord.hostname) == rec.hostname.lower(),
            held,
        )
        if rec.id is not None:
            twins = twins.where(CanonicalDNSRecord.id != rec.id)
        if await self.db.scalar(twins.limit(1)) is not None:
            raise DNSRecordConflictError(
                f"This site has a {rec.record_type} record for {rec.hostname} with that value "
                "already. Nothing was saved"
            )

    async def create_dns_record(self, org_id: UUID, **fields: Any) -> CanonicalDNSRecord:
        # same reference-injection class as create_vlan — validate
        # the supplied site_id belongs to the caller's org before stamping.
        if fields.get("site_id") is not None:
            await self._assert_site_in_org(fields["site_id"], org_id)
        rec = CanonicalDNSRecord(
            organization_id=org_id,
            **fields,
        )
        self._refuse_dns_value(rec.record_type, rec.value)
        await self._refuse_dns_twin(rec, rec.value)
        self.db.add(rec)
        await self.db.flush()
        await self.db.refresh(rec)
        return rec

    async def update_dns_record(
        self,
        record_id: UUID,
        *,
        org_id: UUID | None = None,
        **fields: Any,
    ) -> CanonicalDNSRecord:
        q = select(CanonicalDNSRecord).where(CanonicalDNSRecord.id == record_id)
        if org_id is not None:
            q = q.where(CanonicalDNSRecord.organization_id == org_id)
        result = await self.db.execute(q)
        rec = result.scalar_one_or_none()
        if rec is None:
            raise DNSRecordNotFoundError(record_id)
        # enforce the per-user site grant on this update-by-id
        # path (was org-only). A site-limited caller must not modify a DNS record
        # in a sibling site. 404-shape (existence-oracle-safe); no-op for admins.
        if self.current_user is not None:
            try:
                assert_can_access_site(
                    self.current_user, rec.site_id, detail="DNS record not found"
                )
            except Exception:
                raise DNSRecordNotFoundError(record_id) from None
        # A value stored before this check may be sent back with an edit of the rest.
        if (value := fields.get("value")) is not None and value != rec.value:
            self._refuse_dns_value(rec.record_type, value)
            await self._refuse_dns_twin(rec, value)
        for key in ("value", "ttl", "priority", "description"):
            if key in fields and fields[key] is not None:
                setattr(rec, key, fields[key])
        await self.db.flush()
        await self.db.refresh(rec)
        return rec

    async def delete_dns_record(
        self,
        record_id: UUID,
        *,
        org_id: UUID | None = None,
    ) -> None:
        q = select(CanonicalDNSRecord).where(CanonicalDNSRecord.id == record_id)
        if org_id is not None:
            q = q.where(CanonicalDNSRecord.organization_id == org_id)
        result = await self.db.execute(q)
        rec = result.scalar_one_or_none()
        if rec is None:
            raise DNSRecordNotFoundError(record_id)
        # enforce the per-user site grant on this
        # delete-by-id path (was org-only). A site-limited caller must not
        # delete a DNS record in a sibling site. No-op for super/org admins.
        if self.current_user is not None:
            assert_can_access_site(self.current_user, rec.site_id, detail="DNS record not found")
        await self.db.delete(rec)
        await self.db.flush()

    # ═══════════════════════════════════════════════════════════════════════
    # Helpers
    # ═══════════════════════════════════════════════════════════════════════

    @staticmethod
    def _subnet_to_mask(cidr: str) -> str:
        """Convert CIDR '10.30.0.0/24' → '255.255.255.0'."""
        import ipaddress

        net = ipaddress.ip_network(cidr, strict=False)
        return str(net.netmask)
