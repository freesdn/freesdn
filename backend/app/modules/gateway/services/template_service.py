# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — VLAN Template Service
=====================================

CRUD for org-level VLAN templates.  Templates are reusable
blueprints that can be applied when creating canonical VLANs
for new sites.
"""

from __future__ import annotations

import ipaddress
import logging
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.required_fields import refuse_blank
from app.modules.gateway.models import (
    CanonicalVLAN,
    ManagementState,
    VLANPurpose,
    VLANTemplate,
)
from app.modules.gateway.schemas import TEMPLATE_DHCP_OPTIONS, template_dhcp
from app.modules.gateway.services.canonical_service import (
    RANGE_ENDS,
    in_subnet,
    refuse_unknown_site,
)

logger = logging.getLogger(__name__)


class TemplateError(Exception):
    """Base template error."""


class TemplateNotFoundError(TemplateError):
    def __init__(self, template_id: UUID):
        super().__init__(f"VLAN template not found: {template_id}")


class TemplateConflictError(TemplateError):
    pass


class TemplateInvalidError(TemplateError):
    """The template cannot make a VLAN a site can use (saved before its subnet was checked)."""


def _addresses(tmpl: VLANTemplate) -> tuple[str, str]:
    """The applied VLAN's subnet and gateway: the template's, the gateway defaulting to
    the subnet's first host (the page asks for none, and a brain gives the VLAN its
    gateway address: without one the OpenWrt brain's interface came up with no address)."""
    try:
        network = ipaddress.ip_network(tmpl.subnet_template, strict=False)
    except ValueError:
        raise TemplateInvalidError(
            f"Template '{tmpl.name}' has no usable subnet ({tmpl.subnet_template!r}): edit it "
            "to a subnet in CIDR form such as 10.0.30.0/24, then apply it again. Nothing was "
            "created"
        ) from None
    gateway = (tmpl.gateway_ip_template or "").strip()
    if not gateway:
        first = next(iter(network.hosts()), None)
        if first is None:
            raise TemplateInvalidError(
                f"Template '{tmpl.name}': {tmpl.subnet_template} has no host address for a "
                "gateway. Nothing was created"
            )
        return tmpl.subnet_template, str(first)
    try:
        inside = ipaddress.ip_address(gateway) in network
    except ValueError:
        inside = False
    if not inside:
        raise TemplateInvalidError(
            f"Template '{tmpl.name}': gateway {gateway!r} is not an address in "
            f"{tmpl.subnet_template}. Nothing was created"
        )
    return tmpl.subnet_template, gateway


def _dhcp(tmpl: VLANTemplate, subnet: str) -> tuple[dict[str, Any], list[str]]:
    """The applied VLAN's DHCP fields, from the template's options, and what was left out of
    them. They were saved and never handed over, so a template's VLAN had no range (E636).

    Older versions saved any value, and no page edits a template: what a save refuses now is
    left out here, as a distribution leaves out a VLAN's stored domain. With the template's
    DHCP off nothing is looked at."""
    fields: dict[str, Any] = {}
    left_out: list[str] = []
    if not tmpl.dhcp_enabled:
        return fields, left_out
    for key, value in (tmpl.dhcp_options or {}).items():
        if key not in TEMPLATE_DHCP_OPTIONS:
            left_out.append(f"{key}: a VLAN has no such DHCP option")
            continue
        # A list (the DNS servers) one by one: the good ones stay.
        for one in [[item] for item in value] if isinstance(value, list) else [value]:
            try:
                given = template_dhcp({key: one})
            except ValueError as exc:
                left_out.append(str(exc))
                continue
            for field, part in given.items():
                fields[field] = fields.get(field, []) + part if isinstance(part, list) else part
    ends = [end for name in RANGE_ENDS if (end := fields.pop(name, None))]
    if len(ends) == 2 and in_subnet(subnet, ends):
        fields |= zip(RANGE_ENDS, ends, strict=True)
    elif ends:
        left_out.append(f"DHCP range ({' to '.join(ends)}): not two addresses in {subnet}")
    return fields, left_out


class TemplateService:
    """CRUD operations for VLAN templates."""

    def __init__(self, db: AsyncSession):
        self.db = db
        #: What ``apply_template`` left out of the template's DHCP options, for its reply.
        self.left_out: list[str] = []

    # ── List ─────────────────────────────────────────────────────────────

    async def list_templates(
        self,
        org_id: UUID,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[VLANTemplate], int]:
        """List all active templates for an organization."""
        base = select(VLANTemplate).where(
            VLANTemplate.organization_id == org_id,
            VLANTemplate.deleted_at.is_(None),
        )
        count_q = select(func.count()).select_from(base.subquery())
        total = (await self.db.execute(count_q)).scalar() or 0

        items_q = base.order_by(VLANTemplate.vlan_id).limit(limit).offset(offset)
        items = list((await self.db.execute(items_q)).scalars().all())
        return items, total

    # ── Get ──────────────────────────────────────────────────────────────

    async def get_template(self, template_id: UUID, *, org_id: UUID | None = None) -> VLANTemplate:
        """Fetch a single template by UUID."""
        q = select(VLANTemplate).where(
            VLANTemplate.id == template_id,
            VLANTemplate.deleted_at.is_(None),
        )
        if org_id is not None:
            q = q.where(VLANTemplate.organization_id == org_id)
        result = await self.db.execute(q)
        tmpl = result.scalar_one_or_none()
        if tmpl is None:
            raise TemplateNotFoundError(template_id)
        return tmpl

    # ── Create ───────────────────────────────────────────────────────────

    async def create_template(
        self,
        org_id: UUID,
        *,
        name: str,
        vlan_id: int,
        subnet_template: str,
        gateway_ip_template: str = "",
        purpose: str = VLANPurpose.GENERAL,
        description: str | None = None,
        dhcp_enabled: bool = True,
        dhcp_options: dict[str, Any] | None = None,
        settings: dict[str, Any] | None = None,
        created_by: UUID | None = None,
    ) -> VLANTemplate:
        """Create a new VLAN template."""
        await self._refuse_name_in_use(org_id, name)

        tmpl = VLANTemplate(
            organization_id=org_id,
            name=name,
            description=description,
            vlan_id=vlan_id,
            subnet_template=subnet_template,
            gateway_ip_template=gateway_ip_template,
            purpose=purpose,
            dhcp_enabled=dhcp_enabled,
            dhcp_options=dhcp_options or {},
            settings=settings or {},
            created_by=created_by,
        )
        self.db.add(tmpl)
        await self.db.flush()
        await self.db.refresh(tmpl)
        logger.info("Created VLAN template '%s' (VLAN %d) for org %s", name, vlan_id, org_id)
        return tmpl

    async def _refuse_name_in_use(self, org_id: UUID, name: str) -> None:
        """An organization's templates each have a name of their own. ``limit``: an edit
        before this check could give two of them the same one."""
        dup = await self.db.execute(
            select(VLANTemplate)
            .where(
                VLANTemplate.organization_id == org_id,
                VLANTemplate.name == name,
                VLANTemplate.deleted_at.is_(None),
            )
            .limit(1)
        )
        if dup.scalar_one_or_none() is not None:
            raise TemplateConflictError(f"Template '{name}' already exists in this organization")

    # ── Update ───────────────────────────────────────────────────────────

    async def update_template(
        self,
        template_id: UUID,
        org_id: UUID,
        *,
        updated_by: UUID | None = None,
        **fields: Any,
    ) -> VLANTemplate:
        """Partial-update a VLAN template."""
        tmpl = await self.get_template(template_id, org_id=org_id)

        allowed = {
            "name",
            "description",
            "vlan_id",
            "subnet_template",
            "gateway_ip_template",
            "purpose",
            "dhcp_enabled",
            "dhcp_options",
            "settings",
        }
        # What an edit changes is held to what a new template is held to (E1725); what it
        # sends back as it is stored is not.
        refuse_blank(fields, tmpl, "name")
        if (name := fields.get("name")) is not None and name != tmpl.name:
            await self._refuse_name_in_use(org_id, name)
        purpose = fields.get("purpose")
        if purpose not in (None, tmpl.purpose, *VLANPurpose):
            raise TemplateInvalidError(
                f"A template's purpose is one of {', '.join(VLANPurpose)}. Nothing was saved"
            )
        # Fields whose DB column is nullable (None is a valid value)
        _nullable = {"description"}

        for key, value in fields.items():
            if key not in allowed:
                continue
            # Allow None only for nullable columns
            if value is None and key not in _nullable:
                continue
            setattr(tmpl, key, value)

        if updated_by:
            tmpl.updated_by = updated_by

        await self.db.flush()
        await self.db.refresh(tmpl)
        logger.info("Updated VLAN template %s", template_id)
        return tmpl

    # ── Delete (soft) ────────────────────────────────────────────────────

    async def delete_template(
        self,
        template_id: UUID,
        org_id: UUID,
    ) -> None:
        """Soft-delete a VLAN template."""
        tmpl = await self.get_template(template_id, org_id=org_id)
        tmpl.deleted_at = datetime.now(UTC)
        await self.db.flush()
        logger.info("Soft-deleted VLAN template %s", template_id)

    # ── Apply to Site ────────────────────────────────────────────────────

    async def apply_template(
        self,
        template_id: UUID,
        org_id: UUID,
        site_id: UUID,
        *,
        created_by: UUID | None = None,
    ) -> CanonicalVLAN:
        """
        Create a CanonicalVLAN from a template for a specific site.

        Returns the newly created CanonicalVLAN. Raises
        TemplateConflictError if a canonical VLAN with the same
        tag already exists at the site.
        """
        tmpl = await self.get_template(template_id, org_id=org_id)
        await refuse_unknown_site(self.db, site_id, org_id)
        subnet, gateway = _addresses(tmpl)
        dhcp, self.left_out = _dhcp(tmpl, subnet)
        if self.left_out:
            logger.warning("Template %s: DHCP options left out: %s", tmpl.id, self.left_out)

        # Check for existing canonical VLAN at this site with same tag
        existing = await self.db.execute(
            select(CanonicalVLAN).where(
                CanonicalVLAN.organization_id == org_id,
                CanonicalVLAN.site_id == site_id,
                CanonicalVLAN.vlan_id == tmpl.vlan_id,
                CanonicalVLAN.deleted_at.is_(None),
            )
        )
        if existing.scalar_one_or_none() is not None:
            raise TemplateConflictError(
                f"Canonical VLAN {tmpl.vlan_id} already exists at site {site_id}"
            )

        vlan = CanonicalVLAN(
            organization_id=org_id,
            site_id=site_id,
            vlan_id=tmpl.vlan_id,
            name=tmpl.name,
            description=tmpl.description,
            purpose=tmpl.purpose,
            subnet=subnet,
            gateway_ip=gateway,
            management_state=ManagementState.MANAGED,
            template_id=tmpl.id,
            dhcp_enabled=tmpl.dhcp_enabled,
            **dhcp,
            created_by=created_by,
        )
        self.db.add(vlan)
        await self.db.flush()
        await self.db.refresh(vlan)
        logger.info(
            "Applied template '%s' → CanonicalVLAN %s at site %s",
            tmpl.name,
            vlan.id,
            site_id,
        )
        return vlan
