# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - VoIP Provisioning Service
========================================

GDMS-style zero-touch phone provisioning engine.

Manages the full provisioning lifecycle:
  1. Config templates → per-phone XML generation
  2. HTTP endpoint for phones to pull configs (cfg{MAC}.xml)
  3. Provisioning status tracking
  4. Config diff detection for smart re-provisioning
"""

from __future__ import annotations

import hashlib
import logging
import re
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID
from xml.etree.ElementTree import Element, SubElement, tostring

from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.adapters.grandstream.constants import (
    P_ACCOUNT_ACTIVE,
    P_ACCOUNT_NAME,
    P_AUTH_ID,
    P_AUTH_PASSWORD,
    P_DISPLAY_NAME,
    P_SIP_USER_ID,
    sip_server_value,
)
from app.adapters.grandstream.models import LineKeyMode
from app.adapters.grandstream.provisioner import LINE_KEY_CONFIG_MODES, line_key_p_values
from app.core.crypto import decrypt_credential
from app.core.url_secrets import reply_text

logger = logging.getLogger(__name__)

# Default provisioning directory
_PROVISION_DIR = Path("/data/provisioning/voip")

# All the SIP passwords of one Provision are read inside its request, which the web
# server ends after 60 seconds.
_SIP_SECRETS_TIME_LIMIT = 30.0

# Max config file size (128KB — typical phone config is 2-10KB)
_MAX_CONFIG_SIZE = 128 * 1024


class ProvisioningError(Exception):
    """Provisioning operation error."""

    pass


class SharedPhoneMACError(ProvisioningError):
    """Another live phone has this phone's MAC; its text is safe to show."""


#: Why a phone's settings, a template or a phone's file is refused (E588).
PHONE_EMERGENCY_REFUSED = (
    "FreeSDN never changes emergency calling settings: set them on the phone itself and leave "
    "them out of the phone's settings and its template."
)


class EmergencySettingError(ProvisioningError):
    """The phone's file would carry an emergency calling setting; its text is safe to show."""

    def __init__(self) -> None:
        super().__init__(PHONE_EMERGENCY_REFUSED)


def _sets_an_emergency_setting(xml: str) -> bool:
    """Whether a phone's file names an emergency calling setting (E588).

    Read from the finished file, as a template's raw P-values, a phone's own and another
    vendor's SIP settings all become element names in it. A Grandstream P-value is only a
    number, and Grandstream publishes no list that says which ones these are: those are not
    seen here.
    """
    from app.adapters.freepbx.rest_client import names_emergency_setting

    return names_emergency_setting(dict.fromkeys(re.findall(r"<([^<>\"]+)>", xml)))


class ProvisioningStorageError(ProvisioningError):
    """The config XML was rendered but could not be written to disk.

    A distinct subclass because the two are handled differently: a plain
    ``ProvisioningError`` on the unauthenticated handset route means "no config
    for this MAC" and is answered with a 404, whereas a storage failure is a
    broken appliance and must NOT be dressed up as an unknown device — see
    ``get_config_for_mac``.
    """


# A template's SIP transport as the phone's P130 holds it.
_SIP_TRANSPORTS = {"udp": "0", "tcp": "1", "tls": "2"}


def _line_key_values(line_keys: Any) -> dict[str, str]:
    """A template's line keys as the phone's own key settings (E190).

    ``line_key_p_values`` and ``LINE_KEY_CONFIG_MODES`` hold what the lab phone reads;
    the file used P3231 / P3241 / P3251 and BLF as 1, which set no key. A key the phone
    does not have, or a mode it does not offer, is left out and logged: an unknown mode
    used to become "0", which makes the key a line.
    """
    values: dict[str, str] = {}
    for line_key in line_keys or []:
        try:
            mode_p, account_p, label_p, value_p = line_key_p_values(int(line_key.get("index", 0)))
            mode = LineKeyMode(str(line_key["mode"]).lower()) if line_key.get("mode") else None
            code = LINE_KEY_CONFIG_MODES[mode] if mode else None
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            logger.warning("Template line key left out of the provisioning config: %s", exc)
            continue
        if code is not None:
            values[mode_p] = code
        # The phone counts accounts from 0. A key that watches or dials uses the first
        # one unless the template names another: keys 2 to 6 start on accounts 2 to 6.
        if line_key.get("account") is not None:
            values[account_p] = str(line_key["account"])
        elif mode not in (None, LineKeyMode.NONE, LineKeyMode.LINE):
            values[account_p] = "0"
        if line_key.get("value"):
            values[value_p] = str(line_key["value"])
        if line_key.get("label"):
            values[label_p] = str(line_key["label"])
    return values


# Template fields whose credentials reads replace with a placeholder.
_SECRET_BEARING_TEMPLATE_FIELDS = frozenset(
    {
        "sip_settings",
        "network_settings",
        "provisioning_settings",
        "feature_settings",
        "raw_overrides",
        "line_key_settings",
    }
)


async def _refuse_provision_in_read_only() -> None:
    """An operator's Provision ends in the phone taking its new settings: it writes them
    where the phone fetches them and lets it in for some minutes. In read-only mode only
    the restart after it was refused, and a phone that fetches by itself was changed all
    the same (E1243). The preview stays."""
    from app.adapters.apply_context import refuse_live_action_now

    await refuse_live_action_now("phone provisioning", adapter_id="grandstream")


class ProvisioningService:
    """
    GDMS-style phone provisioning service.

    Generates per-phone XML configs from templates, manages config files
    on disk for HTTP serving, and tracks provisioning state.
    """

    def __init__(
        self,
        db: AsyncSession,
        provision_dir: str | Path | None = None,
        organization_id: UUID | None = None,
    ):
        self.db = db
        self.provision_dir = Path(provision_dir) if provision_dir else _PROVISION_DIR
        self.organization_id = organization_id
        # (PBX, extension number) -> FreePBX's SIP secret, or None when it was not read,
        # and why it was not.
        self._sip_passwords: dict[tuple[UUID, str], str | None] = {}
        self._sip_unread: dict[tuple[UUID, str], str] = {}

    def _sites_for_org(self):
        """Subquery of site IDs for the current organization (∩ per-user site
        grants when the request's caller is site-limited)."""
        from sqlalchemy import select as sa_select

        from app.core.site_access import site_ids_for_request
        from app.models.core import Site

        q = sa_select(Site.id).where(
            Site.organization_id == self.organization_id,
            Site.deleted_at.is_(None),
        )
        ids = site_ids_for_request()
        if ids is not None:
            q = q.where(Site.id.in_(ids))
        return q.subquery()

    async def _read_sip_passwords(self, phones: list[Any]) -> None:
        """Read the phones' SIP secrets from FreePBX, as the SIP push does (E191).

        FreeSDN stores no SIP secret, so a provisioned phone got its user name without a
        password and could not register. For an operator's Provision only: the secret goes
        into the phone's own file, never into a reply, a log line or the preview. Where it
        cannot be read the file leaves the password out, as before, and the reply says why
        (``_missing_sip_password``).
        """
        from app.modules.voip.models import PBX
        from app.modules.voip.service import (
            SIP_SECRETS_OUT_OF_TIME,
            VoIPError,
            VoIPService,
        )

        wanted: dict[UUID, set[str]] = {}
        for phone in phones:
            ext = phone.extension
            overrides = (phone.settings or {}).get("p_values") or {}
            if (
                ext is None
                or (phone.vendor or "grandstream").lower() != "grandstream"
                or phone.sip_password_enc
                or P_AUTH_PASSWORD in overrides
                or (ext.pbx_id, ext.extension_number) in self._sip_passwords
            ):
                continue
            self._sip_passwords[ext.pbx_id, ext.extension_number] = None
            wanted.setdefault(ext.pbx_id, set()).add(ext.extension_number)
        if not wanted:
            return

        def _not_read(pbx_id: UUID, reason: str) -> None:
            for number in wanted[pbx_id]:
                self._sip_unread[pbx_id, number] = reason

        # Only FreePBX's API application can read a secret.
        found = await self.db.scalars(
            select(PBX.id).where(
                PBX.id.in_(wanted),
                PBX.deleted_at.is_(None),
                PBX.pbx_type == "freepbx",
                PBX.api_client_id.is_not(None),
                PBX.api_client_secret_enc.is_not(None),
            )
        )
        readable = set(found)
        service = VoIPService(self.db, organization_id=self.organization_id)
        ends = time.monotonic() + _SIP_SECRETS_TIME_LIMIT
        for pbx_id in wanted:
            if pbx_id not in readable:
                _not_read(pbx_id, "FreeSDN reads them only with a FreePBX API application")
                continue
            left = ends - time.monotonic()
            if left <= 0:
                _not_read(pbx_id, SIP_SECRETS_OUT_OF_TIME)
                continue
            try:
                secrets, unread = await service.read_sip_secrets(
                    pbx_id, sorted(wanted[pbx_id]), time_limit=left
                )
            except (VoIPError, HTTPException) as exc:
                logger.warning(
                    "Provisioning: the SIP passwords were not read from PBX %s (%s)",
                    pbx_id,
                    type(exc).__name__,
                )
                _not_read(pbx_id, reply_text(str(getattr(exc, "detail", None) or exc)))
                continue
            for number, secret in secrets.items():
                self._sip_passwords[pbx_id, number] = secret
            for number, reason in unread.items():
                self._sip_unread[pbx_id, number] = reason

    def _missing_sip_password(self, phone: Any, vendor: str, xml_content: str) -> str | None:
        """Why the file an operator's Provision wrote has no SIP password for the phone's
        extension, or None when it has one: such a phone does not register, and only the
        log said so (E191)."""
        ext = phone.extension
        if ext is None:
            return None
        if vendor != "grandstream":
            return (
                "The file has no SIP password: FreeSDN writes one only for Grandstream "
                "phones. Set it on the phone."
            )
        if f"<{P_AUTH_PASSWORD}>" in xml_content:
            return None
        reason = self._sip_unread.get((ext.pbx_id, ext.extension_number))
        return "The file has no SIP password" + (f": {reason}" if reason else "")

    # -------------------------------------------------------------------------
    # Template Management
    # -------------------------------------------------------------------------

    async def list_templates(
        self,
        site_id: UUID | None = None,
        vendor: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[Any], int]:
        """List config templates with optional filters. Returns (items, total)."""
        from app.modules.voip.models import ConfigTemplate

        base = select(ConfigTemplate).where(ConfigTemplate.deleted_at.is_(None))

        # Organization isolation
        if self.organization_id:
            base = base.where(ConfigTemplate.site_id.in_(select(self._sites_for_org().c.id)))

        if site_id:
            base = base.where(ConfigTemplate.site_id == site_id)
        if vendor:
            base = base.where(ConfigTemplate.vendor == vendor)

        count_result = await self.db.execute(select(func.count()).select_from(base.subquery()))
        total = count_result.scalar_one()

        query = base.order_by(ConfigTemplate.name).limit(limit).offset(offset)
        result = await self.db.execute(query)
        return list(result.scalars().all()), total

    async def get_template(self, template_id: UUID) -> Any:
        """Get a config template by ID."""
        from app.modules.voip.models import ConfigTemplate

        query = select(ConfigTemplate).where(
            ConfigTemplate.id == template_id,
            ConfigTemplate.deleted_at.is_(None),
        )

        # Organization isolation
        if self.organization_id:
            query = query.where(ConfigTemplate.site_id.in_(select(self._sites_for_org().c.id)))

        result = await self.db.execute(query)
        template = result.scalar_one_or_none()
        if not template:
            raise ProvisioningError(f"Template not found: {template_id}")
        return template

    async def create_template(self, data: dict[str, Any]) -> Any:
        """Create a new config template.

        defence-in-depth site validation at the service layer.
        The target ``site_id`` must belong to this org AND (for a site-limited
        request caller) be within the per-user grant set. ``_sites_for_org``
        already intersects ``site_ids_for_request()`` via the request-scoped
        contextvar, so a single membership check covers both. Raises
        ``ProvisioningError`` (the endpoint maps this to a 404 — no oracle).
        """
        from app.modules.voip.models import ConfigTemplate

        site_id = data.get("site_id")
        if self.organization_id and site_id is not None:
            # ONE subquery, reused -- see _assert_site_in_org. Calling it twice
            # cross-joins two copies and yields one row per accessible site.
            sites = self._sites_for_org()
            allowed = (
                await self.db.execute(select(sites.c.id).where(sites.c.id == site_id).limit(1))
            ).scalar()
            if allowed is None:
                raise ProvisioningError(f"Site not accessible: {site_id}")
        from app.core.site_access import assert_site_write_for_request

        assert_site_write_for_request(site_id)

        # A template duplicated from a read response carries the placeholder
        # where each credential was; store nothing there, never the stars.
        from app.modules.voip.setting_secrets import restore_redacted

        data = {
            key: restore_redacted(value, None) if key in _SECRET_BEARING_TEMPLATE_FIELDS else value
            for key, value in data.items()
        }
        template = ConfigTemplate(**data)
        self.db.add(template)
        await self.db.commit()
        await self.db.refresh(template)
        logger.info("Created config template: %s", template.name)
        return template

    async def update_template(self, template_id: UUID, data: dict[str, Any]) -> Any:
        """Update a config template."""
        from app.core.site_access import assert_site_write_for_request

        template = await self.get_template(template_id)
        # A template's settings reach every phone that uses it: a read-only
        # grant on its site may not change them (found in review of 26.11.3).
        assert_site_write_for_request(template.site_id)
        from app.modules.voip.setting_secrets import restore_redacted

        for key, value in data.items():
            if value is not None and hasattr(template, key):
                if key in _SECRET_BEARING_TEMPLATE_FIELDS and isinstance(value, (dict, list)):
                    # Reads show a placeholder for each credential; sending
                    # it back must keep the stored value, not save the stars.
                    value = restore_redacted(value, getattr(template, key))
                setattr(template, key, value)

        await self.db.commit()
        await self.db.refresh(template)
        logger.info("Updated config template: %s", template.name)
        return template

    async def delete_template(self, template_id: UUID) -> bool:
        """Soft-delete a config template."""
        from app.core.site_access import assert_site_write_for_request

        template = await self.get_template(template_id)
        assert_site_write_for_request(template.site_id)
        template.deleted_at = datetime.now(UTC)
        await self.db.commit()
        return True

    async def get_template_phone_count(self, template_id: UUID) -> int:
        """Get the number of phones using a template."""
        from app.modules.voip.models import Phone

        result = await self.db.execute(
            select(func.count(Phone.id)).where(
                Phone.config_template_id == template_id,
                Phone.deleted_at.is_(None),
            )
        )
        return result.scalar_one()

    async def get_template_phone_counts(self, template_ids: list[UUID]) -> dict[UUID, int]:
        """Batch phone counts keyed by template ID (single GROUP BY query).

        Used by the templates list endpoint so the "Phones" column can
        be populated without an N+1 per-template count. IDs not present
        in the result map simply have no phones (caller defaults to 0).
        """
        from app.modules.voip.models import Phone

        if not template_ids:
            return {}
        result = await self.db.execute(
            select(Phone.config_template_id, func.count(Phone.id))
            .where(
                Phone.config_template_id.in_(template_ids),
                Phone.deleted_at.is_(None),
            )
            .group_by(Phone.config_template_id)
        )
        return {row[0]: row[1] for row in result.all()}

    # -------------------------------------------------------------------------
    # Config Generation
    # -------------------------------------------------------------------------

    async def generate_phone_config(
        self,
        phone_id: UUID,
        write_file: bool = True,
        force: bool = False,
        open_window: bool = False,
    ) -> dict[str, Any]:
        """
        Generate provisioning config for a single phone.

        ``open_window`` lets an unsigned fetch from the site subnet pull the
        config for a few minutes (see ``provisioning_auth``). Only the
        operator's Provision actions pass it; the phone's own fetch never does.

        Merges template settings with phone-specific overrides to produce
        a vendor-appropriate XML config file.

        ``force`` rewrites the config file even when the rendered XML is
        byte-identical to the stored checksum. Without it, a re-provision
        after the file was deleted, truncated or corrupted on disk is a
        silent no-op: the checksum still matches, so nothing is written and
        the phone keeps pulling whatever is (or is not) there.

        Returns:
            {xml: str, checksum: str, file_path: str | None}
        """
        from app.modules.voip.models import ConfigTemplate, Phone, ProvisionStatus

        if open_window:
            await _refuse_provision_in_read_only()

        # Load phone with template.
        #
        # scope the phone lookup through ``_sites_for_org()`` which
        # folds BOTH the org filter AND the request-scoped per-user site grant
        # (``site_ids_for_request()``). Without it, the authed provision path
        # (``POST /phones/{id}/provision``) re-generated config for a phone in a
        # SIBLING site of the same org for a site-limited operator. The
        # unauthenticated MAC-pull path (``get_config_for_mac``) runs with no
        # request user, so the grant no-ops and only the resolved-tenant org
        # filter applies (correct).
        #
        # The renderers read ``phone.extension``; a lazy load there raises in
        # an async session, so every phone linked to an extension failed to
        # provision (found in review of the 26.11.3 candidate).
        phone_q = (
            select(Phone)
            .options(selectinload(Phone.extension))
            .where(Phone.id == phone_id, Phone.deleted_at.is_(None))
        )
        if self.organization_id:
            phone_q = phone_q.where(Phone.site_id.in_(select(self._sites_for_org().c.id)))
        result = await self.db.execute(phone_q)
        phone = result.scalar_one_or_none()
        if not phone:
            raise ProvisioningError(f"Phone not found: {phone_id}")
        await self._refuse_shared_mac(phone)

        if not phone.mac_address:
            raise ProvisioningError(f"Phone {phone_id} has no MAC address")

        # Load template if assigned
        template = None
        if phone.config_template_id:
            t_result = await self.db.execute(
                select(ConfigTemplate).where(
                    ConfigTemplate.id == phone.config_template_id,
                    ConfigTemplate.deleted_at.is_(None),
                )
            )
            template = t_result.scalar_one_or_none()

        if open_window:
            # An operator's Provision: it writes the config and hands it,
            # credentials included, to the site network. Refuse a read-only
            # grant on the phone's site or on the template's site BEFORE
            # anything is written (found in review of 26.11.3).
            from app.core.site_access import assert_site_write_for_request

            assert_site_write_for_request(phone.site_id)
            if template is not None:
                assert_site_write_for_request(template.site_id)
            await self._read_sip_passwords([phone])

        # Generate vendor-specific XML
        vendor = (phone.vendor or "grandstream").lower()
        if vendor == "grandstream":
            ext = phone.extension
            sip_password = (
                self._sip_passwords.get((ext.pbx_id, ext.extension_number)) if ext else None
            )
            xml_content = self._generate_grandstream_xml(phone, template, sip_password)
        elif vendor == "yealink":
            xml_content = self._generate_yealink_xml(phone, template)
        else:
            xml_content = self._generate_generic_xml(phone, template)
        if _sets_an_emergency_setting(xml_content):
            # A row saved before the save refused it.
            logger.warning("Phone %s gets no file. %s", phone.id, PHONE_EMERGENCY_REFUSED)
            raise EmergencySettingError

        # Calculate checksum
        checksum = hashlib.sha256(xml_content.encode("utf-8")).hexdigest()

        # Check if config changed
        config_changed = phone.config_checksum != checksum

        file_path = None
        if write_file and (config_changed or force):
            file_path = await self._write_config_file(phone.mac_address, vendor, xml_content)

        # Update phone provisioning state
        phone.config_checksum = checksum
        phone.provision_status = ProvisionStatus.GENERATED.value
        phone.last_provisioned_at = datetime.now(UTC)
        if file_path:
            phone.provisioning_url = f"/provisioning/voip/{Path(file_path).name}"
        window_until = None
        if open_window:
            from app.modules.voip.provisioning_auth import open_provisioning_window

            window_until = open_provisioning_window(phone)  # write access checked above

        await self.db.commit()

        return {
            "xml": xml_content,
            "checksum": checksum,
            "file_path": file_path,
            "config_changed": config_changed,
            "forced": bool(force and not config_changed),
            "phone_id": str(phone_id),
            "mac_address": phone.mac_address,
            "provisioning_open_until": window_until.isoformat() if window_until else None,
            "sip_password_note": (
                self._missing_sip_password(phone, vendor, xml_content) if open_window else None
            ),
        }

    async def generate_config_preview(
        self,
        phone_id: UUID,
    ) -> str:
        """Generate config XML preview without writing to disk or updating DB."""
        from app.modules.voip.models import ConfigTemplate, Phone

        # scope the phone lookup by org + per-user site grant (via
        # _sites_for_org, which intersects site_ids_for_request). The preview
        # endpoint (GET /phones/{id}/config-preview) previously returned the
        # rendered config XML for a sibling-site phone to a site-limited viewer.
        phone_q = (
            select(Phone)
            .options(selectinload(Phone.extension))
            .where(Phone.id == phone_id, Phone.deleted_at.is_(None))
        )
        if self.organization_id:
            phone_q = phone_q.where(Phone.site_id.in_(select(self._sites_for_org().c.id)))
        result = await self.db.execute(phone_q)
        phone = result.scalar_one_or_none()
        if not phone:
            raise ProvisioningError(f"Phone not found: {phone_id}")

        template = None
        if phone.config_template_id:
            t_result = await self.db.execute(
                # Not a deleted template: Provision does not use one either (E207).
                select(ConfigTemplate).where(
                    ConfigTemplate.id == phone.config_template_id,
                    ConfigTemplate.deleted_at.is_(None),
                )
            )
            template = t_result.scalar_one_or_none()

        # The preview renders the template's credentials into the phone's
        # config: write access to both sites, like Provision (26.11.3).
        from app.core.site_access import assert_site_write_for_request

        assert_site_write_for_request(phone.site_id)
        if template is not None:
            assert_site_write_for_request(template.site_id)

        vendor = (phone.vendor or "grandstream").lower()
        if vendor == "grandstream":
            xml = self._generate_grandstream_xml(phone, template)
        elif vendor == "yealink":
            xml = self._generate_yealink_xml(phone, template)
        else:
            xml = self._generate_generic_xml(phone, template)
        if _sets_an_emergency_setting(xml):
            raise EmergencySettingError
        # The preview is readable with voip.view: show where the passwords
        # go, never what they are (setting_secrets.py).
        from app.modules.voip.setting_secrets import redact_config_xml

        return redact_config_xml(xml)

    async def bulk_generate_configs(
        self,
        phone_ids: list[UUID] | None = None,
        site_id: UUID | None = None,
        open_window: bool = False,
    ) -> dict[str, Any]:
        """
        Generate configs for multiple phones.

        If phone_ids is None and site_id is provided, generates for all
        managed phones at that site.
        """
        from app.modules.voip.models import Phone, PhoneLifecycleState

        if open_window:
            # Once for all of them, before a PBX is asked for their passwords.
            await _refuse_provision_in_read_only()

        # scope the candidate set by org + per-user site grant via
        # _sites_for_org() (folds site_ids_for_request). Without it, a
        # site-limited operator passing sibling-site phone_ids — or a site_id
        # they aren't granted — would (re)provision phones outside their grant.
        # No-op for super/org admin and unset org.
        if phone_ids:
            phone_q = select(Phone).where(
                Phone.id.in_(phone_ids),
                Phone.deleted_at.is_(None),
            )
        elif site_id:
            phone_q = select(Phone).where(
                Phone.site_id == site_id,
                Phone.lifecycle_state.in_(
                    [
                        PhoneLifecycleState.MANAGED.value,
                        PhoneLifecycleState.ONBOARDING.value,
                    ]
                ),
                Phone.deleted_at.is_(None),
            )
        else:
            raise ProvisioningError("Must provide phone_ids or site_id")

        if self.organization_id:
            phone_q = phone_q.where(Phone.site_id.in_(select(self._sites_for_org().c.id)))
        result = await self.db.execute(phone_q.options(selectinload(Phone.extension)))

        phones = list(result.scalars().all())
        if open_window:
            # All at once: one connection to each PBX, not one for each phone.
            await self._read_sip_passwords(phones)
        generated = 0
        errors = 0
        changed = 0
        error_details: list[dict[str, str]] = []
        warnings: list[dict[str, str]] = []

        for phone in phones:
            try:
                result_data = await self.generate_phone_config(
                    phone.id, write_file=True, open_window=open_window
                )
                generated += 1
                if result_data.get("config_changed"):
                    changed += 1
                if result_data.get("sip_password_note"):
                    warnings.append(
                        {
                            "phone_id": str(phone.id),
                            "mac": phone.mac_address or "unknown",
                            "warning": result_data["sip_password_note"],
                        }
                    )
            except Exception as exc:
                errors += 1
                error_details.append(
                    {
                        "phone_id": str(phone.id),
                        "mac": phone.mac_address or "unknown",
                        "error": reply_text(
                            exc
                            if isinstance(exc, EmergencySettingError)
                            else f"Config generation failed ({type(exc).__name__})"
                        ),
                    }
                )
                logger.warning("Config generation failed for %s: %s", phone.mac_address, exc)

        return {
            "total": len(phones),
            "generated": generated,
            "changed": changed,
            "errors": errors,
            "error_details": error_details,
            "warnings": warnings,
        }

    # -------------------------------------------------------------------------
    # Config Retrieval (for HTTP provisioning endpoint)
    # -------------------------------------------------------------------------

    async def get_config_for_mac(self, mac_address: str) -> tuple[str, str] | None:
        """
        Get the provisioning config XML for a phone by MAC address.

        Called by the HTTP provisioning endpoint when a phone requests
        its config file (e.g. GET /provisioning/cfg000b82123456.xml).

        Returns (xml_content, content_type) or None if not found.
        """
        from app.modules.voip.models import ProvisionStatus

        normalized = mac_address.replace("-", "").replace(":", "").replace(".", "").lower()
        colon_mac = ":".join(normalized[i : i + 2] for i in range(0, 12, 2))

        from sqlalchemy.exc import MultipleResultsFound

        from app.modules.voip.models import Phone

        result = await self.db.execute(
            select(Phone).where(
                Phone.mac_address == colon_mac,
                Phone.deleted_at.is_(None),
            )
        )
        try:
            phone = result.scalar_one_or_none()
        except MultipleResultsFound:
            # Phones flagged by migration 032 share this MAC; serve neither.
            logger.warning("Provisioning refused: more than one live phone has MAC %s", colon_mac)
            return None
        if not phone:
            logger.debug("Provisioning request for unknown MAC: %s", mac_address)
            return None

        # Update last_seen on config pull
        phone.last_seen = datetime.now(UTC)
        phone.status = "online"

        # Try reading from file first
        vendor = (phone.vendor or "grandstream").lower()
        file_path = self._config_file_path(colon_mac, vendor)
        if file_path.exists():
            content = file_path.read_text(encoding="utf-8")
            # Serve the file only if it is THIS phone's current config: a file
            # left by a deleted phone with the same MAC holds that phone's SIP
            # password (found in review of 26.11.3). Otherwise regenerate.
            if (
                phone.config_checksum
                and hashlib.sha256(content.encode("utf-8")).hexdigest() == phone.config_checksum
                and not _sets_an_emergency_setting(content)  # written before E588
            ):
                phone.provision_status = ProvisionStatus.APPLIED.value
                await self.db.commit()
                return content, "application/xml"

        # Generate on-the-fly
        try:
            result_data = await self.generate_phone_config(phone.id, write_file=True)
            phone.provision_status = ProvisionStatus.APPLIED.value
            await self.db.commit()
            return result_data["xml"], "application/xml"
        except ProvisioningStorageError:
            # Never answer a broken volume with "no config for this device".
            # The blanket 404 below exists to deny a MAC-existence oracle, but
            # ``resolve_provisioning_request`` has ALREADY authorised this
            # caller for this phone, so failing loudly leaks nothing — whereas
            # returning None sends the operator hunting for a missing phone
            # record while the real fault is a full or unwritable volume.
            raise
        except ProvisioningError:
            return None

    # -------------------------------------------------------------------------
    # Vendor-Specific XML Generators
    # -------------------------------------------------------------------------

    def _generate_grandstream_xml(
        self, phone: Any, template: Any | None, sip_password: str | None = None
    ) -> str:
        """Generate Grandstream-style gs_provision XML.

        ``sip_password`` is FreePBX's secret for the phone's extension, read for this
        file (``_read_sip_passwords``).
        """
        p_values: dict[str, str] = {}

        # Apply template settings
        if template:
            # SIP settings
            sip = template.sip_settings or {}
            if sip.get("server"):
                # SIP Server, with the port when it is not 5060: P48 is the
                # account's outbound proxy, never a port.
                p_values["P47"] = sip_server_value(sip["server"], sip.get("port"))
            if sip.get("transport"):
                # "TLS" in capitals became UDP, and so did an unknown value: that one is
                # left out now, so the phone keeps its own transport (E205).
                transport = _SIP_TRANSPORTS.get(str(sip["transport"]).strip().lower())
                if transport is not None:
                    p_values["P130"] = transport
                else:
                    logger.warning(
                        "Template %s names an unknown SIP transport; the provisioning "
                        "config leaves it out",
                        getattr(template, "id", None),
                    )
            if sip.get("outbound_proxy"):
                p_values["P48"] = sip["outbound_proxy"]  # Outbound Proxy (account 1)
            if sip.get("registration_expiry"):
                p_values["P32"] = str(sip["registration_expiry"])

            # Network settings
            net = template.network_settings or {}
            if net.get("vlan_id"):
                p_values["P51"] = str(net["vlan_id"])
            if net.get("ntp_server"):
                p_values["P30"] = net["ntp_server"]
            if net.get("syslog_server"):
                p_values["P207"] = net["syslog_server"]

            # Feature settings
            feat = template.feature_settings or {}
            if feat.get("admin_password"):
                p_values["P2"] = feat["admin_password"]
            if feat.get("timezone"):
                p_values["P64"] = feat["timezone"]
            if feat.get("language"):
                lang_map = {"en": "0", "zh": "1", "es": "4", "fr": "5", "de": "10"}
                p_values["P1362"] = lang_map.get(feat["language"], "0")

            # Provisioning settings
            prov = template.provisioning_settings or {}
            if prov.get("server_url"):
                p_values["P237"] = prov["server_url"]
            if prov.get("upgrade_server"):
                p_values["P192"] = prov["upgrade_server"]

            # Line key settings
            p_values.update(_line_key_values(template.line_key_settings))

            # Raw P-value overrides
            for key, val in (template.raw_overrides or {}).items():
                p_values[key] = str(val)

        # Phone-specific SIP account (from extension).
        #
        # The P-value map is authoritative in adapters/grandstream/constants.py.
        # This block previously carried comments shifted one row against it, and
        # the mislabelling had a real consequence: P34 is the Authenticate
        # PASSWORD, not the Auth ID, and it was being set to the extension
        # NUMBER. A factory phone pulling cfg{mac}.xml therefore registered with
        # its own extension as the password and was rejected by the PBX. P271
        # (account active) was never emitted at all, so the account stayed off,
        # and the display name landed in P270 (Account Name) instead of P3.
        if phone.extension:
            ext = phone.extension
            p_values[P_SIP_USER_ID] = ext.extension_number  # P35
            p_values[P_AUTH_ID] = ext.extension_number  # P36
            p_values[P_DISPLAY_NAME] = ext.display_name or ext.extension_number  # P3
            p_values[P_ACCOUNT_NAME] = ext.display_name or ext.extension_number  # P270
            p_values[P_ACCOUNT_ACTIVE] = "1"  # P271

            # Auth password. Omit rather than emit a wrong credential: a phone
            # with no P34 fails to register visibly, whereas the old behaviour
            # sent the extension number and looked like a PBX-side auth fault.
            if getattr(phone, "sip_password_enc", None):
                try:
                    p_values[P_AUTH_PASSWORD] = decrypt_credential(phone.sip_password_enc)  # P34
                except ValueError:
                    logger.error(
                        "Phone %s: cannot decrypt sip_password_enc; omitting P34 from "
                        "provisioning config so the failure is visible at registration",
                        phone.id,
                    )
            elif P_AUTH_PASSWORD in p_values:
                pass  # the operator's own, from the template's raw P-values
            elif sip_password:
                p_values[P_AUTH_PASSWORD] = sip_password
            else:
                logger.warning(
                    "Phone %s has no stored SIP password; provisioning config omits P34 "
                    "and the phone will not register until one is set",
                    phone.id,
                )

        # Phone-specific overrides from settings JSONB
        phone_overrides = phone.settings.get("p_values", {})
        for key, val in phone_overrides.items():
            p_values[key] = str(val)

        # Build XML
        root = Element("gs_provision")
        root.set("version", "1")
        config = SubElement(root, "config")
        config.set("version", "1")

        for p_key in sorted(p_values.keys()):
            elem = SubElement(config, p_key)
            elem.text = p_values[p_key]

        return '<?xml version="1.0" encoding="UTF-8"?>\n' + tostring(root, encoding="unicode")

    def _generate_yealink_xml(self, phone: Any, template: Any | None) -> str:
        """Generate Yealink-style XML provisioning config."""
        root = Element("y000000000000")  # Will be overridden by filename

        # Apply template settings
        if template:
            sip = template.sip_settings or {}
            if sip.get("server"):
                acct = SubElement(root, "account")
                acct.set("idx", "1")
                server = SubElement(acct, "server_host")
                server.text = sip["server"]
                if sip.get("port"):
                    port_elem = SubElement(acct, "server_port")
                    port_elem.text = str(sip["port"])

            net = template.network_settings or {}
            if net.get("ntp_server"):
                local = SubElement(root, "local_time")
                ntp = SubElement(local, "ntp_server1")
                ntp.text = net["ntp_server"]

            feat = template.feature_settings or {}
            if feat.get("admin_password"):
                security = SubElement(root, "security")
                pw = SubElement(security, "admin_password")
                pw.text = feat["admin_password"]

        # Phone-specific SIP registration
        if phone.extension:
            ext = phone.extension
            acct = root.find("account") or SubElement(root, "account")
            acct.set("idx", "1")
            SubElement(acct, "label").text = ext.display_name or ext.extension_number
            SubElement(acct, "display_name").text = ext.display_name or ext.extension_number
            SubElement(acct, "user_name").text = ext.extension_number
            SubElement(acct, "auth_name").text = ext.extension_number

        return '<?xml version="1.0" encoding="UTF-8"?>\n' + tostring(root, encoding="unicode")

    def _generate_generic_xml(self, phone: Any, template: Any | None) -> str:
        """Generate a generic SIP phone XML config (documentation-style)."""
        root = Element("phone_config")
        root.set("vendor", phone.vendor or "unknown")
        root.set("model", phone.model or "unknown")
        root.set("mac", phone.mac_address or "")

        if template:
            sip = template.sip_settings or {}
            if sip:
                sip_elem = SubElement(root, "sip")
                for key, val in sip.items():
                    elem = SubElement(sip_elem, key)
                    elem.text = str(val)

        if phone.extension:
            ext_elem = SubElement(root, "account")
            ext_elem.set("index", "1")
            SubElement(ext_elem, "extension").text = phone.extension.extension_number
            SubElement(ext_elem, "display_name").text = (
                phone.extension.display_name or phone.extension.extension_number
            )

        return '<?xml version="1.0" encoding="UTF-8"?>\n' + tostring(root, encoding="unicode")

    # -------------------------------------------------------------------------
    # File Management
    # -------------------------------------------------------------------------

    async def _refuse_shared_mac(self, phone: Any) -> None:
        """Refuse to provision a phone while another live phone has its MAC.

        Both would be served the same cfg<mac>.xml, so either could receive the
        other's SIP account and admin password. Migration 032 flags such pairs
        (``mac_review``); the check here is on the live rows, so deleting one of
        the pair is what clears it, and the survivor's flag is cleared with it.
        """
        from app.modules.voip.models import MAC_REVIEW_DUPLICATE
        from app.modules.voip.provisioning_auth import live_phones_with_mac

        if not phone.mac_address:
            return
        others = await live_phones_with_mac(self.db, phone.mac_address, exclude_id=phone.id)
        if others:
            names = ", ".join(f"{o.name!r} ({o.id})" for o in others)
            raise SharedPhoneMACError(
                f"Phone {phone.name!r} ({phone.id}) shares MAC {phone.mac_address} with "
                f"phone {names}; delete one of them before provisioning either"
            )
        if phone.mac_review == MAC_REVIEW_DUPLICATE:
            phone.mac_review = None
            await self.db.flush()

    async def _write_config_file(self, mac_address: str, vendor: str, content: str) -> str:
        """Write config file to provisioning directory."""
        if len(content) > _MAX_CONFIG_SIZE:
            raise ProvisioningError(
                f"Config file exceeds maximum size ({len(content)} > {_MAX_CONFIG_SIZE})"
            )

        # The file is named after the normalised MAC, and get_config_for_mac
        # serves whatever file carries that name to the phone whose stored MAC
        # is the canonical form. A phone stored as "00:0B:82:..." or
        # "000b82..." is never served itself, but writing would replace the
        # config of the phone that IS stored canonically (possibly in another
        # site). Refuse instead of overwriting.
        from app.modules.voip.provisioning_auth import normalize_mac

        if normalize_mac(mac_address or "") != mac_address:
            raise ProvisioningError(
                f"Phone MAC {mac_address!r} is not stored as aa:bb:cc:dd:ee:ff; "
                "save the phone again to normalise it before provisioning"
            )
        file_path = self._config_file_path(mac_address, vendor)
        # Containment assertion (defense-in-depth): the resolved path must stay
        # inside provision_dir, catching any future filename-construction bug.
        resolved = file_path.resolve()
        base = self.provision_dir.resolve()
        if base != resolved and base not in resolved.parents:
            raise ProvisioningError("config path escapes provisioning directory")
        # Storage failures here used to escape as a bare OSError, which none of
        # the callers catch (they all catch ProvisioningError), so a full disk, a
        # root-owned volume or a read-only bind mount surfaced as an anonymous
        # 500 with an unhandled traceback and no mention of the provisioning
        # directory. Translate to the documented error type, and log the errno
        # against the path so the operator can act on it.
        try:
            file_path.parent.mkdir(parents=True, exist_ok=True)
            file_path.write_text(content, encoding="utf-8")
        except OSError as exc:
            logger.error(
                "Could not write provisioning config %s: %s", file_path, exc, exc_info=True
            )
            raise ProvisioningStorageError(
                f"could not write provisioning config to {file_path}: {exc}"
            ) from exc
        logger.info("Wrote provisioning config: %s", file_path)
        return str(file_path)

    def _config_file_path(self, mac_address: str, vendor: str) -> Path:
        """Get the file path for a phone's config file."""
        clean_mac = mac_address.replace(":", "").replace("-", "").replace(".", "").lower()

        # SECURITY: the MAC becomes a filename, so it MUST be
        # exactly 12 hex chars. Without this, a phone created/imported with
        # mac_address='../../../tmp/evil' escapes provision_dir on write
        # (arbitrary-file-write as the backend process). Phone MACs ingested
        # from controller/DHCP scans bypass the schema validator, so enforce at
        # this sink too.
        if not re.fullmatch(r"[0-9a-f]{12}", clean_mac):
            raise ProvisioningError(f"Invalid MAC for config path: {mac_address!r}")

        if vendor == "grandstream":
            filename = f"cfg{clean_mac}.xml"
        elif vendor == "yealink":
            filename = f"y{clean_mac}.cfg"
        else:
            filename = f"{clean_mac}.xml"

        return self.provision_dir / filename

    async def cleanup_orphaned_configs(self, site_id: UUID) -> int:
        """Remove config files for phones that no longer exist in DB."""
        from app.modules.voip.models import Phone

        result = await self.db.execute(
            select(Phone.mac_address).where(
                Phone.site_id == site_id,
                Phone.deleted_at.is_(None),
                Phone.mac_address.isnot(None),
            )
        )
        active_macs = {row[0].replace(":", "").lower() for row in result.all()}

        removed = 0
        if self.provision_dir.exists():
            for config_file in self.provision_dir.glob("*.xml"):
                # Extract MAC from filename
                mac_match = re.search(r"([0-9a-f]{12})", config_file.stem)
                if mac_match and mac_match.group(1) not in active_macs:
                    config_file.unlink()
                    removed += 1
                    logger.info("Removed orphaned config: %s", config_file.name)

        return removed
