# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Zero-Touch Provisioning Service
=============================================

Evaluates newly discovered devices against adoption rules and
executes the multi-step adoption pipeline.
"""

import asyncio
import contextlib
import logging
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Collection, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import and_, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.adapters.base import AdapterResult, BaseAdapter
from app.adapters.exceptions import leaves_outcome_unknown
from app.core.device_slot import DeviceWriteBusyError
from app.core.url_secrets import reply_text
from app.models.devices import Device, DeviceStatus, normalize_device_status
from app.models.enterprise import DeviceLifecycleLog, LifecycleState, LifecycleTrigger
from app.models.staging import AdapterPendingChange
from app.models.ztp import (
    AdoptionJob,
    AdoptionJobStatus,
    AdoptionTrigger,
    AutoAdoptionRule,
    MACPreRegistration,
    ProvisioningProfile,
)
from app.services.adapter_factory import (
    AdapterNotFoundError,
    build_adapter_for_controller,
    choose_site_to_adopt,
    device_id_for,
    get_adapter_class,
)
from app.services.device_writes import adapter_implements
from app.services.discovered_hosts import FORGOTTEN_AT, unwanted_since

logger = logging.getLogger(__name__)

#: How often a job that failed, or still waits for its device, is run again
#: (``app/tasks/adoption.py``, every ten minutes).
MAX_RETRY_COUNT = 3
#: How long one run waits for the adopted device to come online, and how often it asks:
#: well inside the task's time limit. A device that takes longer (an adoption with a
#: firmware upgrade) is asked again by the next pass.
VERIFY_WAIT_SECONDS = 60
VERIFY_EVERY_SECONDS = 20
#: How long a job is put back at one step while its controller is busy, before it fails and
#: says so, or goes on without the firmware. In ten minutes it gets two tries: from the pass,
#: and at the end of a discovery.
BUSY_FOR = timedelta(hours=1)
#: How long after an adoption was accepted its controller may still list the device as it
#: was before.
_JUST_SENT = timedelta(minutes=5)
#: How long an adoption that was sent counts as the job's own. The passes are done with a job
#: within the hour. When somebody retries it much later, the device may have been adopted anew
#: on its controller since, and be in use (E834, E843).
_SENT_COUNTS_FOR = timedelta(days=1)
# The three below are no sets: OPNsense's answer has an object under "status", and a look for
# that in a set failed the whole device list.
#: Omada's own status of a device that upgrades, or works on what it was sent (is
#: provisioned, configured, upgraded, restarted): it still reports the old version.
_OMADA_BUSY = (5, 10, 11, 12, 13)
#: Omada's own status of a device that it is adopting now, 23 over wireless. The category
#: is that of a device that waits.
_OMADA_ADOPTS = (22, 23)
#: And of one that another controller manages, 27 over wireless. That is "waits", too: a
#: person can take it over.
_OMADA_ELSEWHERE = (26, 27)
#: What in a controller's answer says whether it has adopted the device: UniFi's word, and
#: Omada's two.
_ADOPTION_KEYS = ("adopted", "status", "statusCategory")
#: A job that waits for its run, or runs.
_OPEN = (AdoptionJobStatus.PENDING, AdoptionJobStatus.ADOPTING)


def _is_online(status: Any) -> bool:
    """Whether an adapter's ``get_device_status`` answer is that of a device online.

    The status itself, not that there is one: every adapter answers, also
    ``{"status": "offline"}`` and ``{"status": "unknown"}``. An appliance's own adapter
    answers an AdapterResult: it answered, so it is online. A Grandstream phone that
    answers has no ``status`` at all: its adapter gives what the phone said about
    itself (``PhoneStatus``), and a ``status`` with an ``error`` when it did not answer."""
    if isinstance(status, AdapterResult):
        return bool(status.success)
    answer = status or {}
    if "status" not in answer and "error" not in answer and isinstance(answer.get("info"), dict):
        return bool(answer["info"].get("model") or answer["info"].get("firmware_version"))
    return normalize_device_status(answer.get("status")) is DeviceStatus.ONLINE


def _result_field(result: Any, name: str, default: Any = None) -> Any:
    from app.core.adapter_result import adapter_result_field

    return adapter_result_field(result, name, default)


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Deep merge two dicts, override values take precedence."""
    result = dict(base)
    for key, value in override.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result


async def resolve_profile_config(
    db: AsyncSession, profile: ProvisioningProfile, device: Device
) -> dict[str, Any]:
    """The configuration a provisioning profile gives a device.

    The profile's own payload, merged over its linked configuration template
    when that template is live, active and meant for this kind of device.
    Template values are ``ConfigTemplate.config``. The merge used to read
    ``tpl.config_data``, an attribute the model does not have, so applying any
    profile with a template raised before anything was sent; and the adoption
    pipeline ignored the template altogether, so the two paths pushed different
    configurations for the same profile.
    """
    config: dict[str, Any] = dict(profile.config_payload or {})
    if not profile.config_template_id:
        return config
    from app.models.enterprise import ConfigTemplate

    tpl = (
        await db.execute(
            select(ConfigTemplate).where(
                ConfigTemplate.id == profile.config_template_id,
                ConfigTemplate.organization_id == profile.organization_id,
                ConfigTemplate.deleted_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    if tpl is None or not tpl.is_active or not tpl.config:
        return config
    device_type = getattr(device.device_type, "value", device.device_type)
    if tpl.device_type and str(tpl.device_type) != str(device_type):
        return config
    return _deep_merge(dict(tpl.config), config)


# =========================================================================
# ZTP Engine — rule evaluation
# =========================================================================

#: In ``Device.discovery_data``: its site was assigned here, not by the controller's mapping.
SITE_ASSIGNED = "site_assigned"
#: And the site that a person saw it in who started the ``job`` that adopts it.
ADOPTS_INTO = "adopts_into"


async def _is_in_use(session: AsyncSession, site_id: UUID) -> bool:
    from app.models.core import Site

    live = await session.execute(
        select(Site.id).where(
            Site.id == site_id, Site.deleted_at.is_(None), Site.is_active.is_(True)
        )
    )
    return live.scalar_one_or_none() is not None


async def _assign_site(session: AsyncSession, device: Device, site_id: UUID) -> None:
    """Move a device to the site a rule or a pre-registration names, and record it: the
    next discovery, five minutes later, moved it back to the mapped site (E413). A deleted
    or disabled site is no target: nobody would see the device there."""
    if not await _is_in_use(session, site_id):
        logger.warning("Device %s stays at its site: the one a rule names is gone", device.name)
        return
    device.site_id = site_id
    # A new dict: the JSONB column sees the change.
    device.discovery_data = {**(device.discovery_data or {}), SITE_ASSIGNED: True}


def awaits_adoption(device: Device) -> bool:
    """Whether its controller reports the device as waiting to be adopted.

    Read from the controller's own answer, which the discovery keeps in
    ``device_metadata``: UniFi says ``adopted``; Omada's 2 is pending, as the status of
    older controllers and as the ``statusCategory`` of newer ones. A device of any other
    adapter is never waiting: none of them adopts."""
    return says_waiting(device.device_metadata or {})


def says_waiting(raw: dict[str, Any]) -> bool:
    """:func:`awaits_adoption` of the controller's answer itself."""
    if "adopted" in raw:
        return not raw["adopted"]
    return 2 in (raw.get("status"), raw.get("statusCategory"))


def _says_nothing(raw: dict[str, Any]) -> bool:
    return all(raw.get(key) is None for key in _ADOPTION_KEYS)


def managed_elsewhere(raw: dict[str, Any]) -> bool:
    """Whether the answer is that another controller manages the device (E794)."""
    return raw.get("status") in _OMADA_ELSEWHERE


def being_adopted_there(raw: dict[str, Any]) -> bool:
    """Whether the answer is that the controller is adopting the device now."""
    return raw.get("status") in _OMADA_ADOPTS


def _adopts(controller: Any) -> bool:
    """Whether a controller is there and adopts devices: Omada's and UniFi's do."""
    if controller is None or controller.deleted_at is not None:
        return False
    try:
        adapter_class = get_adapter_class(controller.controller_type)
    except AdapterNotFoundError:
        return False
    return adapter_implements(adapter_class, "adopt_device")


class ZTPEngine:
    """Evaluates newly discovered devices against adoption rules.

    ``listed_in``: the FreeSDN sites whose controller sites list the device as waiting, and
    what each says of it. Its record is in one of them only, the first that was read."""

    def __init__(self, listed_in: Mapping[UUID, dict[str, Any]] | None = None) -> None:
        self._listed_in = listed_in or {}

    async def evaluate_device(
        self,
        device: Device,
        session: AsyncSession,
    ) -> AdoptionJob | None:
        """
        Called from discovery task after new device creation.

        1. Check MACPreRegistration for exact MAC match
        2. If no MAC match, evaluate AutoAdoptionRules (ordered by priority)
        3. If match found, create AdoptionJob and return it for dispatch

        A device that somebody forgot or deleted is adopted by no rule any more, also when
        its record is a new one: a user adopts it.
        """
        if not device.mac_address:
            return None

        # Already adopted — skip
        if device.is_adopted:
            return None

        if await self.is_being_adopted(device, session):
            return None
        org_id = await self._get_org_id(device, session)
        if not org_id:
            return None

        if managed_elsewhere(device.device_metadata or {}):
            # Only a person takes it over, and no rule looks at it later. As for one that was
            # forgotten, the Lifecycle page says so, until it is adopted (E814).
            if awaits_adoption(device) and await self._matching_rule(device, org_id, session):
                device.lifecycle_error = (
                    "No auto-adoption rule adopts this device, because another controller "
                    "managed it when it was found. Have that one forget it, then adopt it by "
                    "hand"
                )
            return None

        # 1. Check MAC pre-registration
        job = await self._check_mac_preregistration(device, org_id, session)
        if job:
            return job

        # 2. Evaluate adoption rules, for a device that waits to be adopted. Adding a
        # controller in use started an adoption for each of its working devices (E414).
        if not awaits_adoption(device):
            return None
        rule = await self._matching_rule(device, org_id, session)
        if rule is None:
            return None
        # Only now: no index serves this search (E697).
        since = await unwanted_since(session, org_id, device.mac_address)
        if since is not None:
            logger.info("No rule adopts device %s: a user forgot or deleted it", device.name)
            # The Lifecycle page shows it, and an adoption takes it away (E695).
            device.lifecycle_error = (
                "No auto-adoption rule adopts this device, because a user forgot or deleted it "
                f"on {since.astimezone(UTC):%Y-%m-%d at %H:%M} UTC. Adopt it by hand"
            )
            return None
        return await self._adopt_by_rule(rule, device, org_id, session)

    async def evaluate_known(
        self,
        waiting: Collection[Device],
        in_use: Collection[Device],
        session: AsyncSession,
        *,
        adopted_there: Collection[Device] = (),
    ) -> None:
        """Look at the unused pre-registrations of devices that have a record already: only
        a new one was looked for among them (E694).

        One that was adopted without its pre-registration uses it up: the device was adopted
        again as soon as somebody took it off the controller, however much later (E750). It
        was adopted here, or there (``adopted_there``: this controller listed it as waiting
        the time before). Any other of ``waiting`` is adopted now. Any other ``in_use`` was so
        when somebody pre-registered it, to move it to another controller. The old one still
        lists it, and used the pre-registration up before the new one listed the device
        (E776).

        And one that was adopted there is managed, whatever a job that failed left (E771)."""
        for device in adopted_there:
            last = await session.scalar(
                select(AdoptionJob)
                .where(AdoptionJob.device_id == device.id)
                .order_by(AdoptionJob.created_at.desc())
                .limit(1)
            )
            # One that adopts it, or that failed at a later step, says itself how it is.
            if last is None or (last.status not in _OPEN and "adopt" not in last.steps_completed):
                await _leave_as_managed(session, device)
        by_mac = {d.mac_address.upper(): d for d in (*in_use, *waiting) if d.mac_address}
        if not by_mac:
            return
        named = await session.scalars(
            select(MACPreRegistration)
            .where(
                MACPreRegistration.mac_address.in_(by_mac), MACPreRegistration.adopted.is_(False)
            )
            .order_by(MACPreRegistration.mac_address)
        )
        waits = {device.id for device in waiting}
        just_adopted = {device.id for device in adopted_there}
        for prereg in named.all():
            device = by_mac[prereg.mac_address]
            org_id = await self._get_org_id(device, session)
            if org_id != prereg.organization_id:
                continue
            adopted_here = device.adopted_at and prereg.created_at <= device.adopted_at
            if adopted_here or device.id in just_adopted:
                self._use_up(prereg, device)
            elif (
                device.id in waits
                and adoption_is_due(device)
                and not await self.is_being_adopted(device, session)
            ):
                await self._check_mac_preregistration(device, org_id, session)

    @staticmethod
    def _use_up(prereg: MACPreRegistration, device: Device) -> None:
        prereg.adopted = True
        prereg.adopted_at = datetime.now(UTC)
        prereg.adopted_device_id = device.id

    @staticmethod
    async def is_being_adopted(device: Device, session: AsyncSession) -> bool:
        active = await session.execute(
            select(AdoptionJob.id)
            .where(
                AdoptionJob.device_id == device.id,
                AdoptionJob.status.in_(_OPEN),
            )
            .limit(1)
        )
        if active.scalar_one_or_none() is None:
            return False
        logger.info("Active adoption job already exists for device %s", device.name)
        return True

    async def _get_org_id(self, device: Device, session: AsyncSession) -> UUID | None:
        """Get organization_id from device's site."""
        if not device.site_id:
            return None
        from app.models.core import Site

        result = await session.execute(
            select(Site.organization_id).where(Site.id == device.site_id)
        )
        return result.scalar_one_or_none()

    async def _check_mac_preregistration(
        self,
        device: Device,
        org_id: UUID,
        session: AsyncSession,
    ) -> AdoptionJob | None:
        """Check if device's MAC is pre-registered."""
        mac = device.mac_address.upper()
        result = await session.execute(
            select(MACPreRegistration).where(
                MACPreRegistration.mac_address == mac,
                MACPreRegistration.organization_id == org_id,
                # M1: `not MACPreRegistration.adopted` is a Python
                # bool-negation of an InstrumentedAttribute -> literal False,
                # which SQLAlchemy folds to `WHERE false`, so this query never
                # matched and MAC pre-registration adoption was permanently
                # dead. Use the column comparison the endpoint already uses.
                MACPreRegistration.adopted.is_(False),
            )
        )
        prereg = result.scalar_one_or_none()
        if not prereg:
            return None
        unwanted = await unwanted_since(session, org_id, mac)
        if unwanted is not None and prereg.created_at <= unwanted:
            logger.info(
                "Device %s (%s) is not adopted: a user forgot or deleted it after its "
                "pre-registration",
                device.name,
                mac,
            )
            return None

        logger.info(
            "MAC pre-registration match for device %s (%s)",
            device.name,
            mac,
        )

        # Update device name if specified, but not over one that a user gave a known device
        its_own = (device.discovery_data or {}).get("source_name", device.name)
        if prereg.device_name and device.name == its_own:
            device.name = prereg.device_name

        # Move to target site if specified
        if prereg.target_site_id:
            await _assign_site(session, device, prereg.target_site_id)

        # A rule's job that failed would be run again beside this one.
        await end_open_jobs(session, [device.id], "The device was pre-registered since")

        # Create adoption job
        job = AdoptionJob(
            device_id=device.id,
            organization_id=org_id,
            status=AdoptionJobStatus.PENDING,
            current_step="validate",
            steps_completed=[],
            triggered_by=AdoptionTrigger.MAC_PREREGISTER,
            profile_id=prereg.provisioning_profile_id,
            started_at=datetime.now(UTC),
        )
        session.add(job)
        await session.flush()

        self._use_up(prereg, device)
        return job

    async def _matching_rule(
        self,
        device: Device,
        org_id: UUID,
        session: AsyncSession,
    ) -> AutoAdoptionRule | None:
        """The first auto-adoption rule, by priority, that matches the device."""
        result = await session.execute(
            select(AutoAdoptionRule)
            .where(
                AutoAdoptionRule.organization_id == org_id,
                AutoAdoptionRule.enabled,
            )
            .order_by(AutoAdoptionRule.priority.asc())
        )
        return next(
            (rule for rule in result.scalars().all() if self._matches_rule(device, rule)), None
        )

    async def _adopt_by_rule(
        self, rule: AutoAdoptionRule, device: Device, org_id: UUID, session: AsyncSession
    ) -> AdoptionJob:
        logger.info("Auto-adoption rule '%s' matched device %s", rule.name, device.name)
        if rule.match_site_id and rule.match_site_id != device.site_id:
            # It waits there as well. From now on it is known by that listing.
            listing = self._listed_in[rule.match_site_id]
            its_site = {key: listing.get(key) for key in ("_omada_site_id", "_omada_site_name")}
            device.device_metadata = {**(device.device_metadata or {}), **its_site}
            device.site_id = rule.match_site_id

        # Apply rule actions
        if rule.target_site_id:
            await _assign_site(session, device, rule.target_site_id)

        job = AdoptionJob(
            device_id=device.id,
            organization_id=org_id,
            status=AdoptionJobStatus.PENDING,
            current_step="validate",
            steps_completed=[],
            triggered_by=AdoptionTrigger.AUTO_RULE,
            rule_id=rule.id,
            profile_id=rule.provisioning_profile_id,
            started_at=datetime.now(UTC),
        )
        session.add(job)
        await session.flush()
        return job

    def _matches_rule(self, device: Device, rule: AutoAdoptionRule) -> bool:
        """Check if a device matches all non-null criteria of a rule."""
        if rule.match_device_type and device.device_type != rule.match_device_type:
            return False
        if rule.match_manufacturer:
            dev_mfr = (device.manufacturer or "").lower()
            if rule.match_manufacturer.lower() not in dev_mfr:
                return False
        if rule.match_model_pattern:
            dev_model = device.model or ""
            # Simple LIKE-style match: % = wildcard
            import fnmatch

            pattern = rule.match_model_pattern.replace("%", "*")
            if not fnmatch.fnmatch(dev_model, pattern):
                return False
        if rule.match_controller_id and device.controller_id != rule.match_controller_id:
            return False
        return not rule.match_site_id or rule.match_site_id in (device.site_id, *self._listed_in)


# =========================================================================
# Adoption Orchestrator — multi-step pipeline
# =========================================================================


def _set_lifecycle(
    session: AsyncSession,
    device: Device,
    job: AdoptionJob,
    state: LifecycleState,
    error: str | None = None,
) -> None:
    """What an adoption job says of its device."""
    _change_lifecycle(
        session,
        device,
        state,
        error,
        organization_id=job.organization_id,
        by_hand=job.triggered_by in (AdoptionTrigger.MANUAL, AdoptionTrigger.API),
        details={"adoption_job_id": str(job.id), **({"error": error} if error else {})},
    )


def _change_lifecycle(
    session: AsyncSession,
    device: Device,
    state: LifecycleState,
    error: str | None = None,
    *,
    organization_id: UUID,
    by_hand: bool,
    details: dict[str, Any],
) -> None:
    """Change the device's lifecycle state and write the change to its lifecycle log, as a
    manual transition does: the log knew nothing of a zero-touch adoption (E599)."""
    before = device.lifecycle_state
    device.lifecycle_state = state
    device.lifecycle_error = error
    if before == state:
        return
    device.lifecycle_changed_at = datetime.now(UTC)
    session.add(
        DeviceLifecycleLog(
            device_id=device.id,
            organization_id=organization_id,
            from_state=before,
            to_state=state,
            trigger=LifecycleTrigger.USER_ACTION if by_hand else LifecycleTrigger.AUTO_DISCOVERY,
            details=details,
        )
    )


async def mark_adoption_failed(
    session: AsyncSession, device: Device, job: AdoptionJob, error: str
) -> bool:
    """The device's side of a failed adoption job. False when somebody else had it adopted
    while the job ran: its state stays, and no later pass runs the job (E749)."""
    await session.refresh(device, ["is_adopted"], with_for_update=True)
    if device.is_adopted:
        job.retry_count = max(job.retry_count, MAX_RETRY_COUNT)
        return False
    device.status = DeviceStatus.ADOPTION_FAILED
    _set_lifecycle(session, device, job, LifecycleState.ERROR, error)
    return True


#: What the pages say of a device that was just forgotten.
NOT_ADOPTED_AGAIN = "No auto-adoption rule adopts it again: adopt it yourself."
#: Why a job ends without an adoption of its own.
ADOPTED_BY_HAND = "The device is adopted already, by hand. This job sent nothing more to it"
DELETED_BEFORE = "The device was deleted before it was adopted"
FORGOTTEN = "The device was forgotten: it was taken off its controller"
#: Why none is sent to a device that is not adopted here.
IN_USE = (
    "The device is in use on its controller already. If it was reset since, run a sync of the "
    "controller, then try again. If that does not help, have the controller forget the device "
    "and run a sync once more"
)
ADOPTED_THERE_NOW = "Its controller is adopting the device already"
#: Its adapter is that of the controller and the site which the page showed.
MOVED_MEANWHILE = (
    "The device was just moved to another controller or site; nothing was sent. Reload the "
    "page, then try again"
)
MANAGED_ELSEWHERE = "Another controller manages the device: have that one forget it, then try again"
#: Why the steps after an adoption that the controller accepted long ago are left out. The job
#: is completed, and only one that failed can be retried.
_TOO_LATE = (
    "the device was adopted more than a day ago, or anew since, and may be in use. This job "
    "does not run again: if the device is still to have them, start its firmware upgrade and "
    "apply the profile yourself"
)
#: The code of the result of an adoption that was not sent for one of these reasons.
_ENDED = "ENDED_MEANWHILE"


class AdoptionRefusedError(Exception):
    """Nobody can say into which site a job is to adopt its device; the text says why."""


def adoption_stands(device: Device) -> bool:
    """Whether the device is adopted. It is not when its controller has said since that the
    adoption failed, or lists it as waiting once more: it was reset, say. Then a person can
    have it adopted again (E751, E752)."""
    return (
        bool(device.is_adopted)
        and device.status != DeviceStatus.ADOPTION_FAILED
        and not _waits_now(device)
    )


def _waits_now(device: Device) -> bool:
    """:func:`awaits_adoption` of a device that somebody has to ask the controller for: not
    of one that it is adopting now, nor of one that came online since. That answer stays
    until the next discovery, and the status is read more often. A second adoption was sent
    to a device that worked (E774)."""
    return (
        awaits_adoption(device)
        and (device.device_metadata or {}).get("status") not in _OMADA_ADOPTS
        and device.status != DeviceStatus.ONLINE
    )


def adoption_is_due(device: Device) -> bool:
    """Whether the device waits for somebody to have it adopted: its controller lists it as
    waiting, its adoption failed, or it was forgotten here and the controller has said
    nothing of it since. That it is not adopted does not tell: one that was adopted on its
    controller itself is in use, and not ``is_adopted`` either (E773)."""
    if adoption_stands(device) or managed_elsewhere(device.device_metadata or {}):
        return False
    forgotten = FORGOTTEN_AT in (device.discovery_data or {})
    return (
        device.status == DeviceStatus.ADOPTION_FAILED
        or _waits_now(device)
        or (forgotten and _says_nothing(device.device_metadata or {}))
    )


def why_not_to_adopt(device: Device, controller: Any, *, by_hand: bool = True) -> str | None:
    """Why no adoption is sent although the device is not adopted here: its controller has it
    in use, or is adopting it now. None where no controller said anything of that: the
    ``status`` of one that adopts no devices means something else (E773, E775). A device that
    another controller manages is adopted when a person asks for it (``by_hand``)."""
    raw = device.device_metadata or {}
    if _says_nothing(raw) or adoption_is_due(device) or not _adopts(controller):
        return None
    if managed_elsewhere(raw):
        return None if by_hand else MANAGED_ELSEWHERE
    if raw.get("status") in _OMADA_ADOPTS and device.status != DeviceStatus.ONLINE:
        return ADOPTED_THERE_NOW
    return IN_USE


def may_not_be_there(device: Device) -> bool:
    """Whether its controller may have nothing of the device to read: it is not adopted there,
    or only just, by the last that was heard of it. Its page then shows what is stored when
    the read fails; the error took away the page that offers the adoption, and the same page
    right after it (E773, E795)."""
    return (
        device.status == DeviceStatus.ADOPTING
        or adoption_is_due(device)
        or (says_waiting(device.device_metadata or {}) and _adopts(device.controller))
    )


async def adoptable(session: AsyncSession, devices: Collection[Device]) -> set[UUID]:
    """Those of ``devices`` that their pages offer to adopt: their adoption is due, and by
    all that FreeSDN knows it would be sent. None of them is refused by
    :func:`refuse_second_adoption` (E773). Their controllers have to be loaded. One query for
    all of them, and none when no adoption is due."""
    due = {
        device.id
        for device in devices
        if device.deleted_at is None and adoption_is_due(device) and _adopts(device.controller)
    }
    if not due:
        return due
    busy = await session.scalars(
        select(AdoptionJob.device_id).where(
            AdoptionJob.device_id.in_(due), AdoptionJob.status.in_(_OPEN)
        )
    )
    return due - set(busy.all())


async def refuse_second_adoption(session: AsyncSession, device: Device) -> None:
    """Refuse (409) an adoption from its page of a device that is adopted, or about to be.

    A page sent one beside a job that runs or is about to, which waits for its controller's
    turn (E752). And so it did for a device that was adopted on its controller itself
    (E773)."""
    if adoption_stands(device):
        raise HTTPException(409, detail="Device already adopted")
    if await ZTPEngine.is_being_adopted(device, session):
        raise HTTPException(409, detail="Adoption already in progress for this device")
    if why := why_not_to_adopt(device, device.controller):
        raise HTTPException(409, detail=why)


async def hold_where_it_is(session: AsyncSession, device: Device) -> None:
    """Lock ``device`` for what its page has its controller do, and read it again. Called in
    the page's write, which has the controller's turn by then, and never before.

    Whoever else has the turn (a batch, the status sync, a discovery) locks rows while it has
    it: a page that waited for the turn with its row locked stopped them, and neither went on
    until the page gave up. Who gets the turn after the page waits for what it stores: a job
    adopted a device that had just been forgotten."""
    seen_at = (device.controller_id, device.site_id)
    found = await session.scalar(
        select(Device)
        # Reading the row anew forgets them.
        .options(selectinload(Device.controller), selectinload(Device.site))
        .where(Device.id == device.id, Device.deleted_at.is_(None))
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if found is None:
        raise HTTPException(404, detail="Device not found")
    if (device.controller_id, device.site_id) != seen_at:
        raise HTTPException(409, detail=MOVED_MEANWHILE)


async def hold_for_adoption(session: AsyncSession, device: Device) -> None:
    """:func:`hold_where_it_is` for an adoption. Of two requests at once the second finds the
    device adopted: both had sent an adoption, a duplicate enrollment."""
    await hold_where_it_is(session, device)
    await refuse_second_adoption(session, device)


async def note_forgotten(session: AsyncSession, *which: Any) -> None:
    """Note that somebody just had their controller forget the devices ``which`` selects.

    They can be adopted again, from their pages, too: those refused a device that a batch
    had forgotten as "already adopted". But only a user adopts them (``unwanted_since``).

    Their open adoption jobs end: the pass every ten minutes adopted them again, with their
    firmware and profile. A person can still retry such a job. One that a worker runs at
    this moment is left to it: its next pass finds the device waiting for an adoption, and
    ends it."""
    devices = await _locked(session, *which)
    for device in devices:
        device.is_adopted = False
        device.status = DeviceStatus.UNKNOWN
        device.discovery_data = {
            **(device.discovery_data or {}),
            FORGOTTEN_AT: datetime.now(UTC).isoformat(),
        }
        if not _waits_now(device):
            _drop_its_answer(device)  # it read "in use" (E773, E775)
    await end_open_jobs(
        session,
        [device.id for device in devices],
        FORGOTTEN,
    )


async def note_adopted(session: AsyncSession, *which: Any) -> None:
    """Note that somebody just had their controller adopt the devices ``which`` selects.

    Their open adoption jobs end: one of a rule that had been refused sent the adoption
    again ten minutes later, and when the controller refused that, a healthy device read
    "adoption failed" (E720). And a rule may adopt them again one day, also from a backup,
    which keeps the mark of a device that was forgotten and not the date of its adoption
    (E696)."""
    devices = await _locked(session, *which)
    for device in devices:
        device.is_adopted = True
        device.adopted_at = datetime.now(UTC)
        device.status = DeviceStatus.ADOPTING
        _drop_marks(device)
        await _leave_as_managed(session, device)
    await end_open_jobs(session, [device.id for device in devices], ADOPTED_BY_HAND)


async def _leave_as_managed(session: AsyncSession, device: Device) -> None:
    """Give an adopted device the lifecycle state a finished job does, where a job left it
    on the way: it went on reading "error", with the reason of a job that had failed
    before, and FreeSDN left it alone (E741). A state that somebody else set stays."""
    if device.lifecycle_state not in (
        LifecycleState.ADOPTING,
        LifecycleState.PROVISIONING,
        LifecycleState.ERROR,
    ):
        device.lifecycle_error = None  # why no rule adopted it
        return
    logged = await session.execute(
        select(DeviceLifecycleLog.details)
        .where(
            DeviceLifecycleLog.device_id == device.id,
            DeviceLifecycleLog.to_state == device.lifecycle_state,
        )
        .order_by(DeviceLifecycleLog.created_at.desc())
        .limit(1)
    )
    set_by = logged.first()
    # Not logged at all: a job of a version before 27.01.
    if set_by is not None and "adoption_job_id" not in (set_by.details or {}):
        return
    _change_lifecycle(
        session,
        device,
        LifecycleState.MANAGED,
        organization_id=await ZTPEngine()._get_org_id(device, session),
        by_hand=True,
        details={"adopted_by_hand": True},
    )


def _drop_its_answer(device: Device) -> None:
    """Forget whether the controller had adopted the device: it was asked before somebody
    changed that, and says it anew at the next discovery."""
    device.device_metadata = {
        key: value
        for key, value in (device.device_metadata or {}).items()
        if key not in _ADOPTION_KEYS
    }


def _drop_marks(device: Device) -> None:
    """Take off an adopted device what counted until its adoption."""
    if awaits_adoption(device):
        _drop_its_answer(device)
    data = device.discovery_data or {}
    if FORGOTTEN_AT in data or ADOPTS_INTO in data:
        device.discovery_data = {
            key: value for key, value in data.items() if key not in (FORGOTTEN_AT, ADOPTS_INTO)
        }


async def _locked(session: AsyncSession, *which: Any) -> Sequence[Device]:
    devices = await session.scalars(
        select(Device)
        .where(Device.deleted_at.is_(None), *which)
        .order_by(Device.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    return devices.all()


async def end_open_jobs(session: AsyncSession, device_ids: Collection[UUID], why: str) -> None:
    """End the adoption jobs of these devices that wait or would be run again. A person can
    still retry one."""
    ended = (AdoptionJobStatus.COMPLETED, AdoptionJobStatus.FAILED)
    jobs = await session.scalars(
        select(AdoptionJob.id)
        .where(
            AdoptionJob.device_id.in_(device_ids),
            or_(
                AdoptionJob.status.not_in(ended),
                and_(
                    AdoptionJob.status == AdoptionJobStatus.FAILED,
                    AdoptionJob.retry_count < MAX_RETRY_COUNT,
                ),
            ),
        )
        .with_for_update(skip_locked=True)
    )
    await session.execute(
        update(AdoptionJob)
        .where(AdoptionJob.id.in_(jobs.all()))
        .values(
            status=AdoptionJobStatus.FAILED,
            error_message=why,
            retry_count=MAX_RETRY_COUNT,
            completed_at=datetime.now(UTC),
        )
    )


class AdoptionOrchestrator:
    """
    Executes the multi-step adoption pipeline:
    validate → adopt → firmware_check → provision → verify
    """

    STEPS = ["validate", "adopt", "firmware_check", "provision", "verify"]

    def __init__(
        self,
        ledger_session_factory: Callable[[], contextlib.AbstractAsyncContextManager[AsyncSession]]
        | None = None,
    ) -> None:
        # The staging ledger is written in its own transaction: the pipeline's
        # transaction rolls back on failure, and the record of a write the
        # device already took must survive that.
        self._ledger_session_factory = ledger_session_factory
        #: This run goes on with a job that was put back (``_wait_for_the_turn``).
        self._was_put_back = False

    @contextlib.asynccontextmanager
    async def _ledger_session(self) -> AsyncIterator[AsyncSession]:
        factory = self._ledger_session_factory
        if factory is None:
            from app.db.session import celery_session_factory

            factory = celery_session_factory
        async with factory() as ledger:
            yield ledger

    async def _device_write(
        self,
        *,
        device: Device,
        organization_id: UUID,
        feature: str,
        operation: str,
        payload: dict[str, Any],
        perform: Callable[[], Awaitable[Any]],
        notes: str,
        actor_id: UUID | None = None,
        force: bool = True,
    ) -> Any:
        """Make one device write through the staging chokepoint.

        Refused while read-only mode is on; otherwise recorded in the staging
        ledger (``direct.ztp.*``) and applied in the same call. Returns the
        adapter's result, a failed one included, so each step keeps deciding
        what a refusal means for the adoption.
        """
        from app.services.adapter_staging import AdapterStagingService

        async with self._ledger_session() as ledger:
            return await AdapterStagingService(ledger).apply_now(
                organization_id=organization_id,
                controller_id=device.controller_id,
                site_id=device.site_id,
                feature=f"ztp.{feature}",
                operation=operation,
                target_id=device.mac_address or str(device.id),
                payload=payload,
                perform=perform,
                # An adoption job is the explicit request: an administrator
                # started it, or an administrator's auto-adoption rule matched.
                # "Apply profile" passes the request's own force flag.
                force=force,
                actor_id=actor_id,
                notes=notes,
                return_failed_result=True,
            )

    @staticmethod
    def _job_note(job: AdoptionJob) -> str:
        return f"zero-touch adoption job {job.id} ({job.triggered_by})"

    async def execute(self, job_id: UUID, session: AsyncSession) -> dict[str, Any]:
        """Run adoption pipeline for a job.

        Each step the controller accepted is committed at once, and a later run does not
        send it again: everything was rolled back when the device was not online yet, so
        each retry sent the adoption, the firmware and the profile once more. A device
        that is still adopting leaves the job in "adopting", for the next pass. An adoption
        that failed after the controller had accepted it is started again, but a device that
        somebody took back is not, unless a person asks for it (:meth:`_start_again`).
        """
        result = await session.execute(
            select(AdoptionJob)
            .options(selectinload(AdoptionJob.device))
            .where(AdoptionJob.id == job_id)
            .with_for_update(skip_locked=True)
        )
        job = result.scalar_one_or_none()
        # Not this run's: another one has the job, or somebody is changing it (E797).
        if not job:
            return {"success": False, "not_run": True, "error": f"Job {job_id} not found"}

        # Only execute jobs that are still pending
        if job.status != AdoptionJobStatus.PENDING:
            return {"success": False, "not_run": True, "error": "Job is not in pending state"}

        device = job.device
        if not device:
            return await self._fail_job(job, "Device not found", session)
        # Locked: who adopts it from its page at this moment is waited for.
        fresh = ["is_adopted", "adopted_at", "deleted_at", "status", "site_id", "controller_id"]
        fresh += ["discovery_data", "device_metadata"]
        await session.refresh(device, fresh, with_for_update=True)
        if adoption_stands(device):
            # Its own state stays: a healthy device read "adoption failed" (E720).
            job.retry_count = max(job.retry_count, MAX_RETRY_COUNT)
            return await self._fail_job(job, ADOPTED_BY_HAND, session)
        gone = await self._why_not_any_more(device, session)
        if gone is not None:
            # No later pass takes it up. Once that is put right, a retry by hand does.
            job.retry_count = max(job.retry_count, MAX_RETRY_COUNT)
            return await self._fail_job(job, gone, session, device=device)

        # Pre-load controller for pipeline steps
        self._cached_controller = None
        if device.controller_id:
            from app.models.core import Controller

            ctrl_result = await session.execute(
                select(Controller).where(
                    Controller.id == device.controller_id,
                    Controller.deleted_at.is_(None),
                )
            )
            self._cached_controller = ctrl_result.scalar_one_or_none()

        # A person who retries a job asks for its adoption, also where a rule had (E813).
        by_hand = job.current_step == "adopt"
        asked_for = by_hand or job.triggered_by in (AdoptionTrigger.MANUAL, AdoptionTrigger.API)
        why = why_not_to_adopt(device, self._cached_controller, by_hand=asked_for)
        accepted = "adopt" in job.steps_completed
        sent = not accepted and await self._may_have_been_sent(device, job)
        # Sent by this job, the adoption that the controller reports is its own (E811).
        its_own = accepted or (sent and why != MANAGED_ELSEWHERE)
        # Nothing else leaves a message on a pending job.
        busy_since = job.started_at if job.error_message else None
        self._was_put_back = busy_since is not None
        late = just_sent = False
        if accepted:
            last = await self._last_adoption(job)
            # No row of it: a job of a version that kept none.
            sent_at = last.created_at if last else job.created_at
            late = not await self._counts_still(device, sent_at)
            # Put back at the step after it, the job can be here again within seconds. Asked
            # then, the controller may still say "waits for its adoption", which ends the job.
            if self._was_put_back and not late:
                just_sent = datetime.now(UTC) - sent_at < _JUST_SENT
        if why is not None and not its_own:
            # Somebody adopted it on the controller since the job was made, or since it
            # failed. The next pass sent an adoption to a device in use (E775, E793). While
            # that can still change, the next pass looks again.
            if why == IN_USE:
                job.retry_count = max(job.retry_count, MAX_RETRY_COUNT)
                await _leave_as_managed(session, device)  # it stayed at "error" (E796)
            return await self._fail_job(job, why, session)

        # Update status
        job.status = AdoptionJobStatus.ADOPTING
        job.error_message = None
        device.is_adopted = False  # one that was, before its adoption failed, is no more
        device.status = DeviceStatus.ADOPTING
        _set_lifecycle(session, device, job, LifecycleState.ADOPTING)
        await session.commit()

        # Publish start event
        if not self._was_put_back:
            await self._publish_event(
                "adoption.started",
                device,
                job,
                data={"triggered_by": job.triggered_by},
            )

        steps_skipped: list[str] = []
        left_out: list[str] = []
        try:
            if (accepted or sent) and not just_sent:
                ended, again = await self._start_again(device, job, session, by_hand=by_hand)
                if ended is not None:
                    job.retry_count = max(job.retry_count, MAX_RETRY_COUNT)
                    return await self._fail_job(job, ended, session, device=device)
                sent, late = sent and not again, late and not again
            for step in self.STEPS:
                # Accepted in an earlier run. The checks before anything is sent are
                # made again.
                if step != "validate" and step in job.steps_completed:
                    continue
                if late and job.profile_id and step in ("firmware_check", "provision"):
                    left_out.append(step)
                    continue
                job.current_step = step
                await session.flush()

                # Sent already, the step is done once the controller has the device online:
                # its firmware and profile come after that.
                asks = step == "verify" or (step == "adopt" and sent)
                step_method = self._step_verify if asks else getattr(self, f"_step_{step}")
                step_result = await step_method(device, job, session)
                if asks and self._still_adopting(step_result):
                    step_result = await self._wait_until_online(device, job, session)
                    if step_result.get("adoption_failed"):
                        job.current_step = "adopt"  # the step that failed
                    elif self._still_adopting(step_result):
                        if job.retry_count < MAX_RETRY_COUNT:
                            await session.commit()
                            return {
                                "success": False,
                                "waiting": True,
                                "job_id": str(job.id),
                                "error": step_result["error"],
                            }
                        step_result = {"error": "The device did not come online once adopted"}

                # The firmware is left out after its hour: no reason to fail the adoption.
                left = "skipped" in step_result and self._waited_long_enough(busy_since)
                if step_result.get("busy") and not left:
                    return await self._wait_for_the_turn(
                        job,
                        step_result["busy"],
                        session,
                        device=device,
                        by_hand=by_hand,
                        since=busy_since,
                    )
                if not step_result.get("success"):
                    if step_result.get("ended"):
                        job.retry_count = max(job.retry_count, MAX_RETRY_COUNT)
                    return await self._fail_job(
                        job,
                        step_result.get("error", f"Step {step} failed"),
                        session,
                        device=device,
                    )

                # A step the device's adapter cannot perform does not fail the
                # adoption, but it did not happen either. It used to be listed in
                # steps_completed, so a profile no adapter can push read as applied.
                if step_result.get("skipped"):
                    steps_skipped.append(f"{step}: {step_result['skipped']}")
                    continue

                told_before = self._was_put_back and step in job.steps_completed
                if step not in job.steps_completed:
                    job.steps_completed = [*job.steps_completed, step]
                    busy_since = None  # the next step has an hour of its own
                await session.commit()

                if not told_before:
                    await self._publish_event(
                        "adoption.step_completed",
                        device,
                        job,
                        data={"step": step},
                    )

            # Success
            job.status = AdoptionJobStatus.COMPLETED
            job.completed_at = datetime.now(UTC)
            if left_out:
                steps_skipped.append(f"{', '.join(left_out)}: {_TOO_LATE}")
            if steps_skipped:
                job.error_message = "Adopted, but these steps did not run: " + "; ".join(
                    steps_skipped
                )
            await session.flush()
            await session.refresh(
                device, ["discovery_data", "device_metadata"], with_for_update=True
            )
            _drop_marks(device)
            device.is_adopted = True
            device.adopted_at = datetime.now(UTC)
            device.status = DeviceStatus.ONLINE
            _set_lifecycle(session, device, job, LifecycleState.MANAGED)

            await session.commit()

            await self._publish_event(
                "adoption.completed",
                device,
                job,
                data={"steps_completed": job.steps_completed, "steps_skipped": steps_skipped},
            )

            return {
                "success": True,
                "job_id": str(job.id),
                "device_id": str(device.id),
                "steps_completed": job.steps_completed,
                "steps_skipped": steps_skipped,
            }

        except Exception:
            logger.exception("Adoption pipeline error for job %s", job_id)
            return await self._fail_job(
                job, "Internal adoption pipeline error", session, device=device
            )

    @staticmethod
    def _waited_long_enough(since: datetime | None) -> bool:
        return since is not None and datetime.now(UTC) - since >= BUSY_FOR

    async def _wait_for_the_turn(
        self,
        job: AdoptionJob,
        why: str,
        session: AsyncSession,
        *,
        device: Device,
        by_hand: bool,
        since: datetime | None,
    ) -> dict[str, Any]:
        """Put the job back: its controller was busy (``why``), so nothing of its current step
        was sent. That is no failure: no retry is counted, and nobody is told of one. FreeSDN's
        own discovery kept the turn for as long as it took, and each job that it had started
        meanwhile failed on that (E1196).

        ``since``: when the job was put back first since it last completed a step. After
        ``BUSY_FOR`` it does fail."""
        step = job.current_step
        if self._waited_long_enough(since):
            job.retry_count = max(job.retry_count, MAX_RETRY_COUNT)
            return await self._fail_job(
                job,
                f"The controller was busy for an hour, so the step {step} was not sent. {why}. "
                "Retry the job once the controller is free",
                session,
                device=device,
            )
        # Somebody may have ended it since the last commit.
        await session.refresh(job, ["status"], with_for_update=True)
        if job.status != AdoptionJobStatus.ADOPTING:
            return {"success": False, "not_run": True, "error": why}
        job.status = AdoptionJobStatus.PENDING
        job.started_at = since or datetime.now(UTC)
        job.error_message = f"Waits for its controller, to go on with the step {step}. {why}"
        if "adopt" in job.steps_completed:
            job.current_step = "verify"
        else:
            job.current_step = "adopt" if by_hand else "validate"  # "adopt": a person asked
        await session.commit()
        logger.info("Adoption job %s waits for its controller: %s", job.id, why)
        return {
            "success": False,
            "waiting": True,
            "job_id": str(job.id),
            "error": job.error_message,
        }

    @staticmethod
    async def _why_not_any_more(device: Device, session: AsyncSession) -> str | None:
        """Why a job that waited is not run any more: its device or its site was deleted, or
        the site switched off, since it was made. The next pass adopted the device anyway."""
        from app.models.core import Site

        if device.deleted_at is not None:
            return DELETED_BEFORE
        active = await session.scalar(
            select(Site.is_active).where(Site.id == device.site_id, Site.deleted_at.is_(None))
        )
        if active is None:
            return "The site of this device was deleted before the device was adopted"
        if not active:
            return "The site of this device is inactive: activate it, then try again"
        return None

    async def _may_have_been_sent(self, device: Device, job: AdoptionJob) -> bool:
        """Whether an earlier run of this job sent the adoption, and nobody knows that the
        controller refused it: its answer was lost, or the worker stopped before the step was
        stored. The device was in use at the next pass, so the job ended there, without its
        firmware and profile (E811).

        The staging ledger has the row before anything is sent, and closes that of a refusal
        as failed. The adoption is no longer this job's when somebody forgot the device or had
        it adopted since, when it is another controller that has it, or after a day."""
        if not job.retry_count:
            return False  # its first run
        from app.services.adapter_staging import STATUS_RECONCILIATION_REQUIRED

        last = await self._last_adoption(job)
        if last is None or last.controller_id != device.controller_id:
            return False
        if last.status not in ("applied", "applying", STATUS_RECONCILIATION_REQUIRED):
            return False
        return await self._counts_still(device, last.created_at)

    async def _last_adoption(self, job: AdoptionJob) -> Any:
        """The staging ledger's row of the last adoption this job sent, or None."""
        async with self._ledger_session() as ledger:
            found = await ledger.execute(
                select(
                    AdapterPendingChange.status,
                    AdapterPendingChange.controller_id,
                    AdapterPendingChange.created_at,
                )
                .where(
                    AdapterPendingChange.feature == "direct.ztp.adopt",
                    AdapterPendingChange.notes == self._job_note(job),  # has the job's id
                )
                .order_by(AdapterPendingChange.created_at.desc())
                .limit(1)
            )
            return found.first()

    async def _counts_still(self, device: Device, sent_at: datetime) -> bool:
        """Whether an adoption sent then is still what the device is adopted by: not after a
        day, nor when somebody forgot the device or had it adopted since.

        ``sent_at`` is a time of the database's clock and the others are of FreeSDN's, so it
        is moved by what the two differ. A fixed allowance would be wrong on one side: the
        device may have been forgotten a minute before the adoption was sent, or after."""
        async with self._ledger_session() as ledger:
            there = (await ledger.execute(select(func.clock_timestamp()))).scalar_one()
            now = datetime.now(UTC)  # after it: opening the connection is no clock difference
        sent_at += now - there
        if sent_at < now - _SENT_COUNTS_FOR:
            return False
        forgotten = (device.discovery_data or {}).get(FORGOTTEN_AT)
        since = [device.adopted_at, datetime.fromisoformat(forgotten) if forgotten else None]
        return not any(at is not None and at > sent_at for at in since)

    async def _start_again(
        self, device: Device, job: AdoptionJob, session: AsyncSession, *, by_hand: bool
    ) -> tuple[str | None, bool]:
        """Forget the steps of an accepted adoption when the controller says that it
        failed, or that the device waits for one: it was reset, or refused the login. The
        device is asked before anything is sent again. Online by now, or still restarting,
        it keeps them, and the run goes on at the check: a second adoption would interrupt
        the first.

        One that waits for its adoption may have been forgotten or reset on purpose, or be
        meant for another controller. Only a person (``by_hand``) has it adopted again: for
        the ten-minute pass there is an answer why the job ends. The other one is whether the
        adoption is to be sent again. Where the controller cannot tell whether the device
        waits, the pass goes on asking, and a person has it sent (E833)."""
        verified = await self._step_verify(device, job, session)
        if verified.get("waits_for_adoption") and not by_hand:
            why = f"{verified['error']}. It is not adopted again unless you retry this job"
            return why, False
        again = bool(verified.get("adoption_failed") or (by_hand and verified.get("may_wait")))
        if again:
            job.steps_completed = [s for s in job.steps_completed if s == "validate"]
        return None, again

    @staticmethod
    def _still_adopting(verified: dict[str, Any]) -> bool:
        """The device answers not (yet), and asking again can change that."""
        return not verified.get("success") and not verified.get("final")

    async def _wait_until_online(
        self, device: Device, job: AdoptionJob, session: AsyncSession
    ) -> dict[str, Any]:
        """Ask again until the device is online, for ``VERIFY_WAIT_SECONDS`` at most.

        A controller answers the adoption when it has taken it on; the device restarts
        and reports online later."""
        deadline = time.monotonic() + VERIFY_WAIT_SECONDS
        while True:
            await asyncio.sleep(VERIFY_EVERY_SECONDS)
            verified = await self._step_verify(device, job, session)
            if not self._still_adopting(verified) or time.monotonic() >= deadline:
                return verified

    # ---- Pipeline steps ----

    async def _step_validate(
        self,
        device: Device,
        job: AdoptionJob,
        session: AsyncSession,
    ) -> dict[str, Any]:
        """Validate device is reachable and controller is connected."""
        if not device.controller_id:
            return {"success": False, "error": "No controller assigned"}

        from app.models.core import Controller, ControllerStatus

        result = await session.execute(
            select(Controller).where(
                Controller.id == device.controller_id,
                Controller.deleted_at.is_(None),
            )
        )
        controller = result.scalar_one_or_none()
        if not controller:
            return {"success": False, "error": "Controller not found"}
        if controller.status == ControllerStatus.UNREACHABLE:
            return {"success": False, "error": "Controller is unreachable"}

        return {"success": True}

    async def _step_adopt(
        self,
        device: Device,
        job: AdoptionJob,
        session: AsyncSession,
    ) -> dict[str, Any]:
        """Call adapter.adopt_device() to claim the device."""
        try:
            adapter = await self._get_adapter(device, session, adopts=job)
        except AdoptionRefusedError as exc:
            return {"success": False, "error": reply_text(exc)}
        if not adapter:
            return {"success": False, "error": "Cannot create adapter"}

        mac = device.mac_address or ""
        forgotten_at = (device.discovery_data or {}).get(FORGOTTEN_AT)

        async def _adopt() -> Any:
            async with adapter:
                ended = await self._ended_meanwhile(device, forgotten_at)
                if ended is not None:
                    return AdapterResult.fail(ended, error_code=_ENDED)
                return await adapter.adopt_device(mac)

        try:
            # adopt_device returns an AdapterResult dataclass (NOT a dict).
            # The old `result.get(...)` raised AttributeError that the broad
            # except below swallowed, so adoption ALWAYS failed, even for
            # Omada, the only adapter that implements it.
            result = await self._device_write(
                device=device,
                organization_id=job.organization_id,
                feature="adopt",
                operation="create",
                payload={"device_id": str(device.id), "mac": mac},
                perform=_adopt,
                notes=self._job_note(job),
            )
            if _result_field(result, "success", False):
                return {"success": True}
            # A base / non-adopting adapter returns AdapterResult.fail(
            # error_code="NOT_SUPPORTED") — treat that as a no-op skip (the
            # device just isn't controller-adoptable), not a hard failure.
            if _result_field(result, "error_code") == "NOT_SUPPORTED":
                logger.info(
                    "Adapter %s does not support device adoption — skipping",
                    type(adapter).__name__,
                )
                return {
                    "success": True,
                    "skipped": "this device's adapter cannot adopt devices",
                }
            return {
                "success": False,
                "error": _result_field(result, "error") or "Adoption failed",
                **({"ended": True} if _result_field(result, "error_code") == _ENDED else {}),
            }
        except DeviceWriteBusyError as exc:
            # Asked now: a later run takes the device as it is then for the one it was given.
            ended = await self._ended_meanwhile(device, forgotten_at)
            if ended is not None:
                return {"success": False, "error": ended, "ended": True}
            return {"success": False, "busy": exc.reason}
        except HTTPException as exc:
            # Read-only mode, or the staging chokepoint refused the write.
            return {"success": False, "error": reply_text(str(exc.detail))}
        except Exception as exc:
            logger.exception("Adapter adopt_device failed for device %s", device.id)
            if leaves_outcome_unknown(exc):
                return {
                    "success": False,
                    "error": "The answer to the adoption was lost, so the controller may have "
                    "taken it: the next run of this job asks for the device first",
                }
            return {"success": False, "error": "Device adoption failed"}

    async def _ended_meanwhile(self, device: Device, forgotten_at: str | None) -> str | None:
        """Why the adoption is not sent after all: somebody adopted, forgot or deleted the
        device while the job waited for its controller's turn (E749).

        Locked: a page stores what it did right after it gave the turn back. In a session of
        its own, which ends here: the job's kept the row for as long as the controller took
        to answer (E834)."""
        async with self._ledger_session() as own:
            found = await own.execute(
                select(
                    Device.is_adopted,
                    Device.deleted_at,
                    Device.discovery_data[FORGOTTEN_AT].astext.label("forgotten_at"),
                )
                .where(Device.id == device.id)
                .with_for_update()
                .execution_options(include_deleted=True)
            )
            now = found.first()
        if now is None or now.deleted_at is not None:
            return DELETED_BEFORE
        if now.is_adopted:
            return ADOPTED_BY_HAND
        return FORGOTTEN if now.forgotten_at != forgotten_at else None

    async def _step_firmware_check(
        self,
        device: Device,
        job: AdoptionJob,
        session: AsyncSession,
    ) -> dict[str, Any]:
        """Check firmware and trigger upgrade via adapter if needed."""
        if not job.profile_id:
            return {"success": True}

        profile = await session.get(ProvisioningProfile, job.profile_id)
        if not profile:
            return {"success": True}
        if profile.deleted_at is not None:
            return {"success": False, "error": "Provisioning profile has been deleted"}

        if not (profile.auto_firmware_update and profile.target_firmware_version):
            return {"success": True}

        current = device.firmware_version or ""
        if current == profile.target_firmware_version:
            logger.info("Device %s firmware already at target %s", device.name, current)
            return {"success": True}

        logger.info(
            "Device %s needs firmware update: %s → %s",
            device.name,
            current,
            profile.target_firmware_version,
        )

        # Trigger firmware upgrade via adapter. A failure does not fail the
        # adoption, but it is reported as a skipped step, not a completed one.
        target = profile.target_firmware_version
        adapter = await self._get_adapter(device, session)
        if not adapter:
            logger.warning("Cannot create adapter for firmware upgrade — skipping")
            return {
                "success": True,
                "skipped": f"no adapter was available, so the upgrade to {target} was not started",
            }

        mac = device.mac_address or ""
        if job.retry_count or self._was_put_back:
            answer = await self._after_earlier_upgrade(adapter, device, job, target)
            if answer is not None:
                return answer

        async def _upgrade() -> Any:
            async with adapter:
                if type(adapter).upgrade_firmware is not BaseAdapter.upgrade_firmware:
                    # The adapter installs the version its controller offers and takes no
                    # other, so only the profile's version is started: the job said the
                    # target was being installed, whatever came (E420).
                    try:
                        info = await adapter.get_firmware_info(mac) or {}
                    except (NotImplementedError, DeviceWriteBusyError):
                        raise
                    except Exception as exc:
                        # Only a read: nothing was started, whatever became of its answer.
                        return AdapterResult.fail(
                            f"the controller did not say which version it offers: {reply_text(exc)}"
                        )
                    offered = info.get("latest_version")
                    if offered != target:
                        return AdapterResult.fail(
                            f"the controller offers {offered or 'no version'}",
                            error_code="VERSION_NOT_OFFERED",
                        )
                return await adapter.upgrade_firmware(mac)

        try:
            result = await self._device_write(
                device=device,
                organization_id=job.organization_id,
                feature="firmware_upgrade",
                operation="update",
                payload={
                    "device_id": str(device.id),
                    "mac": mac,
                    "from_version": current,
                    "target_version": target,
                },
                perform=_upgrade,
                notes=self._job_note(job),
            )
            if _result_field(result, "success", True) is False:
                # Non-blocking: log but don't fail adoption
                reason = _result_field(result, "error") or "the adapter refused it"
                logger.warning(
                    "Firmware upgrade request failed for %s: %s — adoption continues",
                    device.name,
                    reason,
                )
                return {
                    "success": True,
                    "skipped": f"the upgrade to {target} was not started: {reason}",
                }
            logger.info(
                "Firmware upgrade initiated for device %s (%s → %s)",
                device.name,
                current,
                target,
            )
        except DeviceWriteBusyError as exc:
            return {
                "success": True,
                "busy": exc.reason,
                "skipped": f"the upgrade to {target} was not started, as the controller was "
                f"busy for an hour: {exc.reason}",
            }
        except HTTPException as exc:
            return {
                "success": True,
                "skipped": f"the upgrade to {target} was not started: {exc.detail}",
            }
        except NotImplementedError:
            logger.info("Adapter does not support firmware upgrade — skipping")
            return {
                "success": True,
                "skipped": f"this device's adapter cannot upgrade firmware to {target}",
            }
        except Exception as exc:
            logger.warning(
                "Firmware upgrade dispatch failed for %s — adoption continues",
                device.name,
                exc_info=True,
            )
            if leaves_outcome_unknown(exc):
                return {
                    "success": True,
                    "skipped": f"the answer to the firmware upgrade to {target} was lost, so it "
                    "may have started: check the version the device has",
                }
            return {
                "success": True,
                "skipped": f"the request to upgrade firmware to {target} failed",
            }

        return {"success": True}

    async def _after_earlier_upgrade(
        self, adapter: Any, device: Device, job: AdoptionJob, target: str
    ) -> dict[str, Any] | None:
        """The firmware step's answer when an earlier run of this job asked for the upgrade
        and the device may have taken it; None when it is to be sent (E586).

        The device decides: one that still works on the upgrade, or cannot be read, is
        never sent a second one."""
        from app.services.adapter_staging import STATUS_RECONCILIATION_REQUIRED

        async with self._ledger_session() as ledger:
            asked = (
                await ledger.execute(
                    select(AdapterPendingChange.payload)
                    .where(
                        AdapterPendingChange.feature == "direct.ztp.firmware_upgrade",
                        AdapterPendingChange.notes == self._job_note(job),  # has the job's id
                        AdapterPendingChange.status.in_(
                            ("applied", "applying", STATUS_RECONCILIATION_REQUIRED)
                        ),
                    )
                    .order_by(AdapterPendingChange.created_at.desc())
                    .limit(1)
                )
            ).scalar_one_or_none()
        if asked is None:
            return None
        info: Any = None
        try:
            async with adapter:
                info = await adapter.get_device_info(device.mac_address or "")
        except Exception:
            logger.warning("Could not read the firmware of %s", device.name, exc_info=True)
        before = asked.get("from_version")
        now = getattr(info, "firmware_version", None)
        if now and (now == target or (before and now != before)):
            return {"success": True}
        idle = (
            normalize_device_status(getattr(info, "status", None)) is DeviceStatus.ONLINE
            and (getattr(info, "raw_data", None) or {}).get("status") not in _OMADA_BUSY
        )
        if idle and now and now == before:
            return None
        return {
            "success": True,
            "skipped": f"the upgrade to {target} was asked for before and may still run, so it "
            "was not sent again: check the version the device has",
        }

    async def _step_provision(
        self,
        device: Device,
        job: AdoptionJob,
        session: AsyncSession,
    ) -> dict[str, Any]:
        """Apply provisioning profile config."""
        if not job.profile_id:
            logger.info("No provisioning profile — skipping provision step")
            return {"success": True}

        profile = await session.get(ProvisioningProfile, job.profile_id)
        if not profile:
            return {"success": True}
        if profile.deleted_at is not None:
            return {"success": False, "error": "Provisioning profile has been deleted"}
        # The same configuration "apply profile" pushes: payload over template.
        config = await resolve_profile_config(session, profile, device)
        if not config:
            return {"success": True}

        adapter = await self._get_adapter(device, session)
        if not adapter:
            return {"success": False, "error": "Cannot create adapter"}

        async def _push() -> Any:
            async with adapter:
                return await adapter.push_full_config(device_id_for(adapter, device), config)

        try:
            result = await self._device_write(
                device=device,
                organization_id=job.organization_id,
                feature="provision",
                operation="update",
                payload={"profile_id": str(profile.id), "config": config},
                perform=_push,
                notes=self._job_note(job),
            )
            if _result_field(result, "success", False):
                device.status = DeviceStatus.PROVISIONING
                _set_lifecycle(session, device, job, LifecycleState.PROVISIONING)
                return {"success": True}
            # No adapter implements full-config push yet — base returns
            # AdapterResult.fail(error_code="NOT_SUPPORTED"). Skip honestly
            # rather than hard-failing every profile-bearing adoption.
            if _result_field(result, "error_code") == "NOT_SUPPORTED":
                logger.info(
                    "Adapter %s does not support full-config push — skipping provision",
                    type(adapter).__name__,
                )
                return {
                    "success": True,
                    "skipped": "this device's adapter cannot push a full configuration, "
                    "so the provisioning profile was not applied",
                }
            return {
                "success": False,
                "error": _result_field(result, "error") or "Config push failed",
            }
        except DeviceWriteBusyError as exc:
            return {"success": False, "busy": exc.reason}
        except HTTPException as exc:
            return {"success": False, "error": reply_text(str(exc.detail))}
        except Exception:
            logger.exception("Provisioning failed for device %s", device.id)
            return {"success": False, "error": "Provisioning failed"}

    async def _step_verify(
        self,
        device: Device,
        job: AdoptionJob,
        session: AsyncSession,
    ) -> dict[str, Any]:
        """Verify the device actually came online after adoption.

        Honesty fix: this used to return success on EVERY branch (no adapter, no
        status data, exception), so a device that never came online was still
        marked adopted/ONLINE. Now it only succeeds when the device confirms
        online. A device that is not online yet is asked again (``execute``); an answer
        marked ``final`` is not.
        """
        adapter = await self._get_adapter(device, session)
        if not adapter:
            return {
                "success": False,
                "error": "Cannot verify: no adapter for device's controller",
                "final": True,
            }

        try:
            async with adapter:
                mac = device.mac_address or ""
                status = await adapter.get_device_status(mac)
                if _is_online(status):
                    return {"success": True}
                # Asked again all the same: right after an adoption was sent, or sent once
                # more, these are still the answers from before it.
                if isinstance(status, dict) and status.get("waits_for_adoption"):
                    return {
                        "success": False,
                        "error": "The controller lists the device as waiting for its adoption: "
                        "it was forgotten or reset, or the adoption did not reach it",
                        "adoption_failed": True,
                        "waits_for_adoption": True,
                    }
                if isinstance(status, dict) and status.get("status") == "adoption_failed":
                    return {
                        "success": False,
                        "error": "The controller reports that the adoption failed: it may not "
                        "know the device's login, or the device was reset",
                        "adoption_failed": True,
                    }
                return {
                    "success": False,
                    "error": "Device not yet reporting online",
                    "may_wait": isinstance(status, dict) and status.get("may_wait_for_adoption"),
                }
        except Exception:
            logger.warning(
                "Verification failed for device %s — will retry",
                getattr(device, "name", None),
                exc_info=True,
            )
            return {"success": False, "error": "Verification failed"}

    # ---- Helpers ----

    @staticmethod
    async def _site_said(device: Device, job: AdoptionJob, session: AsyncSession) -> UUID | None:
        """The site that was said for an adoption: the one a person saw the device in, the
        one its rule or pre-registration put it in, or the one its rule is for. None: the
        device is where the discovery put it, and nobody chose that (E671)."""
        data = device.discovery_data or {}
        if job.triggered_by in (AdoptionTrigger.MANUAL, AdoptionTrigger.API):
            into = data.get(ADOPTS_INTO)
            if into and into["job"] == str(job.id) and into["site"] != str(device.site_id):
                # The controller lists it elsewhere now, and a retry followed it (E719).
                raise AdoptionRefusedError(
                    "The device is in another site now than when this adoption was started; "
                    "nothing was sent. If it belongs there, adopt it from its page"
                )
            return device.site_id
        asked: AutoAdoptionRule | MACPreRegistration | None = None
        if job.rule_id:
            asked = await session.get(AutoAdoptionRule, job.rule_id)
        elif job.triggered_by == AdoptionTrigger.MAC_PREREGISTER:
            asked = await session.scalar(
                select(MACPreRegistration)
                .where(MACPreRegistration.adopted_device_id == device.id)
                .order_by(MACPreRegistration.adopted_at.desc())
                .limit(1)
            )
        target = asked.target_site_id if asked else None
        if target and target != device.site_id and not await _is_in_use(session, target):
            # It was adopted into the site it was found in (E721).
            raise AdoptionRefusedError(
                "The site that this device is to be adopted into was deleted or is inactive; "
                "nothing was sent. Give the auto-adoption rule another site and retry the job, "
                "or adopt the device by hand from its page"
            )
        if target and not data.get(SITE_ASSIGNED):
            # The rule got it since the job was made, as the refusal asks for.
            await _assign_site(session, device, target)
            await session.commit()
        if target and target != device.site_id:
            # The rule was changed since the job was made, or the device was moved (E751).
            raise AdoptionRefusedError(
                "The device is in another site now than the one it is to be adopted into; "
                "nothing was sent. If it belongs there, adopt it from its page"
            )
        if (device.discovery_data or {}).get(SITE_ASSIGNED):
            return device.site_id
        return getattr(asked, "match_site_id", None)

    async def _get_adapter(
        self, device: Device, session: AsyncSession, *, adopts: AdoptionJob | None = None
    ) -> Any | None:
        """Create adapter instance for device's controller. ``adopts``: the job that adopts
        the device with it, into the controller's own site that was said for it."""
        if not device.controller_id:
            return None

        # Use cached controller from execute() if available
        ctrl = getattr(self, "_cached_controller", None)
        if ctrl is None or ctrl.id != device.controller_id:
            from app.models.core import Controller

            result = await session.execute(
                select(Controller).where(
                    Controller.id == device.controller_id,
                    Controller.deleted_at.is_(None),
                )
            )
            ctrl = result.scalar_one_or_none()
        if not ctrl:
            return None

        adapter = build_adapter_for_controller(ctrl, device)
        if adopts is not None:
            choose_site_to_adopt(
                adapter, ctrl, device, await self._site_said(device, adopts, session)
            )
        return adapter

    async def _fail_job(
        self,
        job: AdoptionJob,
        error: str,
        session: AsyncSession,
        device: Device | None = None,
    ) -> dict[str, Any]:
        """Mark job as failed and update device state. Committed: the steps before it are,
        and the verdict belongs to them."""
        job.status = AdoptionJobStatus.FAILED
        job.error_message = error
        job.completed_at = datetime.now(UTC)

        marked = device is not None and await mark_adoption_failed(session, device, job, error)

        await session.commit()

        if marked:
            await self._publish_event(
                "adoption.failed",
                device,
                job,
                data={"error": error, "step": job.current_step},
            )

        return {"success": False, "error": error, "step": job.current_step}

    async def _publish_event(
        self,
        event_name: str,
        device: Device,
        job: AdoptionJob,
        data: dict[str, Any] | None = None,
    ) -> None:
        """Publish adoption event via the event bus (org-scoped delivery).

        The previous implementation imported a ``connection_manager`` symbol
        from :mod:`app.services.websocket` that never existed — the module
        exposed ``websocket_manager`` instead, and that singleton has since
        been removed because its ``broadcast()`` helper
        did not filter by organization. This code path was therefore dead
        (every call fell into the ``except`` branch).

        It is now wired to the central event bus, which means the org-scoped
        WebSocket manager in :mod:`app.api.v1.endpoints.websocket` will
        forward the event only to clients belonging to ``job.organization_id``.
        """
        try:
            from app.core.events import (
                Event,
                EventCategory,
                EventPriority,
                get_event_bus,
            )

            payload: dict[str, Any] = {
                "organization_id": str(job.organization_id),
                "device_id": str(device.id),
                "device_name": device.name,
                "job_id": str(job.id),
                "status": job.status,
                "current_step": job.current_step,
                **(data or {}),
            }

            # Every caller already passes "adoption.<x>"; prefixing again published
            # "adoption.adoption.completed", which matched nothing the
            # integrations catalogue advertises.
            event = Event(
                event_type=event_name,
                payload=payload,
                category=EventCategory.SYSTEM,
                priority=EventPriority.NORMAL,
                source="ztp",
                # Webhooks, automation and the live updates read the owner here,
                # never in the payload (E122).
                organization_id=str(job.organization_id),
            )
            await get_event_bus().publish(event)
        except Exception:
            logger.debug("Failed to publish adoption event", exc_info=True)


# =========================================================================
# Provisioning Profile Service
# =========================================================================


class ProvisioningProfileService:
    """Service for managing provisioning profiles."""

    def __init__(self, db: AsyncSession):
        self.db = db

    async def apply_profile(
        self,
        device: Device,
        profile: ProvisioningProfile,
        *,
        force: bool = False,
        actor_id: UUID | None = None,
    ) -> dict[str, Any]:
        """
        Apply a provisioning profile to an existing device.

        1. Resolve the configuration (profile payload over its linked template)
        2. Push it through the staging chokepoint: refused while read-only mode
           is on and without ``force``; recorded in the staging ledger
        3. Report what the device's adapter actually did
        """
        config = await resolve_profile_config(self.db, profile, device)
        if not config:
            return {"success": False, "error": "Profile has no configuration to apply"}

        orchestrator = AdoptionOrchestrator(
            ledger_session_factory=lambda: contextlib.nullcontext(self.db)
        )
        adapter = await orchestrator._get_adapter(device, self.db)
        if not adapter:
            return {"success": False, "error": "Cannot create adapter for device"}

        async def _push() -> Any:
            async with adapter:
                return await adapter.push_full_config(device_id_for(adapter, device), config)

        try:
            result = await orchestrator._device_write(
                device=device,
                organization_id=profile.organization_id,
                feature="profile_apply",
                operation="update",
                payload={"profile_id": str(profile.id), "config": config},
                perform=_push,
                notes=f"provisioning profile {profile.id} applied",
                actor_id=actor_id,
                force=force,
            )
        except HTTPException:
            raise
        except Exception:
            logger.exception("Failed to apply profile to device %s", device.id)
            return {"success": False, "error": "Failed to push configuration to device"}
        if _result_field(result, "success", False):
            return {"success": True, "config_pushed": True}
        # It used to answer "config_pushed: true" whatever the adapter said, and
        # no adapter implements a full-configuration push yet.
        if _result_field(result, "error_code") == "NOT_SUPPORTED":
            return {
                "success": False,
                "error": "this device's adapter cannot push a full configuration; "
                "nothing was changed on the device",
            }
        return {
            "success": False,
            "error": _result_field(result, "error") or "The device refused the configuration",
        }

    @staticmethod
    def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
        """Deep merge two dicts, override values take precedence."""
        return _deep_merge(base, override)
