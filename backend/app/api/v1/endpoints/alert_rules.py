# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Alert Rules Engine API Endpoints
================================================

CRUD for alert rules and alerts,
plus evaluation trigger and lifecycle management.
"""

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import get_db
from app.core.dependencies import CurrentUser, require_permissions
from app.core.query import MAX_PAGE
from app.core.site_access import assert_can_access_site
from app.core.url_secrets import reply_text
from app.models.core import Site
from app.models.devices import Device
from app.models.enterprise import DeviceGroup
from app.schemas.alert_rules import (
    DURATION_THRESHOLD_ONLY,
    HIDDEN_SETTING_UNKNOWN,
    METRIC_REQUIRED,
    METRIC_RULE_TYPES,
    PATTERN_NULLABLE_KEPT,
    RULE_BEING_CHECKED,
    RULE_CHANGED,
    TARGETED_SCOPES,
    TARGETS_REQUIRED,
    THRESHOLD_UNREADABLE,
    AlertAcknowledge,
    AlertListResponse,
    AlertResolve,
    AlertResponse,
    AlertRuleCreate,
    AlertRuleEvaluateRequest,
    AlertRuleListResponse,
    AlertRuleResponse,
    AlertRuleStatsResponse,
    AlertRuleUpdate,
    AlertSuppress,
    named_metric,
    named_targets,
    shown_scope_ids,
    threshold_reads,
    unreadable_number,
)
from app.services.alert_rules import (
    AUTO_RESOLVE_MIN_CHECKS,
    AlertRuleService,
    RuleBeingChecked,
    effective_auto_resolve_seconds,
    never_counted,
    read_by_a_browser,
)

router = APIRouter()


async def _verify_scope_ids(
    db: AsyncSession,
    scope: str | None,
    scope_ids: list[UUID] | None,
    org_id: UUID,
    user: CurrentUser | None = None,
) -> None:
    """Reject scope_ids that don't belong to the caller's org OR site grant.

    Previously rules could target ``scope=site, scope_ids=[<foreign>]``
    or ``scope=device, scope_ids=[<foreign>]`` and silently land in DB
    — site-scoped rules were also cosmetic (never used by the evaluator)
    so the issue would only surface once that gap is closed.

    Beyond org ownership, a site-limited operator must also hold a grant
    for every referenced site: without this a user granted only
    Site A could pin a rule to a sibling Site B in the same org and have
    the evaluator fire/notify against it. ``assert_can_access_site`` is a
    no-op for super_admin / org_admin / grant-less users.

    a site-limited operator must NOT author an organization-wide
    rule (``scope="organization"`` / empty scope_ids): an org-scoped rule
    is evaluated org-wide and would fire alerts + dispatch notifications
    against sibling sites the caller holds no grant for, escaping the
    per-user site boundary entirely. Confine site-limited callers to
    site/device/device_group rules anchored in their granted sites.
    """
    if not scope_ids or scope == "organization" or scope is None:
        # an org-wide rule (no site anchor) escapes the site grant.
        # A site-limited caller may not create/keep one; admins / grant-less
        # callers are unaffected (``is_site_limited`` is False for them).
        if user is not None and getattr(user, "is_site_limited", False):
            raise HTTPException(
                status_code=404,
                detail="Site(s) not found",
            )
        return
    if scope == "site":
        model, label = Site, "Site"
        owner_col = Site.organization_id
        soft = Site.deleted_at.is_(None)
    elif scope == "device_group":
        # A device group lives within a single site (``DeviceGroup.site_id``).
        # Verify org ownership AND — for a site-limited caller — that each
        # group's owning site is granted. Without this a Site-A
        # operator could pin a rule to a device group in sibling Site B.
        result = await db.execute(
            select(DeviceGroup.id, DeviceGroup.site_id).where(
                DeviceGroup.id.in_(scope_ids),
                DeviceGroup.organization_id == org_id,
            )
        )
        rows = result.all()
        owned = {row[0] for row in rows}
        missing = [str(x) for x in scope_ids if x not in owned]
        if missing:
            raise HTTPException(
                status_code=404,
                detail=f"Device group(s) not found: {', '.join(missing[:5])}",
            )
        if user is not None:
            for _grp_id, grp_site_id in rows:
                assert_can_access_site(user, grp_site_id, detail="Device group(s) not found")
        return
    elif scope == "device":
        model, label = Device, "Device"
        # Device has no direct org column on every install — join to
        # Site for ownership. Pull each device's site_id so the per-user
        # grant can be checked against the device's owning site.
        result = await db.execute(
            select(Device.id, Device.site_id)
            .join(Site, Device.site_id == Site.id)
            .where(
                Device.id.in_(scope_ids),
                Site.organization_id == org_id,
                Device.deleted_at.is_(None),
            )
        )
        rows = result.all()
        owned = {row[0] for row in rows}
        missing = [str(x) for x in scope_ids if x not in owned]
        if missing:
            raise HTTPException(
                status_code=404,
                detail=f"Device(s) not found: {', '.join(missing[:5])}",
            )
        if user is not None:
            for _dev_id, dev_site_id in rows:
                assert_can_access_site(user, dev_site_id, detail="Device(s) not found")
        return
    else:
        return
    stmt = select(model.id).where(model.id.in_(scope_ids), owner_col == org_id)
    if soft is not None:
        stmt = stmt.where(soft)
    result = await db.execute(stmt)
    owned = {row[0] for row in result.all()}
    missing = [str(x) for x in scope_ids if x not in owned]
    if missing:
        raise HTTPException(
            status_code=404,
            detail=f"{label}(s) not found: {', '.join(missing[:5])}",
        )
    # Per-user site grant: for site-scoped rules each referenced site must
    # be one the caller can access (no-op for non-site-limited callers).
    if user is not None and scope == "site":
        for sid in scope_ids:
            assert_can_access_site(user, sid, detail=f"{label}(s) not found")


async def _assert_rule_site_grant(db: AsyncSession, rule: Any, user: CurrentUser) -> None:
    """Enforce the per-user site grant on an already-org-verified rule.

    A site-scoped rule (``scope == "site"``) is bound to its ``scope_ids``
    sites; a device-scoped rule to its devices' owning sites; a
    device_group-scoped rule to its groups' owning sites. A site-limited
    operator must hold a grant for every referenced site, else the rule is
    404 to them (sibling-site rule read/mutate/delete leak).

    an organization-scoped rule (or a rule with no ``scope_ids``) has
    no site anchor and is evaluated org-wide; it is 404 to a site-limited
    caller (matching ``list_rules`` which already hides such rows from them),
    so they can neither read nor mutate/delete a rule that fires against
    sibling sites. No-op for super_admin / org_admin / grant-less callers.
    """
    if not getattr(user, "is_site_limited", False):
        return
    scope = getattr(rule, "scope", None)
    scope_ids = getattr(rule, "scope_ids", None) or []
    if scope == "organization" or not scope_ids:
        # Org-wide / unanchored rule → not reachable by a site-limited caller.
        raise HTTPException(status_code=404, detail="Alert rule not found")
    # Each entry read as the list filters and the worker read it (named_targets).
    named = named_targets(scope_ids)
    if not named:
        # Entries that name nothing: unanchored too, as the lists, the stats and a
        # manual run take it.
        raise HTTPException(status_code=404, detail="Alert rule not found")
    if scope == "site":
        for site_uuid in named:
            assert_can_access_site(user, site_uuid, detail="Alert rule not found")
    elif scope == "device_group":
        grp_ids: list[UUID] = named
        if grp_ids:
            result = await db.execute(
                select(DeviceGroup.site_id).where(DeviceGroup.id.in_(grp_ids))
            )
            for (grp_site_id,) in result.all():
                assert_can_access_site(user, grp_site_id, detail="Alert rule not found")
    elif scope == "device":
        dev_ids: list[UUID] = named
        if dev_ids:
            result = await db.execute(select(Device.site_id).where(Device.id.in_(dev_ids)))
            for (dev_site_id,) in result.all():
                assert_can_access_site(user, dev_site_id, detail="Alert rule not found")


# ==========================================================================
# Stats
# ==========================================================================


@router.get("/stats", response_model=AlertRuleStatsResponse)
async def get_alert_stats(
    site_id: UUID | None = Query(None),
    db: AsyncSession = Depends(get_db),
    user: CurrentUser = Depends(require_permissions("alert:read")),
) -> Any:
    """Get alert rules and alerts statistics."""
    service = AlertRuleService(db)
    stats = await service.get_stats(user.organization_id, site_id=site_id, current_user=user)
    return stats


# ==========================================================================
# Alert Rules CRUD
# ==========================================================================


async def _shown(db: AsyncSession, rules: list[Any]) -> list[Any]:
    """``rules``, each told why the worker leaves it alone (G05-4): the reply reads
    ``paused_reason``, ``paused_reason_code`` and ``paused_site_name`` from the rule as
    it reads its columns. Attributes of the answer only, never stored."""
    from app.services.alert_rules import paused_reasons

    paused = await paused_reasons(db, rules)
    for rule in rules:
        why = paused.get(rule.id)
        rule.paused_reason = why.text if why else None
        rule.paused_reason_code = why.code if why else None
        rule.paused_site_name = why.site_name if why else None
    return rules


@router.get("/rules", response_model=AlertRuleListResponse)
async def list_alert_rules(
    rule_status: str | None = Query(None, alias="status"),
    rule_type: str | None = Query(None, alias="type"),
    site_id: UUID | None = Query(None),
    db: AsyncSession = Depends(get_db),
    user: CurrentUser = Depends(require_permissions("alert:read")),
) -> Any:
    """List all alert rules for the organization."""
    service = AlertRuleService(db)
    rules, total = await service.list_rules(
        user.organization_id,
        status=rule_status,
        rule_type=rule_type,
        site_id=site_id,
        current_user=user,
    )
    return AlertRuleListResponse(rules=await _shown(db, list(rules)), total=total)


@router.post(
    "/rules",
    response_model=AlertRuleResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_alert_rule(
    body: AlertRuleCreate,
    db: AsyncSession = Depends(get_db),
    user: CurrentUser = Depends(require_permissions("alert:create")),
) -> Any:
    """Create a new alert rule."""
    from app.core.channel_secrets import (
        SEALED_TEXT_REFUSED,
        holds_mask,
        holds_sealed_text,
        seal_channels,
    )

    if holds_sealed_text(body.notification_channels):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=SEALED_TEXT_REFUSED
        )
    if holds_mask(body.notification_channels):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=HIDDEN_SETTING_UNKNOWN
        )
    await _verify_scope_ids(db, body.scope, body.scope_ids, user.organization_id, user)
    service = AlertRuleService(db)
    data = body.model_dump(exclude_unset=True)
    if "notification_channels" in data:
        # Stored sealed: a database dump or backup does not carry them (R20).
        data["notification_channels"] = seal_channels(data["notification_channels"])
    # ``scope_ids`` are typed UUID; JSONB column expects strings.
    if "scope_ids" in data and data["scope_ids"] is not None:
        data["scope_ids"] = [str(x) for x in data["scope_ids"]]
    rule = await service.create_rule(user.organization_id, data, created_by=user.id)
    await db.commit()
    await _shown(db, [rule])
    return rule


@router.get("/rules/{rule_id}", response_model=AlertRuleResponse)
async def get_alert_rule(
    rule_id: UUID,
    db: AsyncSession = Depends(get_db),
    user: CurrentUser = Depends(require_permissions("alert:read")),
) -> Any:
    """Get a single alert rule by ID."""
    service = AlertRuleService(db)
    rule = await service.get_rule(rule_id)
    if not rule or rule.organization_id != user.organization_id:
        raise HTTPException(status_code=404, detail="Alert rule not found")
    await _assert_rule_site_grant(db, rule, user)
    await _shown(db, [rule])
    return rule


@router.patch("/rules/{rule_id}", response_model=AlertRuleResponse)
async def update_alert_rule(
    rule_id: UUID,
    body: AlertRuleUpdate,
    db: AsyncSession = Depends(get_db),
    user: CurrentUser = Depends(require_permissions("alert:update")),
) -> Any:
    """Update an alert rule."""
    service = AlertRuleService(db)
    # The rule must already be one the caller can reach: a site-limited
    # user may not mutate a rule pinned to a sibling site they can't access.
    rule = await _held_rule(service, db, rule_id, user)
    # validate the POST-PATCH EFFECTIVE scope, not just the
    # incoming fields. ``exclude_unset`` distinguishes "field omitted"
    # (keep stored value) from "field explicitly set to null" (clear it),
    # so the effective scope/scope_ids must be reconstructed from the
    # merge of body-over-rule before verification.
    #
    # Without this a site-limited caller who owns a rule anchored to a
    # granted Site A could PATCH {"scope": "organization"} with NO
    # scope_ids — ``body.scope_ids is None`` skipped the old guard, the
    # rule became org-scoped, and the evaluator (``_scope_conditions``,
    # which adds a site predicate ONLY for scope=="site") then fired /
    # notified org-wide across sibling sites. Clearing scope_ids (PATCH
    # {"scope_ids": null}) or pivoting to a sibling site is the same
    # widening class. Re-running ``_verify_scope_ids`` on the effective
    # state fails such a mutation closed (rejects org/unanchored
    # scope for a site-limited caller; admins are unaffected).
    update_fields = body.model_dump(exclude_unset=True)
    expected = update_fields.pop("expected", None)
    differ = [k for k, v in (expected or {}).items() if not _same(_stored(rule, k), v)]
    if any(not unreadable_number(_stored(rule, k)) for k in differ):
        # Another operator saved a change to a field this edit changes since its
        # editor opened (a whole conditions or channels object would undo theirs).
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=RULE_CHANGED)
    # Stored before the API refused them, a whole number no browser reads exactly is
    # neither told from another it reads the same (whether it changed is unknown) nor
    # sent back as stored: the float a browser sends for it is stored as another number.
    # An edit of its field that sends a float past
    # 2**53, as a browser does, is refused; the API takes exact integers.
    legacy = differ + [k for k, v in update_fields.items() if _float_past_exact(v)]
    legacy = [k for k in legacy if unreadable_number(_stored(rule, k))]
    if legacy:
        where = f"{legacy[0]}.{unreadable_number(_stored(rule, legacy[0]))}"
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                f"This rule's {where} is a whole number past 2^53 that a browser cannot "
                "show exactly, so this edit cannot be checked against it. Replace that "
                "number through the API, sending the stored value in expected."
            ),
        )
    # A null pattern count or window is refused unless the stored rule holds that very
    # null: such a rule (stored before the API checked them) is not counted, and an
    # edit of anything else in it (its event type) answered 422 (gate 05).
    new_conditions = update_fields.get("conditions")
    if isinstance(new_conditions, dict):
        old_conditions = rule.conditions if isinstance(rule.conditions, dict) else {}
        for key, problem in PATTERN_NULLABLE_KEPT.items():
            if (
                key in new_conditions
                and new_conditions[key] is None
                and not (key in old_conditions and old_conditions[key] is None)
            ):
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=problem
                )
    scope_touched = "scope" in update_fields or "scope_ids" in update_fields
    if scope_touched or getattr(user, "is_site_limited", False):
        effective_scope = body.scope if "scope" in update_fields else rule.scope
        if "scope_ids" in update_fields:
            effective_scope_ids = body.scope_ids
        else:
            # Stored scope_ids are JSONB strings; coerce to UUID for the
            # ownership / grant lookups (drop anything unparseable).
            effective_scope_ids = named_targets(rule.scope_ids)
        await _verify_scope_ids(
            db, effective_scope, effective_scope_ids, user.organization_id, user
        )
        # A targeted scope naming nothing watches nothing (it evaluated organization-
        # wide); after the grant check, which refuses it to a site-limited caller.
        if scope_touched and effective_scope in TARGETED_SCOPES and not effective_scope_ids:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=TARGETS_REQUIRED
            )
    # A site, device or group rule stored naming nothing (saved before targets were
    # required) watches nothing: turned on, it looked active and never fired. Turning
    # it on is refused until it names what it watches; any other edit of it is not, so
    # it can still be renamed or given its targets (gate 05).
    if (
        update_fields.get("status") == "active"
        and str(rule.status) != "active"
        and update_fields.get("scope", rule.scope) in TARGETED_SCOPES
        and not (
            update_fields["scope_ids"]
            if "scope_ids" in update_fields
            else named_targets(rule.scope_ids)
        )
    ):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=TARGETS_REQUIRED
        )
    # A pattern rule over events nobody records never fires (E548): refused when the edit
    # makes it one, names such an event or turns it on. Any other edit of one stored
    # before is not, so it can still be renamed or turned off.
    why = None
    if update_fields.get("rule_type", rule.rule_type) == "pattern":
        why = never_counted(update_fields.get("conditions", rule.conditions))
    if why is not None and (
        str(rule.rule_type) != "pattern"
        or why != never_counted(rule.conditions)
        or (update_fields.get("status") == "active" and str(rule.status) != "active")
    ):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"This rule would do nothing: {why}",
        )
    # A rule of a metric stored without one is not checked, and can still be renamed.
    # A save of its conditions or its type, or one that turns it on, has to name one.
    # The same with a comparison the worker cannot make.
    if (
        "conditions" in update_fields
        or "rule_type" in update_fields
        or (update_fields.get("status") == "active" and str(rule.status) != "active")
    ):
        kind = update_fields.get("rule_type", rule.rule_type)
        conditions = update_fields.get("conditions", rule.conditions)
        refused = None
        if kind in METRIC_RULE_TYPES and named_metric(conditions) is None:
            refused = METRIC_REQUIRED
        elif kind == "threshold" and not threshold_reads(conditions):
            refused = THRESHOLD_UNREADABLE
        if refused is not None:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=refused)
    data = body.model_dump(exclude_unset=True)
    data.pop("expected", None)
    if "scope_ids" in data and data["scope_ids"] is not None:
        data["scope_ids"] = [str(x) for x in data["scope_ids"]]
    if data.get("notification_channels") is not None:
        # A setting the reply hid comes back as its mask: the stored value is kept (S9).
        from app.core.channel_secrets import (
            CHANNELS_TOO_LARGE,
            HIDDEN_SETTING_MOVED,
            SEALED_TEXT_REFUSED,
            ChannelsTooLarge,
            MaskMoved,
            MaskStale,
            MaskWithoutValue,
            SealedText,
            channels_to_store,
            open_channels,
            seal_channels,
        )

        try:
            # Compared and restored as written: the masks are those of the open values.
            data["notification_channels"] = channels_to_store(
                data["notification_channels"],
                open_channels(rule.notification_channels or {}),
                context=str(rule.id),
            )
        except MaskWithoutValue:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=HIDDEN_SETTING_UNKNOWN
            ) from None
        except MaskMoved:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=HIDDEN_SETTING_MOVED
            ) from None
        except MaskStale:
            # A hidden value changed since this editor opened it.
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=RULE_CHANGED) from None
        except ChannelsTooLarge:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=CHANNELS_TOO_LARGE
            ) from None
        except SealedText:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=SEALED_TEXT_REFUSED
            ) from None
        # Stored sealed: a database dump or backup does not carry them (R20).
        data["notification_channels"] = seal_channels(data["notification_channels"])
    # A held duration is a threshold rule's. Asked for on another type: refused. A
    # rule changed to another type has its duration cleared, since it no longer
    # applies; any other edit leaves the stored value as it is (a rename changed it).
    if (data.get("rule_type") or rule.rule_type) != "threshold":
        if data.get("for_duration_seconds"):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=DURATION_THRESHOLD_ONLY,
            )
        if data.get("rule_type", rule.rule_type) != rule.rule_type and rule.for_duration_seconds:
            # Cleared by the type change: an editor that compares must have opened this
            # duration. One opened at 0 cleared a duration saved meanwhile, without a
            # 409.
            if expected is not None and not _same(
                rule.for_duration_seconds, expected.get("for_duration_seconds")
            ):
                raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=RULE_CHANGED)
            data["for_duration_seconds"] = 0
    if "auto_resolve_after_seconds" in data:
        try:
            data["auto_resolve_after_seconds"] = _timeout_to_store(rule, data)
        except ValueError as refused:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=reply_text(refused)
            ) from None
    updated = await service.update_rule(rule_id, data, updated_by=user.id)
    await db.commit()
    # Saved by this caller, who may edit it: a paused rule runs again (G05-4).
    await _shown(db, [updated])
    return updated


async def _held_rule(service: AlertRuleService, db: AsyncSession, rule_id: UUID, user: Any) -> Any:
    """The rule, held until this request commits, once the caller may reach it: checked
    before it is held (a caller who may not reach it holds nothing, and cannot keep a
    sibling site's rule from its checks) and again
    once held (an edit committed meanwhile may have moved it). Held,
    an edit compared with what its editor opened is not raced by another, nor by a
    check of the rule."""
    rule = await service.get_rule(rule_id)
    if not rule or rule.organization_id != user.organization_id:
        raise HTTPException(status_code=404, detail="Alert rule not found")
    await _assert_rule_site_grant(db, rule, user)
    try:
        rule = await service.get_rule(rule_id, for_update=True)
    except RuleBeingChecked:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=RULE_BEING_CHECKED)
    if not rule or rule.organization_id != user.organization_id:
        raise HTTPException(status_code=404, detail="Alert rule not found")
    await _assert_rule_site_grant(db, rule, user)
    return rule


#: Why an edit's auto-resolve timeout is refused while Auto-resolve stays off.
AUTO_RESOLVE_TIMEOUT_OFF = (
    "An auto-resolve timeout applies only while Auto-resolve is on: turn it on in the "
    "same edit to set one. Nothing was changed."
)


def _timeout_to_store(rule: Any, data: dict[str, Any]) -> int | None:
    """The auto-resolve timeout an edit stores: the one in effect after the edit.

    An edit's ``expected`` timeout is compared with the one the reply shows, the one in
    effect, so stored timeouts the reply showed alike (any timeout while Auto-resolve
    is off; own timeouts shorter than two checks) were not told apart, and a second
    editor's timeout silently replaced the first's (12-17 evening logic review,
    Medium). Stored as it takes effect, a timeout one editor saves is the one the next
    is shown. A timeout while Auto-resolve stays off is refused (ValueError): no reply
    would show it. None and 0 (the default) are stored as sent.
    """
    value = data["auto_resolve_after_seconds"]
    if not value:
        return value  # type: ignore[no-any-return]
    if not data.get("auto_resolve", rule.auto_resolve):
        raise ValueError(AUTO_RESOLVE_TIMEOUT_OFF)
    interval = int(data.get("check_interval_seconds") or rule.check_interval_seconds or 300)
    return max(int(value), AUTO_RESOLVE_MIN_CHECKS * interval)


def _float_past_exact(value: Any) -> bool:
    """Whether ``value`` holds a float past 2**53 (a browser's reading of a whole
    number it may not read exactly)."""
    if isinstance(value, float):
        return abs(value) > 2**53
    if isinstance(value, dict):
        return any(_float_past_exact(item) for item in value.values())
    if isinstance(value, list):
        return any(_float_past_exact(item) for item in value)
    return False


def _stored(rule: Any, field: str) -> Any:
    """A rule's stored ``field`` as an editor reads it in the reply."""
    if field == "auto_resolve_after_seconds_own":
        # The own timeout as stored, null for the default: the one in effect does not
        # tell them apart, and a stale edit wrote over a cleared timeout (12-18 review).
        return rule.auto_resolve_after_seconds
    if field == "auto_resolve_after_seconds":
        # The reply shows the timeout in effect (the default when the rule has none of
        # its own, at least two checks), and an editor sends that back: compared with
        # the stored one, an edit answered 409 though nothing had changed (gate 05).
        return effective_auto_resolve_seconds(rule)
    value = getattr(rule, field, None)
    if field == "scope_ids" and value is not None:
        return shown_scope_ids(value)
    if field == "notification_channels" and value is not None:
        from app.core.channel_secrets import mask_channels, open_channels
        from app.services.notification_helpers import editor_recipient_keys

        return mask_channels(editor_recipient_keys(open_channels(value)), context=str(rule.id))
    return value


def _same(stored: Any, opened: Any) -> bool:
    """Whether a stored value is still the one an editor opened (JSON values: a number
    read back as 90.0 is the stored 90). Numbers are compared exactly: as floats, an
    integer past 2**53 that a browser read rounded was taken as the stored one, and the
    edit wrote the rounded value over it."""
    if isinstance(stored, dict) and isinstance(opened, dict):
        return stored.keys() == opened.keys() and all(_same(stored[k], opened[k]) for k in stored)
    if isinstance(stored, list) and isinstance(opened, list):
        return len(stored) == len(opened) and all(
            _same(a, b) for a, b in zip(stored, opened, strict=True)
        )
    if read_by_a_browser(stored, opened):
        # The float a browser reads for an integer past 2**53: an editor that opened
        # 10**30 sends back 1e30, and an interval edit answered 409 though nothing had
        # changed. What it sends back unchanged is kept as
        # stored (``update_rule``'s ``opened``), never written over it.
        return True
    numbers = (int, float)
    if (
        isinstance(stored, numbers)
        and isinstance(opened, numbers)
        and not isinstance(stored, bool)
        and not isinstance(opened, bool)
    ):
        return bool(stored == opened)
    return bool(stored == opened) and type(stored) is type(opened)


@router.delete("/rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_alert_rule(
    rule_id: UUID,
    db: AsyncSession = Depends(get_db),
    user: CurrentUser = Depends(require_permissions("alert:delete")),
) -> None:
    """Delete an alert rule. Its open alerts are resolved with it."""
    service = AlertRuleService(db)
    # Checked before it is held and again once held (``_held_rule``).
    await _held_rule(service, db, rule_id, user)
    await service.delete_rule(rule_id, user.id)
    await db.commit()


# ==========================================================================
# Alerts CRUD & Lifecycle
# ==========================================================================


@router.get("/alerts", response_model=AlertListResponse)
async def list_alerts(
    alert_status: str | None = Query(None, alias="status"),
    severity: str | None = None,
    rule_id: UUID | None = None,
    site_id: UUID | None = Query(None),
    limit: int = Query(50, ge=1, le=200),
    # ``le=MAX_PAGE``: this value goes straight to ``.offset(offset)`` and
    # is bound as ``OFFSET $n::BIGINT``; asyncpg raises DataError while
    # ENCODING anything past int64, so an unbounded offset reached the
    # driver and relied on the shared DBAPIError->400 floor in
    # app/core/middleware.py to avoid a 500. MAX_PAGE is defined as the
    # largest OFFSET-producing value that stays well inside int64, which is
    # exactly what a raw offset is. See docs/agents/PAGINATION-BOUNDS.md.
    offset: int = Query(0, ge=0, le=MAX_PAGE),
    db: AsyncSession = Depends(get_db),
    user: CurrentUser = Depends(require_permissions("alert:read")),
) -> Any:
    """List alerts for the organization with optional filters."""
    service = AlertRuleService(db)
    alerts, total = await service.list_alerts(
        user.organization_id,
        status=alert_status,
        severity=severity,
        rule_id=rule_id,
        site_id=site_id,
        limit=limit,
        offset=offset,
        current_user=user,
    )
    return AlertListResponse(alerts=alerts, total=total)


@router.get("/alerts/{alert_id}", response_model=AlertResponse)
async def get_alert(
    alert_id: UUID,
    db: AsyncSession = Depends(get_db),
    user: CurrentUser = Depends(require_permissions("alert:read")),
) -> Any:
    """Get a single alert by ID."""
    service = AlertRuleService(db)
    alert = await service.get_alert(alert_id)
    if not alert or alert.organization_id != user.organization_id:
        raise HTTPException(status_code=404, detail="Alert not found")
    assert_can_access_site(user, alert.site_id, detail="Alert not found")
    return alert


@router.post("/alerts/{alert_id}/acknowledge", response_model=AlertResponse)
async def acknowledge_alert(
    alert_id: UUID,
    body: AlertAcknowledge | None = None,
    db: AsyncSession = Depends(get_db),
    user: CurrentUser = Depends(require_permissions("alert:update")),
) -> Any:
    """Acknowledge a firing alert."""
    service = AlertRuleService(db)
    alert = await service.get_alert(alert_id)
    if not alert or alert.organization_id != user.organization_id:
        raise HTTPException(status_code=404, detail="Alert not found")
    assert_can_access_site(user, alert.site_id, detail="Alert not found")
    result = await service.acknowledge_alert(
        alert_id,
        user.id,
        note=body.note if body else None,
    )
    if not result:
        raise HTTPException(status_code=400, detail="Alert cannot be acknowledged in current state")
    await db.commit()
    return result


@router.post("/alerts/{alert_id}/resolve", response_model=AlertResponse)
async def resolve_alert(
    alert_id: UUID,
    body: AlertResolve | None = None,
    db: AsyncSession = Depends(get_db),
    user: CurrentUser = Depends(require_permissions("alert:update")),
) -> Any:
    """Manually resolve an alert."""
    service = AlertRuleService(db)
    alert = await service.get_alert(alert_id)
    if not alert or alert.organization_id != user.organization_id:
        raise HTTPException(status_code=404, detail="Alert not found")
    assert_can_access_site(user, alert.site_id, detail="Alert not found")
    result = await service.resolve_alert(
        alert_id,
        user.id,
        note=body.resolution_note if body else None,
    )
    from app.services.opnsense_waiting_loads import resolved_by_a_person

    # One that a rule or a plugin resolved first, and that only a person can settle, takes
    # this as the answer (E876). The reply says which one does (``still_to_settle``).
    if not result and not alert.still_to_settle:
        raise HTTPException(status_code=400, detail="Alert cannot be resolved in current state")
    await resolved_by_a_person(db, result or alert, user)
    await db.commit()
    # The event and the resolve notification follow the committed resolution. One that
    # fails stays pending for the sweep and does not fail the resolve: the reply is
    # read afresh.
    await service.deliver_resolutions()
    return await service.get_alert(alert_id, fresh=True)


@router.post("/alerts/{alert_id}/suppress", response_model=AlertResponse)
async def suppress_alert(
    alert_id: UUID,
    body: AlertSuppress,
    db: AsyncSession = Depends(get_db),
    user: CurrentUser = Depends(require_permissions("alert:update")),
) -> Any:
    """Suppress an alert for a specified duration."""
    service = AlertRuleService(db)
    alert = await service.get_alert(alert_id)
    if not alert or alert.organization_id != user.organization_id:
        raise HTTPException(status_code=404, detail="Alert not found")
    assert_can_access_site(user, alert.site_id, detail="Alert not found")
    result = await service.suppress_alert(
        alert_id,
        body.suppress_minutes,
        reason=body.reason,
    )
    if not result:
        raise HTTPException(status_code=400, detail="Alert not found")
    await db.commit()
    return result


# ==========================================================================
# Evaluation
# ==========================================================================


@router.post("/evaluate")
async def trigger_evaluation(
    body: AlertRuleEvaluateRequest | None = None,  # noqa: ARG001 — kept for API stability
    db: AsyncSession = Depends(get_db),
    user: CurrentUser = Depends(require_permissions("alert:update")),
) -> Any:
    """Manually trigger alert rule evaluation for the caller's org.

    Was a cross-tenant IDOR: ``body.organization_id`` was trusted and
    the service would fire alerts + dispatch notifications against any
    org the caller named. Now the org is always derived from the
    authenticated user; the body parameter is ignored (kept for API
    stability — pydantic ``extra='ignore'`` silently drops fields).
    Permission also raised from ``alert:create`` to ``alert:update``:
    evaluation burns notification-channel budget (SMS/webhook quotas)
    so it's more like ``execute`` than ``create``.
    """
    service = AlertRuleService(db)
    # thread the caller so a site-limited user only evaluates rules
    # targeting their granted sites (no-op for org/super-admin / background).
    result = await service.evaluate_all_rules(user.organization_id, current_user=user)
    await db.commit()
    return result
