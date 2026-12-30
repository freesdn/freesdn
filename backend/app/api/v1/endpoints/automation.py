# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Automation Endpoints
===================================

Automation rule management and execution endpoints.
"""

from __future__ import annotations

import json
import math
import re
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import get_current_active_user
from app.core.channel_secrets import (
    HIDDEN_SETTING_MOVED,
    HIDDEN_SETTING_UNKNOWN,
    MASK,
    MAX_STORED_BYTES,
    SEALED_TEXT_REFUSED,
    ChannelsTooLarge,
    MaskMoved,
    MaskStale,
    MaskWithoutValue,
    SealedText,
    channels_to_store,
    holds_mask,
    holds_sealed_text,
    is_mask,
    mask_channels,
    mask_of,
    open_channels,
    open_value,
    seal_channels,
    seal_value,
)
from app.core.dependencies import is_unscoped_org_admin, is_unscoped_superuser
from app.core.kept_secrets import same_receiver, secret_would_move
from app.core.tenancy import tenant_filter
from app.core.url_secrets import reply_text
from app.db import get_session
from app.models import User
from app.models.automation import AutomationExecutionRecord, AutomationRuleRecord
from app.services.automation import (
    AUTHOR_CANNOT_EDIT,
    AUTHOR_CANNOT_EDIT_TEXT,
    CONDITIONS_FORM,
    CONDITIONS_UNREADABLE,
    CONDITIONS_UNREADABLE_TEXT,
    IMPLEMENTED_TRIGGER_TYPES,
    ActionType,
    AutomationService,
    ConditionGroup,
    RuleAuthorCannotEditError,
    RuleHasUnfinishedRunsError,
    RuleNamesNoEventError,
    RuleStatus,
    TriggerType,
    automation_engine,
)

router = APIRouter()


# =============================================================================
# Schemas
# =============================================================================

# Per-field caps for automation rule JSONB columns. Without these
# the entire schema was effectively ``dict[str, Any]`` unbounded —
# a rule with a 700 KB ``trigger_config`` and 10 000 actions was
# happily 201'd into the DB and re-evaluated on every trigger.
_TRIGGER_CONFIG_MAX_BYTES = 64 * 1024
_ACTION_PARAMS_MAX_BYTES = 16 * 1024
_MAX_ACTIONS_PER_RULE = 50
_MAX_CONDITION_DEPTH = 10


def _validate_jsonb_size(name: str, v: dict[str, Any] | None, limit: int) -> dict[str, Any] | None:
    if v is None:
        return v
    import json as _json

    size = len(_json.dumps(v, default=str).encode("utf-8"))
    if size > limit:
        raise ValueError(f"{name} exceeds {limit} bytes (got {size})")
    return v


class ConditionSchema(BaseModel):
    """Condition definition."""

    field: str = Field(..., max_length=128)
    operator: str = Field(..., max_length=16)
    # ``list[Any]`` was uncapped — a single condition could carry a
    # 10 000-element list. Bound the list at 64 items; the operators
    # that actually consume lists (``in`` / ``not_in``) wouldn't be
    # used with more.
    value: str | int | float | bool | list[Any] = Field(...)

    @model_validator(mode="before")
    @classmethod
    def _exists_needs_no_value(cls, data: Any) -> Any:
        """These two compare with nothing, so a value may be left out (E520)."""
        if (
            isinstance(data, dict)
            and data.get("operator") in ("exists", "not_exists")
            and data.get("value") is None
        ):
            return {**data, "value": True}
        return data

    @field_validator("value")
    @classmethod
    def _value_size(cls, v: Any) -> Any:
        if isinstance(v, list) and len(v) > 64:
            raise ValueError(f"value list exceeds 64 items (got {len(v)})")
        if isinstance(v, str) and len(v) > 1024:
            raise ValueError(f"value string exceeds 1024 chars (got {len(v)})")
        return v


class ConditionGroupSchema(BaseModel):
    """Condition group with logic."""

    logic: str = Field("and", pattern=r"^(and|or)$")
    conditions: list[ConditionSchema | ConditionGroupSchema] = Field(..., max_length=32)

    @field_validator("conditions")
    @classmethod
    def _groups_have_conditions(cls, v: list[Any]) -> list[Any]:
        """A group with none was read as "matches every event" (E481). The rule's own may
        be empty: it has no conditions then (``_none_or_not_too_deep``)."""
        if any(isinstance(c, ConditionGroupSchema) and not c.conditions for c in v):
            raise ValueError(f"a group needs at least one condition. {CONDITIONS_FORM}")
        return v


def _condition_depth(node: Any, current: int = 0) -> int:
    """Return the max nesting depth of a ConditionGroupSchema tree."""
    if current > _MAX_CONDITION_DEPTH:
        return current
    if isinstance(node, ConditionGroupSchema):
        if not node.conditions:
            return current + 1
        return max(_condition_depth(c, current + 1) for c in node.conditions)
    return current


class ActionSchema(BaseModel):
    """Action definition."""

    action_type: ActionType
    params: dict[str, Any] = {}
    # 24 hours is more than enough — without an upper bound a single
    # action could pin a Celery worker on ``asyncio.sleep`` for
    # ``MAXINT`` seconds.
    delay_seconds: int = Field(default=0, ge=0, le=86400)
    continue_on_error: bool = True

    @field_validator("params")
    @classmethod
    def _params_size(cls, v: dict[str, Any]) -> dict[str, Any]:
        return _validate_jsonb_size("params", v, _ACTION_PARAMS_MAX_BYTES) or v


def _named(name: str | None) -> str | None:
    """A rule's name without the spaces around it; one of spaces only is none (E1623)."""
    if name is not None and not (name := name.strip()):
        raise ValueError("the rule needs a name")
    return name


class AutomationRuleCreate(BaseModel):
    """Create automation rule request."""

    name: str = Field(..., min_length=1, max_length=255)
    description: str | None = Field(None, max_length=2000)
    trigger_type: TriggerType
    trigger_config: dict[str, Any]
    conditions: ConditionGroupSchema | None = None
    actions: list[ActionSchema] = Field(..., min_length=1, max_length=_MAX_ACTIONS_PER_RULE)
    priority: int = Field(default=0, ge=0, le=1000)
    cooldown_seconds: int = Field(default=60, ge=0, le=86400)
    max_triggers_per_hour: int = Field(default=100, ge=1, le=1000)

    _name = field_validator("name")(_named)

    @field_validator("trigger_config")
    @classmethod
    def _trigger_config_size(cls, v: dict[str, Any]) -> dict[str, Any]:
        return _validate_jsonb_size("trigger_config", v, _TRIGGER_CONFIG_MAX_BYTES) or v

    @model_validator(mode="after")
    def _event_rules_must_name_an_event(self) -> AutomationRuleCreate:
        """An event rule that names no event is refused at creation.

        It used to be accepted and then default to ``"*"`` when the engine
        registered it, so it fired on EVERY event in the organisation. An
        operator writing "notify me when a device goes offline" got
        notifications for every controller sync, every discovery run and every
        alert, with the cooldown as the only brake.

        Refused here rather than only at registration, because a rule that is
        created successfully and then never fires is its own confusing failure.
        ``"*"`` remains valid -- it just has to be asked for.
        """
        if self.trigger_type == TriggerType.EVENT:
            pattern = str((self.trigger_config or {}).get("event_pattern") or "").strip()
            if not pattern:
                raise ValueError(
                    "an event-triggered rule requires trigger_config.event_pattern "
                    "(for example 'device.status.changed', 'alert.*', or '*' for "
                    "every event)"
                )
        return self

    @field_validator("conditions")
    @classmethod
    def _none_or_not_too_deep(cls, v: ConditionGroupSchema | None) -> ConditionGroupSchema | None:
        if v is None or not v.conditions:
            return None
        depth = _condition_depth(v)
        if depth > _MAX_CONDITION_DEPTH:
            raise ValueError(f"conditions nested too deeply: {depth} > {_MAX_CONDITION_DEPTH}")
        return v


class AutomationRuleUpdate(BaseModel):
    """Update automation rule request."""

    name: str | None = Field(None, min_length=1, max_length=255)
    description: str | None = Field(None, max_length=2000)
    trigger_type: TriggerType | None = None
    trigger_config: dict[str, Any] | None = None
    conditions: ConditionGroupSchema | None = None
    actions: list[ActionSchema] | None = Field(None, min_length=1, max_length=_MAX_ACTIONS_PER_RULE)
    priority: int | None = Field(None, ge=0, le=1000)
    cooldown_seconds: int | None = Field(None, ge=0, le=86400)
    max_triggers_per_hour: int | None = Field(None, ge=1, le=1000)

    _name = field_validator("name")(_named)

    @field_validator(
        "name",
        "trigger_type",
        "trigger_config",
        "actions",
        "priority",
        "cooldown_seconds",
        "max_triggers_per_hour",
    )
    @classmethod
    def _required_fields_cannot_be_cleared(cls, value: Any) -> Any:
        # Omitted patch fields keep their defaults without running this validator.
        # Explicit null cannot clear a required persisted field or runtime value.
        if value is None:
            raise ValueError("This automation rule field cannot be null")
        return value

    @field_validator("trigger_config")
    @classmethod
    def _trigger_config_size(cls, v: dict[str, Any] | None) -> dict[str, Any] | None:
        return _validate_jsonb_size("trigger_config", v, _TRIGGER_CONFIG_MAX_BYTES)

    @field_validator("conditions")
    @classmethod
    def _none_or_not_too_deep(cls, v: ConditionGroupSchema | None) -> ConditionGroupSchema | None:
        if v is None or not v.conditions:
            return None
        depth = _condition_depth(v)
        if depth > _MAX_CONDITION_DEPTH:
            raise ValueError(f"conditions nested too deeply: {depth} > {_MAX_CONDITION_DEPTH}")
        return v

    @model_validator(mode="after")
    def _event_update_must_name_an_event(self) -> AutomationRuleUpdate:
        """The same rule as create, for the update path.

        The firehose itself is already closed at registration -- the engine no
        longer defaults a missing pattern to "*" -- so this is not a security
        gap. But without it, an update could set an event rule's trigger_config
        to one with no event_pattern, and the rule would go silently dead while
        create refuses exactly that. A partial update that does not touch the
        trigger is unaffected: this only fires when trigger_type is explicitly
        "event" AND a trigger_config is supplied.
        """
        if self.trigger_type == TriggerType.EVENT and self.trigger_config is not None:
            pattern = str((self.trigger_config or {}).get("event_pattern") or "").strip()
            if not pattern:
                raise ValueError(
                    "an event-triggered rule requires trigger_config.event_pattern "
                    "(for example 'device.status.changed', 'alert.*', or '*' for "
                    "every event)"
                )
        return self


class AutomationRuleResponse(BaseModel):
    """Automation rule response."""

    id: str
    name: str
    description: str | None
    trigger_type: str
    trigger_config: dict[str, Any]
    conditions: dict[str, Any] | None
    actions: list[dict[str, Any]]
    status: str
    priority: int
    cooldown_seconds: int
    max_triggers_per_hour: int
    created_at: str
    updated_at: str | None
    last_triggered: str | None
    trigger_count: int
    # Why no event starts the rule: its author (whoever saved it last) may no longer edit
    # automation rules, so it is not run by hand either (saving it takes it over), or its
    # stored conditions cannot be read.
    paused_reason: str | None = None
    paused_reason_code: str | None = None

    model_config = {"from_attributes": True}


class RuleExecutionResponse(BaseModel):
    """Rule execution response."""

    id: str
    rule_id: str
    triggered_at: str
    success: bool
    error: str | None
    duration_ms: float
    actions_executed: list[dict[str, Any]]


class TriggerRuleRequest(BaseModel):
    """Manual rule trigger request."""

    data: dict[str, Any] = {}


# =============================================================================
# Helpers
# =============================================================================


def _paginate(items: list[Any], page: int, per_page: int) -> dict[str, Any]:
    """Build a paginated envelope from an in-memory list."""
    total = len(items)
    pages = max(1, math.ceil(total / per_page))
    start = (page - 1) * per_page
    return {
        "items": items[start : start + per_page],
        "total": total,
        "page": page,
        "per_page": per_page,
        "pages": pages,
    }


#: The action that posts to an address its parameters name: for most receivers (Slack,
#: Teams, Discord, n8n) the URL is itself the credential, and replies returned it whole
#: to every reader of the rule (R19). The handler posts to ``url``, else to ``recipient``.
_WEBHOOK_ACTION = ActionType.NOTIFY_WEBHOOK.value
_WEBHOOK_KEYS = ("url", "recipient")


def _webhook_params(action: Any) -> dict[str, Any] | None:
    """A ``notify.webhook`` action's parameters; None for any other action."""
    if not isinstance(action, dict) or action.get("action_type") != _WEBHOOK_ACTION:
        return None
    params = action.get("params")
    return params if isinstance(params, dict) else None


def _address_mask(value: Any, index: int, key: str, rule_id: Any) -> Any:
    """What a reply shows for the webhook address at ``actions[index].params[key]`` of
    the rule ``rule_id``: its mask, as alert-rule channels show theirs (a keyed hash of
    the value as written, its place and the rule). An empty address stays as it is."""
    if value is None or value == "" or isinstance(value, bool):
        return value
    return mask_of(open_value(value), path=(index, "params", key), context=str(rule_id))


#: The action that runs the catalogue operation ``operation_id`` with
#: ``operation_params``: fabric.webhook's name the URL it posts to and its request
#: headers, fabric.notify's the notification channels (webhook URLs, keys). Replies
#: returned them whole and they were stored as written (R23): each value the alert-rule
#: channels would hide is shown as its mask, sealed at rest and opened only where the
#: operation runs, as alert-rule channels are (``app/core/channel_secrets.py``).
_FABRIC_ACTION = ActionType.FABRIC_OPERATION.value
_OPERATION_PARAMS = "operation_params"
_MASK_TEXT = re.compile(r"\*\*\*REDACTED(?::[0-9a-f]{12})?\*\*\*")

#: The answer to an edit that sent a fabric.operation action's hidden setting back under
#: another operation than the one it was stored for: that operation may send it
#: elsewhere. The edit form shows it in its error banner, so it says what to do.
OPERATION_SETTING_STAYS = (
    "A fabric operation's hidden setting cannot be carried to another operation. Type "
    "its value for the new operation, or add the new action instead of changing this "
    "one's operation."
)
OPERATION_PARAMS_TOO_LARGE = f"operation_params exceeds {MAX_STORED_BYTES} bytes"
#: The answer to an edit that turned a fabric.operation action into another type of
#: action and sent one of its hidden settings along where the new type reads it: the
#: new action would send it elsewhere. The edit form shows it in its error banner.
OPERATION_SETTING_TYPE_STAYS = (
    "A fabric operation's hidden setting cannot become a setting of another type of "
    "action. Type the new action's value, or add the new action instead of changing "
    "this one's type."
)


def _operation_params(action: Any) -> dict[str, Any] | None:
    """A fabric.operation action's ``operation_params``; None for any other action."""
    if not isinstance(action, dict) or action.get("action_type") != _FABRIC_ACTION:
        return None
    params = action.get("params")
    inner = params.get(_OPERATION_PARAMS) if isinstance(params, dict) else None
    return inner if isinstance(inner, dict) else None


def _operation_path(index: int) -> tuple[Any, ...]:
    """Where in its rule the reply shows the ``operation_params`` of ``actions[index]``:
    part of each mask's tag, so the same value elsewhere masks differently."""
    return (index, "params", _OPERATION_PARAMS)


def _masks_in(value: Any) -> set[str]:
    """The masks written anywhere in ``value``."""
    return set(_MASK_TEXT.findall(json.dumps(value, default=str)))


def _shown_actions(actions: Any, rule_id: Any) -> list[Any]:
    """``actions`` as a reply shows them: each webhook address as its mask, and each
    hidden value of a fabric.operation action's ``operation_params`` (R23)."""
    shown: list[Any] = []
    for index, action in enumerate(actions or []):
        inner = _operation_params(action)
        if inner is not None:
            masked = mask_channels(
                open_channels(inner), context=str(rule_id), path=_operation_path(index)
            )
            shown.append({**action, "params": {**action["params"], _OPERATION_PARAMS: masked}})
            continue
        params = _webhook_params(action)
        if params is None:
            shown.append(action)
            continue
        hidden = {
            key: _address_mask(params[key], index, key, rule_id)
            for key in _WEBHOOK_KEYS
            if key in params
        }
        shown.append({**action, "params": {**params, **hidden}})
    return shown


def _sealed_actions(actions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """``actions`` as they are stored: each webhook address sealed with the field key, so
    a database dump or backup does not carry it (R20); opened only where the action
    posts. An address kept by its mask is sealed already."""
    sealed: list[dict[str, Any]] = []
    for action in actions:
        inner = _operation_params(action)
        if inner is not None:
            # Each value a reply hides; one kept by its mask is sealed again (R23).
            action = {
                **action,
                "params": {**action["params"], _OPERATION_PARAMS: seal_channels(inner)},
            }
        params = _webhook_params(action)
        if params is not None:
            hidden = {key: seal_value(params[key]) for key in _WEBHOOK_KEYS if key in params}
            action = {**action, "params": {**params, **hidden}}
        sealed.append(action)
    return sealed


#: The answer to an edit that turned a webhook action into an action that reads
#: ``recipient`` (email, Slack, in-app) and sent the webhook's hidden target along.
#: The edit form shows it in its error banner, so it says what to do.
WEBHOOK_TARGET_STAYS = (
    "A webhook action's hidden target cannot become the recipient of an email, Slack "
    "or in-app action. Type the new action's recipient, or add the new action instead "
    "of changing this one's type."
)


def _mask_refused(value: Any, masks: set[str]) -> HTTPException:
    """The answer to a mask sent where this rule showed none like it: one it showed at
    another place was moved or copied, any other hides nothing stored (another rule's,
    a changed address's, the untagged one). Nothing is stored."""
    return HTTPException(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        detail=HIDDEN_SETTING_MOVED if value in masks else HIDDEN_SETTING_UNKNOWN,
    )


def _mask_places(value: Any, path: tuple[str, ...] = ()) -> list[str]:
    """Where masks stand in ``value``, as a person reads it (``headers.Authorization``)."""
    if isinstance(value, dict):
        return [p for k, v in value.items() for p in _mask_places(v, (*path, str(k)))]
    if isinstance(value, list):
        return [p for i, v in enumerate(value) for p in _mask_places(v, (*path, str(i)))]
    return [".".join(path)] if holds_mask(value) else []


def _hold_secrets_to_their_address(incoming: dict[str, Any], stored: dict[str, Any]) -> None:
    """Refuse an edit that names another address for a webhook operation and keeps one of
    its hidden settings by the mask: a header or a value of the payload would be sent to
    the new address, by someone who could never read it (E1575; S4, as for a notification
    provider's headers). The ``url`` itself sent back as its mask is no move, and neither
    is the stored one typed again. An operation whose address was taken away before has
    none its secrets were given for, so a new one is a move too."""
    url = incoming.get("url")
    if not url or is_mask(url) or same_receiver(url, stored.get("url")):
        return
    held = _mask_places({key: value for key, value in incoming.items() if key != "url"})
    if held:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=secret_would_move("webhook", ["url"], sorted(held)),
        )


def _operation_params_to_store(
    params: dict[str, Any], before: Any, index: int, rule_id: Any, masks: set[str]
) -> Any:
    """What an edit stores for the ``operation_params`` of a fabric.operation action that
    sends masks back: each replaced by the stored value it hides at the very place the
    reply showed it (R23), as alert-rule channels are. Only under the operation it was
    stored for: never carried to another operation, which may send it elsewhere, nor to
    another address (:func:`_hold_secrets_to_their_address`)."""
    incoming = params.get(_OPERATION_PARAMS)
    shown_here = _masks_in(incoming) & masks
    stored = _operation_params(before)
    if stored is None or not isinstance(incoming, dict):
        raise _mask_refused(min(shown_here, default=MASK), masks)
    if before["params"].get("operation_id") != params.get("operation_id"):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=OPERATION_SETTING_STAYS
        )
    held = open_channels(stored)
    _hold_secrets_to_their_address(incoming, held)
    try:
        return channels_to_store(incoming, held, context=str(rule_id), path=_operation_path(index))
    except MaskWithoutValue:
        raise _mask_refused(MASK, masks) from None
    except (MaskMoved, MaskStale):
        raise _mask_refused(min(shown_here, default=MASK), masks) from None
    except ChannelsTooLarge:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=OPERATION_PARAMS_TOO_LARGE
        ) from None
    except SealedText:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=SEALED_TEXT_REFUSED
        ) from None


def _type_swapped_params(params: dict[str, Any], shown: Any, masks: set[str]) -> dict[str, Any]:
    """What an edit stores for the parameters of a fabric.operation action whose type it
    changed, sent back as they were: ``operation_params`` is dropped, since no other
    action reads it, when each mask in it is one the reply showed there. One of those
    masks anywhere else in the parameters, where the new type may read it, is refused.
    Any other mask is refused as moved or unknown; a mask is never stored."""
    here = _masks_in(_operation_params(shown))
    kept = dict(params)
    sent = _masks_in(kept.get(_OPERATION_PARAMS))
    if sent:
        stray = sent - here
        if stray:
            raise _mask_refused(min(stray), masks)
        del kept[_OPERATION_PARAMS]
    if _masks_in(kept) & here:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=OPERATION_SETTING_TYPE_STAYS,
        )
    return kept


def _actions_to_store(
    incoming: list[dict[str, Any]], stored: Any, rule_id: Any
) -> list[dict[str, Any]]:
    """What an edit of the rule ``rule_id`` stores for ``incoming``: a webhook address
    sent back as the mask the reply showed at that very place (same action, same key) is
    the stored one. An editor that changes only an action's type sends its parameters
    back as they were: the mask of a ``url`` is then dropped, since no other action
    reads it, and one of a ``recipient`` is refused, since email, Slack and in-app
    actions read it. The same holds for a fabric.operation action's ``operation_params``
    (R23): kept under the same operation, dropped under another action type, refused
    where the new type reads it. A mask is never stored, nor taken for an address under
    another action type."""
    held = stored if isinstance(stored, list) else []
    shown = _shown_actions(held, rule_id)
    masks = {
        value
        for action in shown
        for value in (_webhook_params(action) or {}).values()
        if is_mask(value)
    }
    for action in shown:
        masks |= _masks_in(_operation_params(action))
    result: list[dict[str, Any]] = []
    for index, action in enumerate(incoming):
        params = action.get("params")
        if not isinstance(params, dict):
            result.append(action)
            continue
        kept = dict(params)
        if action.get("action_type") != _FABRIC_ACTION:
            if index < len(shown) and _operation_params(shown[index]) is not None:
                kept = _type_swapped_params(kept, shown[index], masks)
        elif holds_mask(kept.get(_OPERATION_PARAMS)):
            kept[_OPERATION_PARAMS] = _operation_params_to_store(
                kept, held[index] if index < len(held) else None, index, rule_id, masks
            )
        before = _webhook_params(held[index]) if index < len(held) else None
        seen = _webhook_params(shown[index]) if index < len(shown) else None
        for key in _WEBHOOK_KEYS:
            value = kept.get(key)
            if not is_mask(value):
                continue
            if value == MASK or before is None or seen is None or seen.get(key) != value:
                raise _mask_refused(value, masks)
            if action.get("action_type") == _WEBHOOK_ACTION:
                kept[key] = before[key]
            elif key == "url":
                del kept[key]
            else:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail=WEBHOOK_TARGET_STAYS,
                )
        if holds_mask(kept):
            text = json.dumps(kept, default=str)
            raise _mask_refused(next((m for m in masks if m in text), MASK), masks)
        result.append({**action, "params": kept})
    return result


def _unreadable_reason(conditions: Any) -> tuple[str, str] | tuple[None, None]:
    """What the rule's page says about conditions that cannot be read."""
    problem = ConditionGroup.problem(conditions)
    if problem is None:
        return None, None
    return f"{CONDITIONS_UNREADABLE_TEXT}. {problem}", CONDITIONS_UNREADABLE


def _record_to_response(
    r: AutomationRuleRecord, paused: set[Any] | None = None
) -> AutomationRuleResponse:
    """Convert a DB AutomationRuleRecord directly to a response (B-3: avoids loading into engine).
    ``paused``: the ids of rules whose author may no longer edit automation rules."""
    reason: str | None
    code: str | None
    if paused is not None and r.id in paused:
        reason, code = AUTHOR_CANNOT_EDIT_TEXT, AUTHOR_CANNOT_EDIT
    else:
        reason, code = _unreadable_reason(r.conditions)
    return AutomationRuleResponse(
        paused_reason=reason,
        paused_reason_code=code,
        id=str(r.id),
        name=r.name,
        description=r.description,
        trigger_type=r.trigger_type,
        trigger_config=r.trigger_config or {},
        conditions=r.conditions,
        actions=_shown_actions(r.actions, r.id),
        status=r.status,
        priority=r.priority,
        cooldown_seconds=r.cooldown_seconds,
        max_triggers_per_hour=r.max_triggers_per_hour,
        created_at=r.created_at.isoformat() if r.created_at else "",
        updated_at=r.updated_at.isoformat() if r.updated_at else None,
        last_triggered=r.last_triggered.isoformat() if r.last_triggered else None,
        trigger_count=r.trigger_count,
    )


def _rule_to_response(r: Any) -> AutomationRuleResponse:
    """Convert an in-memory AutomationRule to a response."""
    conditions = (
        r.conditions.to_dict()
        if r.conditions and hasattr(r.conditions, "to_dict")
        else r.conditions
    )
    # Whoever saved it may edit it, so its author is no reason here. Its conditions still
    # are when the save left them as they were.
    reason, code = _unreadable_reason(conditions)
    return AutomationRuleResponse(
        paused_reason=reason,
        paused_reason_code=code,
        id=str(r.id),
        name=r.name,
        description=r.description,
        trigger_type=r.trigger_type.value
        if hasattr(r.trigger_type, "value")
        else str(r.trigger_type),
        trigger_config=r.trigger_config,
        conditions=conditions,
        actions=_shown_actions(
            [a.to_dict() for a in r.actions]
            if r.actions and hasattr(r.actions[0], "to_dict")
            else r.actions,
            r.id,
        ),
        status=r.status.value if hasattr(r.status, "value") else str(r.status),
        priority=r.priority,
        cooldown_seconds=r.cooldown_seconds,
        max_triggers_per_hour=r.max_triggers_per_hour,
        created_at=r.created_at.isoformat() if r.created_at else "",
        updated_at=r.updated_at.isoformat() if r.updated_at else None,
        last_triggered=r.last_triggered.isoformat() if r.last_triggered else None,
        trigger_count=r.trigger_count,
    )


def _require_admin(user: User) -> None:
    # scope-aware admission. A raw role check ignores the
    # API-key scope ceiling, so a super_admin/org_admin holding a deliberately
    # narrowed (scoped) key still passed via its role. Require an UNSCOPED
    # admin principal instead.
    if not (is_unscoped_superuser(user) or is_unscoped_org_admin(user)):
        raise HTTPException(status.HTTP_403_FORBIDDEN, detail="Admin privileges required")
    if not user.organization_id:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, detail="Organization context required")


def _exec_to_dict(r: AutomationExecutionRecord) -> dict[str, Any]:
    return {
        "id": str(r.id),
        # Null once the rule is deleted; its history is kept with the rule's name.
        "rule_id": str(r.rule_id) if r.rule_id else None,
        "rule_name": r.rule_name,
        "triggered_at": r.triggered_at.isoformat() if r.triggered_at else "",
        "success": r.success,
        "error": reply_text(r.error),
        "duration_ms": r.duration_ms or 0,
        "actions_executed": r.actions_executed or [],
    }


# =============================================================================
# Static / aggregate routes — MUST come before /{rule_id}
# =============================================================================


@router.get("/summary")
async def get_automation_summary(
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> Any:
    """Get automation summary statistics."""
    _require_admin(current_user)
    org_id = current_user.organization_id

    rows = (
        await session.execute(
            select(AutomationRuleRecord.status, func.count())
            .where(AutomationRuleRecord.organization_id == org_id)
            .group_by(AutomationRuleRecord.status)
        )
    ).all()
    status_counts: dict[str, int] = {r[0]: r[1] for r in rows}
    total_rules = sum(status_counts.values())

    trigger_rows = (
        await session.execute(
            select(AutomationRuleRecord.trigger_type, func.count())
            .where(AutomationRuleRecord.organization_id == org_id)
            .group_by(AutomationRuleRecord.trigger_type)
        )
    ).all()
    by_trigger_type = {r[0]: r[1] for r in trigger_rows}

    exec_total = (
        await session.execute(
            select(func.count())
            .select_from(AutomationExecutionRecord)
            .where(AutomationExecutionRecord.organization_id == org_id)
        )
    ).scalar() or 0
    exec_success = (
        await session.execute(
            select(func.count())
            .select_from(AutomationExecutionRecord)
            .where(
                AutomationExecutionRecord.organization_id == org_id,
                AutomationExecutionRecord.success.is_(True),
            )
        )
    ).scalar() or 0

    return {
        "total_rules": total_rules,
        "active_rules": status_counts.get("active", 0),
        "paused_rules": status_counts.get("paused", 0),
        "disabled_rules": status_counts.get("disabled", 0),
        "error_rules": status_counts.get("error", 0),
        "total_executions": exec_total,
        "successful_executions": exec_success,
        "failed_executions": exec_total - exec_success,
        "by_trigger_type": by_trigger_type,
        "coordination_blocked_this_worker": automation_engine.coordination_blocks(org_id),
    }


@router.get("/executions/all")
async def list_all_executions(
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
    rule_id: str | None = Query(None),
    status_filter: str | None = Query(None, alias="status"),
    page: int = Query(1, ge=1),
    per_page: int = Query(20, ge=1, le=100),
) -> Any:
    """List all automation executions for the current organization."""
    _require_admin(current_user)
    org_id = current_user.organization_id

    # SECURITY: always scope to the current user's org via the denormalized
    # organization_id column (added in the hardening migration).
    q = (
        select(AutomationExecutionRecord)
        .where(AutomationExecutionRecord.organization_id == org_id)
        .order_by(AutomationExecutionRecord.triggered_at.desc())
    )
    count_q = (
        select(func.count())
        .select_from(AutomationExecutionRecord)
        .where(AutomationExecutionRecord.organization_id == org_id)
    )

    if rule_id:
        q = q.where(AutomationExecutionRecord.rule_id == rule_id)
        count_q = count_q.where(AutomationExecutionRecord.rule_id == rule_id)
    if status_filter:
        is_success = status_filter.lower() in ("success", "true")
        q = q.where(AutomationExecutionRecord.success == is_success)
        count_q = count_q.where(AutomationExecutionRecord.success == is_success)

    total = (await session.execute(count_q)).scalar() or 0
    pages = max(1, math.ceil(total / per_page))
    offset = (page - 1) * per_page

    rows = (await session.execute(q.offset(offset).limit(per_page))).scalars().all()
    return {
        "items": [_exec_to_dict(r) for r in rows],
        "total": total,
        "page": page,
        "per_page": per_page,
        "pages": pages,
    }


@router.get("/actions/types")
async def get_action_types(
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> Any:
    """Get available action types. Only types with a live handler are returned
    — the UI must not offer an action that would always fail at execution
    (B-2: requires authentication)."""
    supported = automation_engine.implemented_action_types()
    return {
        "action_types": [
            {"value": a.value, "label": a.value.replace("_", " ").title()}
            for a in ActionType
            if a in supported
        ]
    }


@router.get("/triggers/types")
async def get_trigger_types(
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> Any:
    """Get available trigger types. Only types with a live driver are returned
    — SCHEDULE / WEBHOOK / THRESHOLD have none yet (B-2)."""
    return {
        "trigger_types": [
            {"value": t.value, "label": t.value.replace("_", " ").title()}
            for t in TriggerType
            if t in IMPLEMENTED_TRIGGER_TYPES
        ]
    }


@router.get("/meta/trigger-types", response_model=list[str])
async def get_trigger_types_meta(
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> Any:
    """Get available trigger types (legacy). Implemented types only (B-2)."""
    return [t.value for t in TriggerType if t in IMPLEMENTED_TRIGGER_TYPES]


@router.get("/meta/action-types", response_model=list[str])
async def get_action_types_meta(
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> Any:
    """Get available action types (legacy). Implemented types only (B-2)."""
    supported = automation_engine.implemented_action_types()
    return [a.value for a in ActionType if a in supported]


@router.get("/meta/operators", response_model=list[str])
async def get_condition_operators(
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> Any:
    """Get available condition operators. Requires authentication (B-2)."""
    from app.services.automation import ConditionOperator

    return [o.value for o in ConditionOperator]


# =============================================================================
# Rule CRUD — paginated list + /{rule_id} routes
# =============================================================================


@router.get("/")
async def list_automation_rules(
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
    trigger_type: str | None = Query(None),
    status_filter: str | None = Query(None, alias="status"),
    page: int = Query(1, ge=1),
    per_page: int = Query(50, ge=1, le=200),
) -> Any:
    """List automation rules for the organization (DB-paginated, B-3 fix)."""
    _require_admin(current_user)

    # B-3: Push all filtering + pagination to SQL — previous impl loaded ALL
    # rules into memory then paginated in Python (O(n) memory + query time).
    org_id = current_user.organization_id

    q = select(AutomationRuleRecord).where(AutomationRuleRecord.organization_id == org_id)
    count_q = (
        select(func.count())
        .select_from(AutomationRuleRecord)
        .where(AutomationRuleRecord.organization_id == org_id)
    )

    if status_filter and status_filter in [s.value for s in RuleStatus]:
        q = q.where(AutomationRuleRecord.status == status_filter)
        count_q = count_q.where(AutomationRuleRecord.status == status_filter)

    if trigger_type:
        q = q.where(AutomationRuleRecord.trigger_type == trigger_type)
        count_q = count_q.where(AutomationRuleRecord.trigger_type == trigger_type)

    total = (await session.execute(count_q)).scalar() or 0
    pages = max(1, math.ceil(total / per_page))
    offset = (page - 1) * per_page
    rows = (
        (
            await session.execute(
                q.order_by(AutomationRuleRecord.created_at.desc()).offset(offset).limit(per_page)
            )
        )
        .scalars()
        .all()
    )

    paused = await AutomationService(db=session, engine=automation_engine).paused_rule_ids(
        r.id for r in rows
    )
    return {
        "items": [_record_to_response(r, paused) for r in rows],
        "total": total,
        "page": page,
        "per_page": per_page,
        "pages": pages,
    }


def _refuse_unsupported(
    trigger_type: TriggerType | None, actions: list[ActionSchema] | None
) -> None:
    """Honesty gate: refuse a rule whose trigger has no live driver or whose action has no
    live handler: otherwise the rule would silently never fire (trigger) or always fail
    at execution (action). An edit is held to it as a create is: it could turn a working
    rule into one that never fires (E425)."""
    if trigger_type is not None and trigger_type not in IMPLEMENTED_TRIGGER_TYPES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                f"Trigger type '{trigger_type.value}' is not supported yet. "
                f"Supported: {', '.join(sorted(t.value for t in IMPLEMENTED_TRIGGER_TYPES))}."
            ),
        )
    supported_actions = automation_engine.implemented_action_types()
    for a in actions or []:
        if a.action_type not in supported_actions:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=(
                    f"Action type '{a.action_type.value}' is not supported yet. "
                    f"Supported: {', '.join(sorted(t.value for t in supported_actions))}."
                ),
            )


@router.post("/", response_model=AutomationRuleResponse, status_code=status.HTTP_201_CREATED)
async def create_automation_rule(
    rule_data: AutomationRuleCreate,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> Any:
    """Create a new automation rule."""
    _require_admin(current_user)

    _refuse_unsupported(rule_data.trigger_type, rule_data.actions)

    # An action's address, recipient or operation setting is opened where it is sent:
    # text typed with the seal's prefix is refused, never opened (holds_sealed_text).
    if holds_sealed_text([a.params for a in rule_data.actions]):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=SEALED_TEXT_REFUSED
        )
    # A new rule has no hidden address an edit could send back: a mask is never stored.
    if holds_mask([a.params for a in rule_data.actions]):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=HIDDEN_SETTING_UNKNOWN
        )

    service = AutomationService(db=session, engine=automation_engine)
    rule = await service.create_rule(
        name=rule_data.name,
        organization_id=current_user.organization_id,  # type: ignore[arg-type]
        trigger_type=rule_data.trigger_type,
        trigger_config=rule_data.trigger_config,
        actions=_sealed_actions([a.model_dump() for a in rule_data.actions]),
        conditions=rule_data.conditions.model_dump() if rule_data.conditions else None,
        description=rule_data.description,
        priority=rule_data.priority,
        cooldown_seconds=rule_data.cooldown_seconds,
        max_triggers_per_hour=rule_data.max_triggers_per_hour,
        created_by=current_user.id,
    )
    return _rule_to_response(rule)


@router.get("/{rule_id}", response_model=AutomationRuleResponse)
async def get_automation_rule(
    rule_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> Any:
    """Get a specific automation rule."""
    _require_admin(current_user)

    # Read from DB rather than the engine's in-memory ``_rules`` cache.
    # The cache is process-global and only updates ``trigger_count`` /
    # ``last_triggered`` on the in-memory dataclass — the DB row has
    # the authoritative count (persisted in ``_execute_rule``). Reading
    # from cache here meant the rule-detail page always showed
    # ``trigger_count=0`` no matter how many times the rule fired.
    org_id = current_user.organization_id
    q = select(AutomationRuleRecord).where(AutomationRuleRecord.id == rule_id)
    if not is_unscoped_superuser(current_user):  # scope-aware
        q = q.where(AutomationRuleRecord.organization_id == org_id)
    record = (await session.execute(q)).scalar_one_or_none()
    if not record:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Rule not found")
    paused = await AutomationService(db=session, engine=automation_engine).paused_rule_ids(
        [record.id]
    )
    return _record_to_response(record, paused)


@router.patch("/{rule_id}", response_model=AutomationRuleResponse)
async def update_automation_rule(
    rule_id: UUID,
    rule_data: AutomationRuleUpdate,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> Any:
    """Update an automation rule."""
    _require_admin(current_user)
    _refuse_unsupported(rule_data.trigger_type, rule_data.actions)

    service = AutomationService(db=session, engine=automation_engine)

    updates = rule_data.model_dump(exclude_unset=True)
    if "actions" in updates and rule_data.actions:
        # A webhook address the reply hid comes back as its mask: the stored one is kept.
        # Read with the row held as the save below holds it (a run's key-share lock does
        # not wait on it), so an edit committed meanwhile is the one compared with.
        stored = (
            await session.execute(
                select(AutomationRuleRecord.actions)
                .where(
                    AutomationRuleRecord.id == rule_id,
                    tenant_filter(AutomationRuleRecord, current_user),
                )
                .with_for_update(key_share=True)
            )
        ).scalar_one_or_none()
        if stored is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Rule not found")
        if holds_sealed_text([a.params for a in rule_data.actions]):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=SEALED_TEXT_REFUSED
            )
        updates["actions"] = _sealed_actions(
            _actions_to_store([a.model_dump() for a in rule_data.actions], stored, rule_id)
        )
    if "conditions" in updates and rule_data.conditions:
        updates["conditions"] = rule_data.conditions.model_dump()

    # Whoever saves the rule is its author from then on: a rule paused because its
    # author lost the right to edit it runs again as the one who saved it.
    try:
        rule = await service.update_rule(
            rule_id,
            organization_id=current_user.organization_id,
            updated_by=current_user.id,
            **updates,
        )
    except RuleNamesNoEventError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, detail=reply_text(exc)) from exc
    if not rule:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Rule not found")

    return _rule_to_response(rule)


@router.delete("/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_automation_rule(
    rule_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> None:
    """Delete an automation rule."""
    _require_admin(current_user)

    service = AutomationService(db=session, engine=automation_engine)
    try:
        deleted = await service.delete_rule(rule_id, organization_id=current_user.organization_id)
    except RuleHasUnfinishedRunsError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, detail=reply_text(exc))
    if not deleted:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Rule not found")


# =============================================================================
# Rule Status
# =============================================================================


@router.post("/{rule_id}/enable", status_code=status.HTTP_204_NO_CONTENT)
async def enable_automation_rule(
    rule_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> None:
    """Enable an automation rule."""
    _require_admin(current_user)
    service = AutomationService(db=session, engine=automation_engine)
    if not await service.enable_rule(rule_id, organization_id=current_user.organization_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Rule not found")


@router.post("/{rule_id}/disable", status_code=status.HTTP_204_NO_CONTENT)
async def disable_automation_rule(
    rule_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> None:
    """Disable an automation rule."""
    _require_admin(current_user)
    service = AutomationService(db=session, engine=automation_engine)
    if not await service.disable_rule(rule_id, organization_id=current_user.organization_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Rule not found")


# =============================================================================
# Manual Trigger & Per-Rule Executions
# =============================================================================


@router.post("/{rule_id}/trigger", response_model=RuleExecutionResponse)
async def trigger_automation_rule(
    rule_id: UUID,
    trigger_request: TriggerRuleRequest,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> Any:
    """Manually trigger an automation rule."""
    _require_admin(current_user)

    service = AutomationService(db=session, engine=automation_engine)
    try:
        execution = await service.trigger_rule(
            rule_id, trigger_request.data, organization_id=current_user.organization_id
        )
    except RuleAuthorCannotEditError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, detail=reply_text(exc)) from exc

    if not execution:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Rule not found")

    return RuleExecutionResponse(
        id=str(execution.id),
        rule_id=str(execution.rule_id),
        triggered_at=execution.triggered_at.isoformat(),
        success=execution.success,
        error=reply_text(execution.error),
        duration_ms=execution.duration_ms,
        actions_executed=[
            {
                "action_type": ar.action_type.value
                if hasattr(ar.action_type, "value")
                else str(ar.action_type),
                "success": ar.success,
                "error": reply_text(ar.error),
                "execution_time_ms": ar.execution_time_ms,
            }
            for ar in execution.actions_executed
        ],
    )


@router.get("/{rule_id}/executions")
async def get_rule_executions(
    rule_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
    page: int = Query(1, ge=1),
    per_page: int = Query(20, ge=1, le=100),
) -> Any:
    """Get execution history for a specific rule."""
    _require_admin(current_user)

    # B-1: scope by org so admins cannot enumerate executions of foreign rules
    org_id = current_user.organization_id

    # Previously this endpoint returned 200 with ``{items:[],total:0}``
    # for foreign / non-existent rule_ids — operators couldn't tell
    # "rule has no execution history" from "I typo'd the UUID". Match
    # the pattern from /enterprise/devices/{id}/config-versions: 404
    # if the rule doesn't exist in the caller's org.
    rule_check = await session.execute(
        select(AutomationRuleRecord.id).where(
            AutomationRuleRecord.id == rule_id,
            AutomationRuleRecord.organization_id == org_id,
        )
    )
    if rule_check.scalar_one_or_none() is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Rule not found")

    count_q = (
        select(func.count())
        .select_from(AutomationExecutionRecord)
        .where(
            AutomationExecutionRecord.rule_id == rule_id,
            AutomationExecutionRecord.organization_id == org_id,
        )
    )
    total = (await session.execute(count_q)).scalar() or 0
    pages = max(1, math.ceil(total / per_page))
    offset = (page - 1) * per_page

    rows = (
        (
            await session.execute(
                select(AutomationExecutionRecord)
                .where(
                    AutomationExecutionRecord.rule_id == rule_id,
                    AutomationExecutionRecord.organization_id == org_id,
                )
                .order_by(AutomationExecutionRecord.triggered_at.desc())
                .offset(offset)
                .limit(per_page)
            )
        )
        .scalars()
        .all()
    )

    return {
        "items": [_exec_to_dict(r) for r in rows],
        "total": total,
        "page": page,
        "per_page": per_page,
        "pages": pages,
    }
