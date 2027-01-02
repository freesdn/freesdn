# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Automation Service
=================================

Rule-based automation engine for network operations.

Features:
- Event-triggered automation
- Scheduled tasks
- Condition evaluation
- Action chains
- Rate limiting and throttling
"""

import asyncio
import contextlib
import hashlib
import json
import logging
import math
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Coroutine
from contextvars import ContextVar
from copy import deepcopy
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any, TypeVar, Union, cast
from uuid import UUID, uuid4

from app.core.task_time_limit import time_limit_in
from app.core.url_secrets import reply_text

logger = logging.getLogger(__name__)


# =============================================================================
# Enums
# =============================================================================


class TriggerType(StrEnum):
    """Types of automation triggers."""

    EVENT = "event"  # Triggered by system events
    SCHEDULE = "schedule"  # Cron-like schedule
    WEBHOOK = "webhook"  # External webhook
    MANUAL = "manual"  # Manual trigger
    THRESHOLD = "threshold"  # Metric threshold crossed


# Trigger types that have a LIVE driver. EVENT rules fire from the event bus
# (the engine subscribes on rule load); MANUAL rules fire via
# ``POST /automation/rules/{id}/trigger``. SCHEDULE / WEBHOOK / THRESHOLD have
# no driver yet, so they are neither offered to the UI nor accepted at rule
# creation — honest: never expose a trigger that would silently never fire.
IMPLEMENTED_TRIGGER_TYPES: frozenset[TriggerType] = frozenset(
    {TriggerType.EVENT, TriggerType.MANUAL}
)


class ActionType(StrEnum):
    """Types of automation actions."""

    # Device actions
    DEVICE_REBOOT = "device.reboot"
    DEVICE_POE_CYCLE = "device.poe_cycle"
    DEVICE_LOCATE = "device.locate"
    DEVICE_CONFIG = "device.config"

    # Camera actions (close the automation loop — rules can ACT on cameras,
    # not just be triggered by camera.alert.* events). Map 1:1 to Hikvision
    # adapter capabilities that already exist.
    CAMERA_PTZ = "camera.ptz"  # move / goto preset
    CAMERA_SNAPSHOT = "camera.snapshot"  # capture a still (for alert annotation)
    CAMERA_MOTION_DETECTION = "camera.motion_detection"  # enable/disable + sensitivity
    CAMERA_REBOOT = "camera.reboot"  # reboot the camera/NVR

    # Network actions
    NETWORK_BLOCK_CLIENT = "network.block_client"
    NETWORK_UNBLOCK_CLIENT = "network.unblock_client"
    NETWORK_QUARANTINE = "network.quarantine"

    # Alert actions
    ALERT_CREATE = "alert.create"
    ALERT_RESOLVE = "alert.resolve"

    # Notification actions
    NOTIFY_EMAIL = "notify.email"
    NOTIFY_WEBHOOK = "notify.webhook"
    NOTIFY_SLACK = "notify.slack"
    NOTIFY_IN_APP = "notify.in_app"

    # System actions
    SCRIPT_RUN = "script.run"
    API_CALL = "api.call"
    DELAY = "delay"

    # LLM actions (requires LLM governance)
    LLM_CLASSIFY = "llm.classify"
    LLM_EXTRACT = "llm.extract"
    LLM_SUMMARIZE = "llm.summarize"

    # Fabric operation — invoke ANY native catalog Operation (the universal
    # app-interconnect). The op is selected by params["operation_id"]; writes
    # STAGE through the dual-gate (never auto-applied). One additive enum member
    # converges the automation action plane onto the Fabric registry.
    FABRIC_OPERATION = "fabric.operation"


class ConditionOperator(StrEnum):
    """Operators for condition evaluation."""

    EQUALS = "eq"
    NOT_EQUALS = "ne"
    GREATER_THAN = "gt"
    GREATER_EQUAL = "gte"
    LESS_THAN = "lt"
    LESS_EQUAL = "lte"
    CONTAINS = "contains"
    NOT_CONTAINS = "not_contains"
    MATCHES = "matches"  # Regex
    IN = "in"
    NOT_IN = "not_in"
    EXISTS = "exists"
    NOT_EXISTS = "not_exists"


class RuleStatus(StrEnum):
    """Automation rule status."""

    ACTIVE = "active"
    PAUSED = "paused"
    DISABLED = "disabled"
    ERROR = "error"


# =============================================================================
# Exceptions
# =============================================================================


class AutomationError(Exception):
    """Base automation error."""

    pass


class RuleEvaluationError(AutomationError):
    """Rule evaluation failed."""

    pass


class ActionExecutionError(AutomationError):
    """Action execution failed."""

    pass


class ThrottleError(AutomationError):
    """Action throttled."""

    pass


#: The roles that may edit automation rules (the Automation page's gate,
#: ``is_unscoped_org_admin``): within the rule's organization, a super admin anywhere.
AUTOMATION_EDITOR_ROLES: tuple[str, ...] = ("org_admin", "admin", "super_admin")
#: Why a rule is paused, for the UI to translate, and the same in English.
AUTHOR_CANNOT_EDIT = "author_cannot_edit"
AUTHOR_CANNOT_EDIT_TEXT = "its author can no longer edit automation rules"
#: Why no event starts a rule whose stored conditions cannot be read (E481).
CONDITIONS_UNREADABLE = "conditions_unreadable"
CONDITIONS_UNREADABLE_TEXT = "its conditions cannot be read, so it matches no event"


def _rule_author(rule: Any) -> UUID | None:
    """Who a rule acts as: whoever saved it last, else its creator."""
    return getattr(rule, "updated_by", None) or getattr(rule, "created_by", None)


def author_may_edit_rules(record: Any) -> Any:
    """SQL, for ``record`` (the rule model or an alias of it): the rule's author may
    still edit automation rules of its organization, or no one authored it.

    A rule acted as its author after they were deactivated, deleted, demoted or moved
    to another organization (SORT row 92); such a rule is paused until an
    administrator saves it again, and takes it over. A rule no one authored (sample
    data, an import) is not paused, as for alert rules (G05-4)."""
    from sqlalchemy import exists, func, or_, select

    from app.models.core import User

    author = func.coalesce(record.updated_by, record.created_by)
    return or_(
        author.is_(None),
        exists(
            select(User.id).where(
                User.id == author,
                User.deleted_at.is_(None),
                User.is_active.is_(True),
                User.role.in_(AUTOMATION_EDITOR_ROLES),
                # The author's organization is the rule's: a rule is saved only in the
                # editor's own, a super administrator's included.
                User.organization_id == record.organization_id,
            )
        ),
    )


class RuleAuthorCannotEditError(AutomationError):
    """A paused rule is not run by hand either: it would act as an author who may no
    longer edit automation rules (SORT row 92). The message is safe to show (a 409)."""

    def __init__(self) -> None:
        super().__init__(
            f"This rule is paused: {AUTHOR_CANNOT_EDIT_TEXT}. Save it to take it over "
            "as its author, then run it."
        )


class RuleNamesNoEventError(AutomationError):
    """An edit of the trigger would leave an event rule without an event, and it would
    never run (E973)."""

    def __init__(self) -> None:
        super().__init__(
            "an event-triggered rule requires trigger_config.event_pattern (for example "
            "'device.status.changed', 'alert.*', or '*' for every event)"
        )


class RuleHasUnfinishedRunsError(AutomationError):
    """A rule whose runs are still under way or still being recorded is not deleted:
    a run whose actions ran would never reach the history.
    Its finished runs outlive it (kept for :data:`RUN_KEEP_FINISHED`), so a redelivery
    of an event it ran on is still known. The message is safe to show (a 409)."""

    def __init__(self, unfinished: int) -> None:
        self.unfinished = unfinished
        super().__init__(
            f"{unfinished} run(s) of this rule are still under way or being recorded. "
            "Disable the rule so that it starts no new run, and delete it once they "
            "end: a delayed action waits out its delay first."
        )


# =============================================================================
# Conditions
# =============================================================================

#: The form of a condition group, shown where another one is refused.
CONDITIONS_FORM = (
    'Conditions have this form: {"logic": "and", "conditions": [{"field": "vendor", '
    '"operator": "eq", "value": "omada"}]}. Leave them out to match every event.'
)


@dataclass
class Condition:
    """
    Condition for rule evaluation.

    Evaluates to true/false based on event data.
    """

    field: str  # Dot notation field path
    operator: ConditionOperator
    value: Any

    def evaluate(self, data: dict[str, Any]) -> bool:
        """Evaluate condition against data."""
        field_value = self._get_field_value(data, self.field)

        # Existence checks
        if self.operator == ConditionOperator.EXISTS:
            return field_value is not None
        if self.operator == ConditionOperator.NOT_EXISTS:
            return field_value is None

        if field_value is None:
            return False

        # Comparison operations
        match self.operator:
            case ConditionOperator.EQUALS:
                return bool(field_value == self.value)
            case ConditionOperator.NOT_EQUALS:
                return bool(field_value != self.value)
            case ConditionOperator.GREATER_THAN:
                return bool(field_value > self.value)
            case ConditionOperator.GREATER_EQUAL:
                return bool(field_value >= self.value)
            case ConditionOperator.LESS_THAN:
                return bool(field_value < self.value)
            case ConditionOperator.LESS_EQUAL:
                return bool(field_value <= self.value)
            case ConditionOperator.CONTAINS:
                return self.value in str(field_value)
            case ConditionOperator.NOT_CONTAINS:
                return self.value not in str(field_value)
            case ConditionOperator.MATCHES:
                # SECURITY: Use safe_regex to prevent ReDoS
                from app.core.security_utils import safe_regex

                try:
                    compiled = safe_regex(self.value, timeout_hint="condition pattern")
                    # Cap the matched input length: stdlib `re` has no execution
                    # timeout, and the safe_regex blocklist can't catch every
                    # catastrophic-backtracking pattern (e.g. (a+)+b). Bounding the
                    # input to 4 KB bounds the worst-case backtracking work so a
                    # crafted pattern can't hang the (synchronous) event loop in
                    # the automation engine.
                    return bool(compiled.match(str(field_value)[:4096]))
                except ValueError:
                    return False
            case ConditionOperator.IN:
                return field_value in self.value
            case ConditionOperator.NOT_IN:
                return field_value not in self.value
            case _:
                return False

    def _get_field_value(self, data: dict[str, Any], path: str) -> Any:
        """Extract value using dot notation path."""
        parts = path.split(".")
        current = data

        for part in parts:
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                return None
        return current

    def to_dict(self) -> dict[str, Any]:
        return {
            "field": self.field,
            "operator": self.operator.value,
            "value": self.value,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Condition":
        if not isinstance(data, dict) or not isinstance(data.get("field"), str):
            raise ValueError(f'A condition needs a "field". {CONDITIONS_FORM}')
        try:
            operator = ConditionOperator(str(data.get("operator")))
        except ValueError:
            raise ValueError(
                f'The "operator" of a condition is one of {", ".join(ConditionOperator)}.'
            ) from None
        if "value" not in data and operator not in (
            ConditionOperator.EXISTS,
            ConditionOperator.NOT_EXISTS,
        ):
            raise ValueError(f'A condition needs a "value". {CONDITIONS_FORM}')
        return cls(field=data["field"], operator=operator, value=data.get("value"))


@dataclass
class ConditionGroup:
    """Group of conditions with AND/OR logic."""

    conditions: list[Union[Condition, "ConditionGroup"]]
    logic: str = "and"  # "and" or "or"
    #: What is stored, when it cannot be read as a group: it matches nothing.
    unreadable: Any = None

    def evaluate(self, data: dict[str, Any]) -> bool:
        """Evaluate all conditions in the group.

        A group with none matches nothing. It matched everything, so conditions in a form
        nobody reads ({"all": [...]}) ran their steps on every event (E481). No conditions
        at all is no group: the caller asks nothing then."""
        if not self.conditions:
            return False

        results = [c.evaluate(data) for c in self.conditions]

        if self.logic == "and":
            return all(results)
        return any(results)

    def to_dict(self) -> dict[str, Any]:
        if self.unreadable is not None:
            return cast(dict[str, Any], self.unreadable)
        return {
            "logic": self.logic,
            "conditions": [c.to_dict() for c in self.conditions],
        }

    @staticmethod
    def asks_nothing(data: Any) -> bool:
        """No conditions, so every event: nothing, or a group with an empty list, as a form
        without any sends it. Inside another group an empty one is still a mistake."""
        return not data or (
            isinstance(data, dict)
            and data.get("conditions") == []
            and data.keys() <= {"logic", "conditions"}
        )

    @classmethod
    def problem(cls, data: Any) -> str | None:
        """Why stored conditions cannot be read; None when they can, or are none."""
        if cls.asks_nothing(data):
            return None
        try:
            cls.from_dict(data)
        except ValueError as exc:
            return str(exc)
        return None

    @classmethod
    def stored(cls, data: Any) -> "ConditionGroup | None":
        """A saved rule's conditions. Ones that cannot be read match nothing, and the rule
        can still be shown, disabled and corrected (E481)."""
        if cls.asks_nothing(data):
            return None
        if cls.problem(data) is not None:
            return cls(conditions=[], unreadable=data)
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: dict[str, Any], _depth: int = 0) -> "ConditionGroup":
        """Read a group; ValueError, with the form it needs, for anything else."""
        # A-8: Limit recursion depth to prevent stack overflow from deeply-nested
        # user-supplied condition trees (max 10 nesting levels is more than enough).
        _MAX_DEPTH = 10
        if _depth > _MAX_DEPTH:
            raise ValueError(
                f"ConditionGroup nesting exceeds maximum depth ({_MAX_DEPTH}). "
                "Simplify the condition tree."
            )
        items = data.get("conditions") if isinstance(data, dict) else None
        if not isinstance(items, list) or not items:
            raise ValueError(f'A group needs a "conditions" list with entries. {CONDITIONS_FORM}')
        logic = data.get("logic", "and")
        if logic not in ("and", "or"):
            raise ValueError(f'The "logic" of a group is "and" or "or". {CONDITIONS_FORM}')
        conditions: list[Condition | ConditionGroup] = []
        for item in items:
            if isinstance(item, dict) and ("logic" in item or "conditions" in item):
                conditions.append(cls.from_dict(item, _depth=_depth + 1))
            else:
                conditions.append(Condition.from_dict(item))
        return cls(conditions=conditions, logic=logic)


# =============================================================================
# Actions
# =============================================================================


@dataclass
class Action:
    """Automation action configuration."""

    action_type: ActionType
    params: dict[str, Any] = field(default_factory=dict)
    delay_seconds: int = 0
    continue_on_error: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "action_type": self.action_type.value,
            "params": self.params,
            "delay_seconds": self.delay_seconds,
            "continue_on_error": self.continue_on_error,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Action":
        return cls(
            action_type=ActionType(data["action_type"]),
            params=data.get("params", {}),
            delay_seconds=data.get("delay_seconds", 0),
            continue_on_error=data.get("continue_on_error", True),
        )


@dataclass
class ActionResult:
    """Result of an action execution."""

    success: bool
    action_type: ActionType
    execution_time_ms: float = 0
    output: dict[str, Any] | None = None
    error: str | None = None
    # Authority refusals stop the entire chain even when an action permits errors.
    stop_chain: bool = False


# =============================================================================
# Rules
# =============================================================================


@dataclass
class AutomationRule:
    """Automation rule definition."""

    id: UUID
    name: str
    description: str | None
    organization_id: UUID
    trigger_type: TriggerType
    trigger_config: dict[str, Any]
    conditions: ConditionGroup | None
    actions: list[Action]
    status: RuleStatus = RuleStatus.ACTIVE
    priority: int = 0
    cooldown_seconds: int = 60
    max_triggers_per_hour: int = 100
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime | None = None
    last_triggered: datetime | None = None
    trigger_count: int = 0
    # The rule AUTHOR. Threaded into action execution as actor_id so a
    # fabric.operation re-checks the author's CURRENT permission at fire time.
    # Without it actor_id is None and every fabric.operation rule fails closed.
    created_by: UUID | None = None
    # Who saved it last, its author from then on (SORT row 92): see _rule_author.
    updated_by: UUID | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": str(self.id),
            "name": self.name,
            "description": self.description,
            "organization_id": str(self.organization_id),
            "trigger_type": self.trigger_type.value,
            "trigger_config": self.trigger_config,
            "conditions": self.conditions.to_dict() if self.conditions else None,
            "actions": [a.to_dict() for a in self.actions],
            "status": self.status.value,
            "priority": self.priority,
            "cooldown_seconds": self.cooldown_seconds,
            "max_triggers_per_hour": self.max_triggers_per_hour,
        }


@dataclass
class RuleExecution:
    """Record of a rule execution."""

    id: UUID
    rule_id: UUID
    triggered_at: datetime
    trigger_data: dict[str, Any]
    actions_executed: list[ActionResult]
    success: bool
    error: str | None = None
    duration_ms: float = 0


# =============================================================================
# Automation Engine
# =============================================================================

# A-2: Lua script for atomic sliding-window rate limit check.
# Redis executes Lua scripts as a single atomic unit — no other command
# can interleave between ZREMRANGEBYSCORE, ZCARD, and ZADD.  This closes
# the TOCTOU race where two concurrent workers both read count < limit and
# both insert, exceeding max_triggers_per_hour.
#
# Args: KEYS[1]=sorted-set key, ARGV[1]=window_start_ts, ARGV[2]=now_ts,
#       ARGV[3]=max_count, ARGV[4]=expire_seconds, ARGV[5]=unique attempt member
# Returns: 1 if the call is allowed (entry added), 0 if throttled.
_THROTTLE_LUA_SCRIPT = """
local key = KEYS[1]
local window_start = tonumber(ARGV[1])
local now_ts = tonumber(ARGV[2])
local max_count = tonumber(ARGV[3])
local expire_secs = tonumber(ARGV[4])

redis.call('ZREMRANGEBYSCORE', key, '-inf', window_start)
local count = redis.call('ZCARD', key)
if count < max_count then
    redis.call('ZADD', key, now_ts, ARGV[5])
    redis.call('EXPIRE', key, expire_secs)
    return 1
end
return 0
"""


#: An automation's alert raised again within this many seconds is counted on the open one
#: (the alert rules' default window, as for a plugin's alerts).
_ALERT_DEDUPE_WINDOW_SECONDS = 3600


def _automation_alert_lock_key(org_id: Any, name: str) -> int:
    """The key of the transaction lock the alerts of an organization's system rule
    ``name`` are raised under: 64 bits of a hash, in a namespace of its own, so it never
    meets another lock."""
    digest = hashlib.blake2b(
        f"freesdn.automation-alert.{org_id}.{name}".encode(), digest_size=8
    ).digest()
    return int.from_bytes(digest, "big", signed=True)


#: Fields of an event's payload that do not say what the event is about: whose it is, who
#: did it, through which controller login, and what is new in every event about one thing
#: (one line of a log, one run). An alert's id is one of them: an automation that raises an
#: alert when an alert fires would otherwise raise one about its own, without end.
_NOT_THE_SUBJECT = frozenset(
    {
        "organization_id",
        "user_id",
        "actor_id",
        "adapter_id",
        "alert_id",
        "event_id",
        "job_id",
        "task_id",
        "execution_id",
        "backup_id",
        "security_event_id",
    }
)
#: Fields that tell apart what has no id of its own: a firewall's gateway, a cluster's
#: node, a storage's pool, a client, an overlay peer, a phone's extension, the metric a
#: policy lost, the kind of a camera's or an agent's alert.
_SUBJECT_NAMES = frozenset(
    {
        "gateway",
        "node",
        "pool",
        "device_mac",
        "client_mac",
        "mac_address",
        "address",
        "source_ip",
        "ip_address",
        "hostname",
        "ssid",
        "extension",
        "queue_name",
        "violated_metric",
        "event_type",
        "type",
    }
)


#: The key a run's recorded trigger (``trigger_wire``) carries its event's type under,
#: taken off again before an action receives it (:meth:`_trigger_payload`).
_WIRE_EVENT_TYPE = "__event_type__"

#: Where and of what kind, not what: a payload that names no more than these is told
#: apart by all of it.
_NOT_ENOUGH = frozenset({"site_id", "event_type", "type"})


def _event_subject(trigger: Any) -> str:
    """What the event that ran the rule is about, for telling two alerts apart (E126).

    Only the device or the site was read, and most events name neither: a camera's has
    its camera and site, a VPN connection's its connection. A second camera of the site
    going offline within the hour was counted on the first one's alert, with no alert and
    no announcement of its own. Every id the payload carries counts, so an event of a
    module or a plugin not known here is told apart too, and one that names nothing known
    by the whole payload: an alert too many is better than one never seen. A payload that
    names its organization only is about the organization."""
    if not isinstance(trigger, dict):
        return ""
    named = {
        key: str(value)
        for key, value in trigger.items()
        if isinstance(value, str | int | UUID)
        and value != ""
        and key not in _NOT_THE_SUBJECT
        and (str(key).endswith(("_id", "_uuid")) or key in _SUBJECT_NAMES)
    }
    if not named.keys() - _NOT_ENOUGH and not trigger.get("organization_id"):
        named = trigger
    return json.dumps(named, sort_keys=True, default=str) if named else ""


async def _alert_subject(db: Any, org_id: Any, trigger: Any) -> tuple[Any, Any]:
    """The device and site an automation's alert is about, as the event that ran the rule
    names them: its device, and that device's site; without one, its site (E126).

    An event's payload is not proof of ownership: either is used only when it belongs to
    the rule's organization and is not deleted. One that does not leaves the alert
    without it; it is raised all the same."""
    from types import SimpleNamespace

    from sqlalchemy import select

    from app.core.tenancy import tenant_filter
    from app.models.core import Site
    from app.models.devices import Device

    def _named(key: str) -> UUID | None:
        try:
            return UUID(str(trigger[key])) if trigger.get(key) else None
        except ValueError:
            return None

    if not isinstance(trigger, dict):
        return None, None
    owner = SimpleNamespace(organization_id=UUID(str(org_id)), is_site_limited=False)
    device_id, site_id = _named("device_id"), _named("site_id")
    if device_id is not None:
        found = (
            await db.execute(
                select(Device.id, Device.site_id)
                .join(Site, Device.site_id == Site.id)
                .where(
                    Device.id == device_id,
                    tenant_filter(Site, owner),
                    Device.alive(),
                    Site.alive(),
                )
            )
        ).one_or_none()
        if found is not None:
            return found.id, found.site_id
    if site_id is not None:
        site_id = await db.scalar(
            select(Site.id).where(Site.id == site_id, tenant_filter(Site, owner), Site.alive())
        )
    return None, site_id


async def _default_message(db: Any, org_id: Any, context: dict[str, Any]) -> tuple[str, str]:
    """The title and the text of a message whose action brings none of its own: the
    rule's name, and one line with the rule, the event that ran it and the device and
    site it is about. The Automation page makes actions without a text, and their
    messages went out as "Automation Notification" with nothing under it (E964).

    Names read from the rule's organization, never the event's payload: it can hold
    private fields."""
    from sqlalchemy import select

    from app.models.core import Site
    from app.models.devices import Device

    rule_name = " ".join(str(context.get("rule_name") or "").split())
    line = f'Automation rule "{rule_name}" ran' if rule_name else "An automation rule ran"
    if event_type := context.get("event_type"):
        line += f" on {event_type}"
    device_id, site_id = await _alert_subject(db, org_id, context.get("trigger_data"))
    device = site = None
    if device_id is not None:
        device = await db.scalar(select(Device.name).where(Device.id == device_id, Device.alive()))
    if site_id is not None:
        site = await db.scalar(select(Site.name).where(Site.id == site_id, Site.alive()))
    about = [f"{what} {name}" for what, name in (("device", device), ("site", site)) if name]
    if about:
        line += f" ({', '.join(about)})"
    return rule_name or "Automation notification", " ".join(f"{line}.".split())


async def _system_alert_rule_id(
    db: Any,
    org_id: Any,
    *,
    name: str = "__automation_alerts",
    description: str = "System rule owning alerts raised by the automation engine.",
) -> Any:
    """The system AlertRule that owns automation-generated alerts, or those another part
    of FreeSDN raises itself (``name``).

    Looked up under a lock held to the end of the caller's transaction: two alerts
    raised at once, an organization's first, each made a rule of its own, and from then
    on every "Create alert" action failed on finding two (E127). An organization that
    has two already uses its oldest. The caller looks for an open alert to count on
    under the same lock, so two raises at once make one alert (E126).

    ``Alert.rule_id`` is NOT NULL because an alert normally belongs to the
    alert rule that raised it. An automation rule is a different thing entirely,
    so there is no natural rule to point at -- and omitting it makes the insert
    fail outright, which is what ``alert.create`` did.

    One system rule per organization, created on first use, mirroring what
    ``PluginSettingsSDK``'s sibling does for plugin-generated alerts.
    """
    from sqlalchemy import func, select

    from app.models.alert_rules import AlertRule

    await db.execute(select(func.pg_advisory_xact_lock(_automation_alert_lock_key(org_id, name))))
    existing = await db.execute(
        select(AlertRule.id)
        .where(
            AlertRule.organization_id == org_id,
            AlertRule.name == name,
            AlertRule.is_system.is_(True),
            # A soft-deleted system rule must not be reused: alerts would hang
            # off a row the rest of the platform treats as gone. Recreating is
            # safe -- the name carries no unique constraint.
            AlertRule.alive(),
        )
        .order_by(AlertRule.created_at, AlertRule.id)
        .limit(1)
    )
    rule_id = existing.scalar_one_or_none()
    if rule_id:
        return rule_id

    rule = AlertRule(
        organization_id=org_id,
        name=name,
        description=description,
        rule_type="custom",
        status="active",
        severity="warning",
        is_system=True,
        conditions={},
    )
    db.add(rule)
    await db.flush()
    return rule.id


class AutomationEngine:
    """
    Rule-based automation engine.

    Evaluates rules against events and executes actions.
    """

    def __init__(self) -> None:
        self._rules: dict[UUID, AutomationRule] = {}
        self._action_handlers: dict[ActionType, Callable[..., Awaitable[Any]]] = {}
        self._event_subscriptions: dict[str, list[UUID]] = {}
        # rule_id -> name, for event rules that named no pattern
        self._unsubscribed_rules: dict[UUID, str] = {}
        # Latest coordination refusal on this worker. This is not an execution
        # record or durable fleet-wide history, and contains no event payload.
        self._coordination_blocks: dict[UUID, dict[str, str]] = {}
        self._lock = asyncio.Lock()  # protects _rules, _action_handlers, _event_subscriptions
        self._running = False
        self._subscription_id: str | None = None  # event bus subscription handle
        self._redis = None  # A-1: shared pool, created lazily on first use
        # Register built-in action handlers
        self._register_builtin_handlers()

        # Register LLM action handlers
        try:
            from app.services.automation_llm import register_llm_handlers

            register_llm_handlers(self)
        except Exception as e:
            logger.debug("LLM handlers not registered: %s", e)

    @property
    def unsubscribed_rules(self) -> dict[Any, str]:
        """Event rules that name no pattern, so they fire on nothing.

        Surfaced rather than only logged: "my rule does not fire" and "my rule
        fires on everything" are the two failure modes here, and an operator
        cannot tell either from the rule list.
        """
        return dict(self._unsubscribed_rules)

    def coordination_blocks(self, organization_id: UUID | None) -> list[dict[str, str]]:
        """Return only this organization's active rules refused on this worker."""
        if organization_id is None:
            return []
        return [
            {"rule_id": str(rule_id), **details}
            for rule_id, details in self._coordination_blocks.items()
            if (rule := self._rules.get(rule_id)) is not None
            and rule.organization_id == organization_id
            and rule.status == RuleStatus.ACTIVE
        ]

    def _coordination_refused(self, rule: AutomationRule, reason: str) -> None:
        previous = self._coordination_blocks.get(rule.id)
        if previous is None or previous["reason"] != reason:
            self._coordination_blocks[rule.id] = {
                "reason": reason,
                "since": datetime.now(UTC).isoformat(),
            }
            # Do not copy client exception strings, URLs or event data into logs.
            logger.warning("Automation rule %s refused: %s", rule.id, reason)

    def _register_builtin_handlers(self) -> None:
        """Register built-in action handlers for notifications and alerts."""

        def _context_org(params: dict[str, Any]) -> UUID | None:
            """The rule's organization, from the context the engine adds, never params."""
            org_raw = (params.get("__context__") or {}).get("organization_id")
            try:
                return UUID(str(org_raw)) if org_raw else None
            except ValueError:
                return None

        async def _message(
            db: Any, org_id: UUID, params: dict[str, Any], *titles: str
        ) -> tuple[str, str]:
            """The action's own title (the first of ``titles`` it has) and text; for each
            it does not bring, :func:`_default_message`'s."""
            title = next((str(params[key]) for key in titles if params.get(key)), "")
            body = str(params.get("body") or params.get("message") or "")
            if title and body:
                return title, body
            context = params.get("__context__") or {}
            default_title, default_body = await _default_message(db, org_id, context)
            return title or default_title, body or default_body

        async def _keep_deliveries(db: Any) -> None:
            """Commit the deliveries an action recorded: the delivery history showed nothing
            of what the rules sent. Best effort: the message is out, and a database that
            fails here does not make it a failed action."""
            try:
                await db.commit()
            except Exception as exc:
                if time_limit_in(exc):
                    raise
                logger.warning("The deliveries of an automation action were not recorded")

        # Email, Slack and webhook go through the organization's own notification
        # providers. A new NotificationService holds none: send() uses only the ones
        # loaded into it, so each of these actions answered "No provider configured
        # for channel: ..." on every run, whatever the Notifications page held (the
        # password reset mail had the same fault, lab 2026-12-10).

        async def _handle_notify_email(params: dict[str, Any]) -> dict[str, Any]:
            from app.db import async_session_factory
            from app.services.notification import NotificationChannel, NotificationService
            from app.services.notification_helpers import turned_off_by_user

            org_id = _context_org(params)
            if org_id is None:
                return {"success": False, "error": "no organization context"}
            to = params.get("to", params.get("recipient", ""))
            async with async_session_factory() as db:
                if off := await turned_off_by_user(db, NotificationChannel.EMAIL, to):
                    return {"success": True, "skipped": off[1]}
                svc = NotificationService(db)
                await svc.load_providers_from_db(organization_id=org_id)
                title, body = await _message(db, org_id, params, "title", "subject")
                result = await svc.send(
                    channel=NotificationChannel.EMAIL,
                    recipient=to,
                    title=title,
                    body=body,
                    organization_id=org_id,
                )
                await _keep_deliveries(db)
                return {"success": result.success, "error": result.final_error}

        async def _handle_notify_slack(params: dict[str, Any]) -> dict[str, Any]:
            from app.db import async_session_factory
            from app.services.notification import NotificationChannel, NotificationService

            org_id = _context_org(params)
            if org_id is None:
                return {"success": False, "error": "no organization context"}
            async with async_session_factory() as db:
                svc = NotificationService(db)
                await svc.load_providers_from_db(organization_id=org_id)
                title, body = await _message(db, org_id, params, "title")
                result = await svc.send(
                    channel=NotificationChannel.SLACK,
                    recipient=params.get("channel", params.get("recipient", "")),
                    title=title,
                    body=body,
                    organization_id=org_id,
                )
                await _keep_deliveries(db)
                return {"success": result.success, "error": result.final_error}

        async def _handle_notify_in_app(params: dict[str, Any]) -> dict[str, Any]:
            """Put a notification in a user's bell.

            The bell is a database row, not a delivery channel: this went through
            ``NotificationService.send``, which wants a configured provider for the
            channel, and there is none for in-app. Every run failed with "No provider
            configured for channel: in_app" (lab, 2026-12-10), including every rule
            the Automation page makes, whose default action this is, with no params.

            The user is ``params.user_id`` (or ``recipient``), else the rule's author.
            Either must belong to the rule's organization (from ``__context__``, never
            from params): ``create_in_app`` refuses anyone else.
            """
            from app.db import async_session_factory
            from app.services.notification import (
                NotificationChannel,
                NotificationError,
                NotificationService,
            )
            from app.services.notification_helpers import turned_off_by_user

            context = params.get("__context__", {})
            org_raw = context.get("organization_id")
            if not org_raw:
                return {"success": False, "error": "no organization context"}
            target = params.get("user_id") or params.get("recipient") or context.get("actor_id")
            if not target:
                return {
                    "success": False,
                    "error": "no user to notify: set user_id, or make the rule as a signed-in user",
                }
            try:
                user_id = UUID(str(target))
                org_id = UUID(str(org_raw))
            except ValueError:
                return {"success": False, "error": "user_id is not a user id"}

            async with async_session_factory() as db:
                if off := await turned_off_by_user(db, NotificationChannel.IN_APP, user_id):
                    return {"success": True, "skipped": off[1]}
                title, body = await _message(db, org_id, params, "title")
                try:
                    row = await NotificationService(db).create_in_app(
                        user_id=user_id,
                        title=title,
                        body=body,
                        organization_id=org_id,
                        data={"source": "automation", "rule_id": context.get("rule_id")},
                    )
                except NotificationError as exc:
                    return {"success": False, "error": reply_text(exc)}
            return {"success": True, "notification_id": row["id"]}

        async def _handle_notify_webhook(params: dict[str, Any]) -> dict[str, Any]:
            from app.core.channel_secrets import open_value
            from app.db import async_session_factory
            from app.services.notification import (
                NotificationChannel,
                NotificationService,
                WebhookProvider,
            )

            org_id = _context_org(params)
            if org_id is None:
                return {"success": False, "error": "no organization context"}
            # Stored sealed (R20): opened where it posts.
            url = str(open_value(params.get("url")) or "").strip()
            other = str(open_value(params.get("recipient")) or "").strip()
            if not url and other.lower().startswith(("http://", "https://")):
                url = other
            async with async_session_factory() as db:
                svc = NotificationService(db)
                if url:
                    # The rule's own address. It was handed on as a recipient, which a webhook
                    # provider does not read: the message went to the organization's webhook
                    # and the run said it was sent (E1622). That provider's headers and its
                    # signature stay with the provider (S4).
                    svc.register_provider(
                        NotificationChannel.WEBHOOK, WebhookProvider({"url": url})
                    )
                else:
                    await svc.load_providers_from_db(organization_id=org_id)
                title, body = await _message(db, org_id, params, "title")
                result = await svc.send(
                    channel=NotificationChannel.WEBHOOK,
                    recipient=url,
                    title=title,
                    body=body,
                    data=params.get("data"),
                    organization_id=org_id,
                )
                await _keep_deliveries(db)
                return {"success": result.success, "error": result.final_error}

        async def _handle_alert_create(params: dict[str, Any]) -> dict[str, Any]:
            from sqlalchemy import func, or_, select, update

            from app.models.alert_rules import Alert, AlertRule
            from app.services.alert_rules import (
                _fired_owed,
                lasting_suppression,
                suppressed_now,
            )

            # Closed apart: a stop once the alert is committed must not take the
            # action's known outcome away (G03-4).
            async with _session_closed_apart() as db:
                context = params.get("__context__", {})
                # SECURITY: ``organization_id`` /
                # ``device_id`` / ``site_id`` MUST come from context
                # (the rule's owning org), NOT from action params. The
                # params come from the rule's ``actions[].params`` blob
                # which any ORG_ADMIN can write — letting params win
                # over context meant a rule in org A could ``alert.
                # create`` into org B with a forged ``organization_id``.
                org_id = context.get("organization_id")
                if not org_id:
                    return {"success": False, "error": "no organization context"}

                # ``Alert.rule_id`` is NOT NULL: an alert belongs to the
                # ALERT rule that raised it, which an AUTOMATION rule is not.
                # This handler omitted it, so every ``alert.create`` action
                # ever written died on the constraint -- the action has never
                # worked. The plugin SDK solved the same problem by attaching a
                # system AlertRule, so do the same rather than invent a second
                # answer.
                rule_id = await _system_alert_rule_id(db, org_id)
                trigger = context.get("trigger_data")
                device_id, site_id = await _alert_subject(db, org_id, trigger)

                severity = params.get("severity", "warning")
                title = params.get("title", "Automation Alert")
                if (
                    isinstance(trigger, dict)
                    and trigger.get("alert_id")
                    and trigger.get("rule_id") == str(rule_id)
                    and trigger.get("title") == title
                ):
                    # The event is this very alert being fired: an automation that raises
                    # an alert when one fires hears of its own too (E126).
                    return {"success": True, "alert_id": str(trigger["alert_id"])}

                # ``fingerprint`` is NOT NULL too -- a second constraint this
                # handler never satisfied. Two independent NOT NULL violations
                # is as close to proof as it gets that ``alert.create`` had
                # never once run successfully.
                #
                # It is the alert dedup key, so derive it from what identifies
                # THIS alert rather than filling it with a random value: two
                # firings of the same rule with the same title should collapse
                # onto one alert, which is the behaviour the column exists for.
                # The same AUTOMATION rule, about the same thing: every
                # automation's alerts hang off one system rule, so keyed by that
                # one, two automations that keep the default title, or one
                # automation about two devices, would be one alert (E126).
                fingerprint = hashlib.sha256(
                    f"automation:{context.get('rule_id')}:{title}:{severity}"
                    f":{_event_subject(trigger)}".encode()
                ).hexdigest()[:64]

                # Raised again while it is open: counted, and not announced again, as
                # an alert rule's and a plugin's (E126). It was stored as a new alert
                # each time. Its row is locked, so one resolved meanwhile is not
                # counted on: a new alert is raised.
                now = datetime.now(UTC)
                open_alert = await db.scalar(
                    select(Alert.id)
                    .where(
                        Alert.rule_id == rule_id,
                        Alert.fingerprint == fingerprint,
                        Alert.status.in_(["firing", "acknowledged"]),
                        or_(
                            Alert.fired_at >= now - timedelta(seconds=_ALERT_DEDUPE_WINDOW_SECONDS),
                            suppressed_now(),
                        ),
                    )
                    .order_by(Alert.fired_at.desc(), Alert.id.desc())
                    .limit(1)
                    .with_for_update()
                )
                if open_alert is not None:
                    await db.execute(
                        update(Alert)
                        .where(Alert.id == open_alert)
                        .values(
                            occurrence_count=func.coalesce(Alert.occurrence_count, 1) + 1,
                            last_occurrence_at=now,
                        )
                        .execution_options(synchronize_session=False)
                    )
                    await db.commit()
                    return {"success": True, "alert_id": str(open_alert)}

                system_rule = await db.scalar(
                    select(AlertRule).where(AlertRule.id == rule_id, AlertRule.alive())
                )
                # Its id is given here, not read back after the commit: nothing is
                # awaited between the commit and the return (G03-4).
                alert_id = uuid4()
                alert = Alert(
                    id=alert_id,
                    organization_id=org_id,
                    rule_id=rule_id,
                    fingerprint=fingerprint,
                    severity=severity,
                    title=title,
                    message=params.get("message", "Alert created by automation engine"),
                    device_id=device_id,
                    site_id=site_id,
                    source="automation",
                    # Announced like any other alert: the ``alert.fired`` event, and
                    # the notification when the system rule has a channel turned on.
                    # Recorded with the alert, so the sweep makes one that a stop
                    # cut short (E126: it was never announced at all).
                    extra_metadata=_fired_owed(system_rule),
                    # Quiet for the rest of the time an operator suppressed the last
                    # one for, if that one resolved by itself (E128).
                    **await lasting_suppression(db, rule_id, fingerprint),
                )
                db.add(alert)
                await db.commit()
            _announce_apart(alert_id, fired=True)
            return {"success": True, "alert_id": str(alert_id)}

        async def _handle_alert_resolve(params: dict[str, Any]) -> dict[str, Any]:
            from app.db import async_session_factory
            from app.models.alert_rules import Alert
            from app.services.alert_rules import AlertRuleService

            # SECURITY: org-scope the resolve like alert.create / camera actions.
            # organization_id comes from __context__ (the rule's owning org), NEVER
            # from params. Without this an org-A rule could resolve ANY tenant's
            # alert by UUID — get_alert/resolve_alert are NOT org-filtered, while
            # the direct alert API enforces org. This path must match it.
            context = params.get("__context__", {})
            org_id = context.get("organization_id")
            alert_id = params.get("alert_id")
            if not alert_id:
                return {"success": False, "resolved": False, "error": "No alert_id provided"}
            if not org_id:
                return {"success": False, "resolved": False, "error": "no organization context"}
            aid = UUID(alert_id) if isinstance(alert_id, str) else alert_id
            db = async_session_factory()
            decided = False
            try:
                alert = await db.get(Alert, aid)
                if alert is None or str(alert.organization_id) != str(org_id):
                    decided = True
                    return {
                        "success": False,
                        "resolved": False,
                        "error": "alert not found in this organization",
                    }
                svc = AlertRuleService(db)
                result = await svc.resolve_alert(
                    aid,
                    # Automated resolution has no interactive user. The nullable
                    # FK records this honestly; an invented UUID violates it.
                    user_id=None,
                    note="Auto-resolved by automation engine",
                )
                if result is None:
                    decided = True
                    return {
                        "success": False,
                        "resolved": False,
                        "error": "alert already resolved or unavailable",
                    }
                await db.commit()
                decided = True
            finally:
                if decided:
                    # Decided (refused, or committed and acknowledged): nothing is
                    # awaited between this and the return, or a stop there (closing the
                    # session) would leave the action's outcome unknown and end the run.
                    # The session is closed apart.
                    _close_apart(db)
                else:
                    await db.close()
            # Its announcement is made apart too; one not made is the sweep's
            # (``deliver_pending_announcements``).
            _announce_apart(aid)
            return {"success": True, "resolved": True}

        async def _resolve_camera_for_action(
            db: Any,
            params: dict[str, Any],
            permission: str,
            access: str,
            *,
            whole_device: bool = False,
        ) -> Any:
            """Authorize the current rule author before opening a camera adapter.

            SECURITY: organization_id comes from __context__ (the rule's owning
            org), NEVER from params — same rule as alert.create. A rule can only
            act on cameras in its own org, even if params forge a camera_id.

            ``whole_device``: the action reaches the recorder behind the camera, and so
            its other cameras; it needs the right to change every one of them (E453).
            """
            from app.core.dependencies import CurrentUser, _get_user_by_id, _load_user_permissions
            from app.modules.cameras.api import _enforce_camera_access, _enforce_nvr_configure
            from app.modules.cameras.models import Camera

            context = params.get("__context__", {})
            org_id = context.get("organization_id")
            camera_id_str = params.get("camera_id")
            if not camera_id_str:
                return None, "camera_id required in action params"
            if not org_id:
                return None, "no organization context"
            actor_id = context.get("actor_id")
            if not actor_id:
                return None, "camera action requires a current rule author"
            try:
                from app.modules.enablement import is_module_explicitly_disabled

                # As the module's own routes, which answer 403: a rule went on moving and
                # restarting cameras after the module was switched off.
                if await is_module_explicitly_disabled(db, UUID(str(org_id)), "cameras"):
                    return None, "the 'cameras' module is disabled for this organization"
                # Resolve in this action's fresh session, including site grants.
                # Never accept identity or authorization supplied in action params.
                author = await _get_user_by_id(db, str(UUID(str(actor_id))))
                if (
                    author is None
                    or not author.is_active
                    or author.deleted_at is not None
                    or str(author.organization_id) != str(org_id)
                ):
                    return None, "camera action requires an active author in this organization"
                grants = author.site_access or []
                principal = CurrentUser(
                    author,
                    await _load_user_permissions(author),
                    accessible_site_ids={grant.site_id for grant in grants},
                    site_access_levels={grant.site_id: grant.access_level for grant in grants},
                )
                if not principal.has_permission(permission):
                    return None, "rule author no longer holds the required camera permission"
                cam = await db.get(
                    Camera, UUID(camera_id_str) if isinstance(camera_id_str, str) else camera_id_str
                )
                if (
                    cam is None
                    or str(cam.organization_id) != str(org_id)
                    or cam.deleted_at is not None
                ):
                    return None, "camera not found in this organization"
                if not principal.has_site_permission(permission, cam.site_id):
                    return None, "rule author lacks the required permission at this camera site"
                # Reuse the same site and per-camera/group grants as interactive
                # camera access. Lookup errors must not widen authority.
                await _enforce_camera_access(db, principal, cam.id, access)
                if whole_device and cam.nvr_id is not None:
                    await _enforce_nvr_configure(db, principal, cam.nvr_id)
                return cam, None
            except Exception:
                # DB/client errors can contain connection details. Refuse before
                # adapter creation without copying them into execution history.
                return None, "camera authorization denied or unavailable"

        async def _handle_camera_ptz(params: dict[str, Any]) -> dict[str, Any]:
            from app.core.controller_reach import live_action_scope

            # A task runs this: the move's hold on the read-only switch lasts the move,
            # not the task (RO-2). It is let go apart: a stop while it is handed back
            # must not take the move's known outcome away (G03-4).
            async with live_action_scope(release_apart=True):
                return await _camera_ptz(params)

        async def _camera_ptz(params: dict[str, Any]) -> dict[str, Any]:
            from app.adapters.apply_context import is_ptz_stop, refuse_live_action_now
            from app.adapters.exceptions import AdapterReadOnlyError
            from app.modules.cameras.api import _API_WRITE_FORCE, _get_adapter_for_camera
            from app.modules.cameras.ptz_limit import after_ptz_command, before_ptz_command

            action = params.get("ptz_action", params.get("action", "stop"))
            preset = params.get("preset")
            stopping = is_ptz_stop(action)
            try:
                # Read-only mode stops live device actions too (decided 2026-12-12):
                # before the camera is looked up or reached. A stop alone goes through
                # (decided 2026-12-17 night).
                if not stopping:
                    await refuse_live_action_now("PTZ move")
            except AdapterReadOnlyError as refused:
                return {"success": False, "error": reply_text(refused)}

            async with _session_closed_apart() as db:
                cam, err = await _resolve_camera_for_action(db, params, "cameras.ptz", "ptz")
                if err:
                    return {"success": False, "error": err}
                adapter, channel = await _get_adapter_for_camera(cam, db)
                try:
                    # A rule may have no stop of its own (E1860).
                    mark = await before_ptz_command(adapter, cam.id, action)
                    if action == "preset" and preset is not None:
                        result = await adapter.goto_preset(
                            device_id=str(cam.id),
                            preset=int(preset),
                            channel=channel,
                            force=_API_WRITE_FORCE,
                        )
                    else:
                        result = await adapter.ptz_control(
                            device_id=str(cam.id),
                            action=action,
                            speed=int(params.get("speed", 50)),
                            channel=channel,
                            force=_API_WRITE_FORCE,
                        )
                    ok = getattr(result, "success", True)
                    if ok:
                        _end_apart(lambda: after_ptz_command(cam.id, action, mark))
                    return {"success": bool(ok), "camera_id": str(cam.id), "action": action}
                finally:
                    # Apart: a stop while the camera is let go must not take the
                    # action's known outcome away (G03-4).
                    _end_apart(adapter.disconnect)

        async def _handle_camera_snapshot(params: dict[str, Any]) -> dict[str, Any]:
            from app.modules.cameras.api import _get_adapter_for_camera

            async with _session_closed_apart() as db:
                cam, err = await _resolve_camera_for_action(db, params, "cameras.view", "live")
                if err:
                    return {"success": False, "error": err}
                adapter, channel = await _get_adapter_for_camera(cam, db)
                try:
                    img = await adapter.get_snapshot(device_id=str(cam.id), channel=channel)
                    n = len(img) if img else 0
                    return {"success": n > 0, "camera_id": str(cam.id), "bytes": n}
                finally:
                    # Apart: a stop while the camera is let go must not take the
                    # action's known outcome away (G03-4).
                    _end_apart(adapter.disconnect)

        async def _handle_camera_motion_detection(params: dict[str, Any]) -> dict[str, Any]:
            from app.modules.cameras.api import (
                _API_WRITE_FORCE,
                _camera_device_slot,
                _get_adapter_for_camera,
            )

            async with _session_closed_apart() as db:
                cam, err = await _resolve_camera_for_action(
                    db, params, "cameras.manage", "configure"
                )
                if err:
                    return {"success": False, "error": err}
                adapter, channel = await _get_adapter_for_camera(cam, db)
                try:
                    cfg = {"enabled": bool(params.get("enabled", True))}
                    if params.get("sensitivity_level") is not None:
                        cfg["sensitivity_level"] = int(params["sensitivity_level"])
                    from fastapi import HTTPException

                    from app.services.device_writes import write_through_staging

                    try:
                        # Recorded in the staging ledger, refused in read-only
                        # mode, like the same change made from the camera page.
                        result = await write_through_staging(
                            db,
                            organization_id=cam.organization_id,
                            controller_id=None,
                            site_id=cam.site_id,
                            slot_key=await _camera_device_slot(cam, db),
                            feature="camera.motion_detection.automation",
                            operation="update",
                            target_id=str(cam.id),
                            payload=dict(cfg),
                            perform=lambda: adapter.set_motion_detection(
                                config=cfg,
                                channel=channel,
                                force=_API_WRITE_FORCE,
                            ),
                            force=_API_WRITE_FORCE,
                            actor_id=None,
                            return_failed_result=True,
                        )
                    except HTTPException as exc:
                        return {"success": False, "error": reply_text(str(exc.detail))}
                    return {"success": getattr(result, "success", True), "camera_id": str(cam.id)}
                finally:
                    # Apart: a stop while the camera is let go must not take the
                    # action's known outcome away (G03-4).
                    _end_apart(adapter.disconnect)

        async def _handle_camera_reboot(params: dict[str, Any]) -> dict[str, Any]:
            from app.modules.cameras.api import (
                _API_WRITE_FORCE,
                _camera_device_slot,
                _get_adapter_for_camera,
            )

            async with _session_closed_apart() as db:
                cam, err = await _resolve_camera_for_action(
                    db, params, "cameras.manage", "configure", whole_device=True
                )
                if err:
                    return {"success": False, "error": err}
                adapter, _channel = await _get_adapter_for_camera(cam, db)
                try:
                    from app.services.device_writes import audited_device_action

                    result = await audited_device_action(
                        db,
                        action="reboot_device",
                        slot_key=await _camera_device_slot(cam, db),
                        target_type="camera",
                        target_id=cam.id,
                        target_name=getattr(cam, "name", None),
                        organization_id=cam.organization_id,
                        site_id=cam.site_id,
                        actor_id=None,
                        parameters={"source": "automation"},
                        perform=lambda: adapter.reboot_device(
                            device_id=str(cam.id),
                            force=_API_WRITE_FORCE,
                        ),
                    )
                    return {"success": getattr(result, "success", True), "camera_id": str(cam.id)}
                finally:
                    # Apart: a stop while the camera is let go must not take the
                    # action's known outcome away (G03-4).
                    _end_apart(adapter.disconnect)

        async def _handle_fabric_operation(params: dict[str, Any]) -> dict[str, Any]:
            """Invoke a native Fabric catalog Operation from an automation rule.

            The op is selected by ``operation_id``; ``operation_params`` becomes
            the OperationContext params. Org/actor come from the rule's
            ``__context__`` (NEVER from params — same audit invariant as
            ``_handle_alert_create``). Writes route through the executor's
            staging path (returns ``staged_change_id``, never auto-applied).
            Plugin ops are refused here — they reach automation via their own
            PluginAutomationBridge, not this native bridge.
            """
            from uuid import UUID

            from app.core.channel_secrets import open_channels
            from app.core.fabric.execution import OperationContext
            from app.core.fabric.executor import operation_executor
            from app.core.fabric.operations import OperationTier, site_need
            from app.core.fabric.registry import fabric_registry
            from app.core.fabric.runtime import fabric_permission_checker
            from app.db import async_session_factory

            context = params.get("__context__", {})
            org_raw = context.get("organization_id")
            if not org_raw:
                return {"success": False, "error": "no organization context"}
            operation_id = params.get("operation_id")
            if not operation_id:
                return {"success": False, "error": "operation_id is required"}
            op = fabric_registry.get_operation(str(operation_id))
            if op is None:
                return {"success": False, "error": f"unknown operation: {operation_id}"}
            # NATIVE ONLY, and this is not an oversight. A plugin operation is
            # a CATALOGUE PROJECTION: the registry advertises it so rules and
            # the assistant can see it exists, and it is executed by the
            # plugin's own per-(plugin, organization) runtime -- its REST routes
            # and event handlers -- never by the shared registry.
            #
            # The reason is tenancy. A plugin has ONE runtime instance PER
            # ORGANIZATION, but the Fabric registry is process-wide and holds
            # one Operation per id. A handler captured at registration time
            # belongs to whichever organization started the plugin first, so
            # invoking it from a rule in a DIFFERENT organization would run one
            # tenant's plugin instance against another tenant's context.
            #
            # I removed this gate once, believing it was incomplete wiring, and
            # immediately produced exactly that: a rule in org A ran a handler
            # bound to org B's runtime. The gate is the fix, not the problem.
            # Reaching a plugin from a rule needs a per-org handler lookup that
            # does not exist yet; until it does, use the plugin's own event
            # subscription (plugin -> rule works fine) or its REST route.
            if op.tier is not OperationTier.NATIVE:
                return {"success": False, "error": "operation is not native"}

            actor_raw = context.get("actor_id")
            # re-check the rule AUTHOR's CURRENT permission at fire
            # time — parity with Fabric Connections (which gate via the Negotiator's
            # fabric_permission_checker). A rule authored by an admin who was later
            # demoted, suspended, or moved out of the org must NOT keep executing
            # fabric ops under the stored actor_id. Fail closed (missing/inactive/
            # cross-org author or lost permission → deny).
            if op.permission and not await fabric_permission_checker(
                UUID(str(actor_raw)) if actor_raw else None,
                op.permission,
                UUID(str(org_raw)),
            ):
                return {
                    "success": False,
                    "error": "rule author no longer holds the required permission for this operation",
                }
            async with async_session_factory() as db:
                # The rule AUTHOR's site
                # grant, resolved from the stored actor_id -- an automation rule
                # runs on a schedule or an event, so there is no live principal
                # to take it from. This block already re-checks the author's
                # PERMISSION above; without the grant a site-limited author's
                # rule could still reach every site in the org.
                from app.core.site_access import resolve_actor_site_grants

                rule_actor = UUID(str(actor_raw)) if actor_raw else None
                ctx = OperationContext(
                    organization_id=UUID(str(org_raw)),
                    # Stored sealed (R23): opened where the operation runs.
                    params=dict(open_channels(dict(params.get("operation_params") or {}))),
                    actor_id=rule_actor,
                    db=db,
                    trigger=context.get("trigger_data", {}) or {},
                    logger=logging.getLogger("fabric.automation"),
                    accessible_site_ids=await resolve_actor_site_grants(
                        db, rule_actor, need=site_need(op)
                    ),
                )
                result = await operation_executor.execute(op, ctx)
                return result.to_dict()

        self.register_action_handler(ActionType.NOTIFY_EMAIL, _handle_notify_email)
        self.register_action_handler(ActionType.FABRIC_OPERATION, _handle_fabric_operation)
        self.register_action_handler(ActionType.NOTIFY_SLACK, _handle_notify_slack)
        self.register_action_handler(ActionType.NOTIFY_IN_APP, _handle_notify_in_app)
        self.register_action_handler(ActionType.NOTIFY_WEBHOOK, _handle_notify_webhook)
        self.register_action_handler(ActionType.ALERT_CREATE, _handle_alert_create)
        self.register_action_handler(ActionType.ALERT_RESOLVE, _handle_alert_resolve)
        self.register_action_handler(ActionType.CAMERA_PTZ, _handle_camera_ptz)
        self.register_action_handler(ActionType.CAMERA_SNAPSHOT, _handle_camera_snapshot)
        self.register_action_handler(
            ActionType.CAMERA_MOTION_DETECTION, _handle_camera_motion_detection
        )
        self.register_action_handler(ActionType.CAMERA_REBOOT, _handle_camera_reboot)

    def _get_redis(self) -> Any:
        """
        Return a shared Redis connection pool.

        A-1: Creating a new pool per call (aioredis.from_url inside every
        process_event × rule iteration) is extremely wasteful.  We create the
        pool once and reuse it for the lifetime of the engine.
        """
        if self._redis is None:
            from app.core.redis_client import get_async_redis

            self._redis = get_async_redis(decode_responses=True)
        return self._redis

    # =========================================================================
    # Rule Management
    # =========================================================================

    def _remove_rule_subscriptions(self, rule_id: UUID) -> None:
        """Remove every old index entry while the caller holds ``_lock``."""
        for pattern, rule_ids in list(self._event_subscriptions.items()):
            remaining = [rid for rid in rule_ids if rid != rule_id]
            if remaining:
                self._event_subscriptions[pattern] = remaining
            else:
                del self._event_subscriptions[pattern]
        self._unsubscribed_rules.pop(rule_id, None)

    async def register_rule(self, rule: AutomationRule) -> None:
        """Register an automation rule."""
        async with self._lock:
            # Reads hydrate existing rules too. Replacement must not accumulate
            # duplicate entries or leave the previous event pattern active.
            self._remove_rule_subscriptions(rule.id)
            self._rules[rule.id] = rule

            # Subscribe to events if event-triggered
            if rule.trigger_type == TriggerType.EVENT:
                event_pattern = str(rule.trigger_config.get("event_pattern") or "").strip()
                if not event_pattern:
                    # A rule that says "event" and names no event USED TO default
                    # to "*", so it fired on every event in the organisation.
                    # That is not a lenient default, it is the loudest possible
                    # behaviour: an operator writing "notify me when a device
                    # goes offline" got notifications for every controller sync,
                    # every discovery run, every alert -- and, once the collector
                    # began publishing, every warning-level syslog line from
                    # every device, with a 60-second cooldown as the only brake.
                    #
                    # The UI has no field for the pattern and posts an empty
                    # trigger_config, so EVERY event rule created through the web
                    # interface was in this state.
                    #
                    # Refused rather than silently narrowed: the rule stays in the
                    # database, does not fire, and says so. "*" is still a valid
                    # pattern -- it just has to be asked for.
                    logger.error(
                        "Automation rule %s (%s) is event-triggered but names no "
                        "event_pattern; it will NOT fire. Set trigger_config."
                        "event_pattern (use '*' if you really mean every event).",
                        rule.name,
                        rule.id,
                    )
                    self._unsubscribed_rules[rule.id] = rule.name
                else:
                    if event_pattern not in self._event_subscriptions:
                        self._event_subscriptions[event_pattern] = []
                    self._event_subscriptions[event_pattern].append(rule.id)

        logger.info("Registered automation rule: %s (%s)", rule.name, rule.id)

    async def unregister_rule(self, rule_id: UUID) -> bool:
        """Unregister an automation rule."""
        async with self._lock:
            if rule_id not in self._rules:
                return False

            rule = self._rules.pop(rule_id)
            # Remove all occurrences, including duplicates retained by an older
            # worker, so recreating the rule cannot revive an obsolete pattern.
            self._remove_rule_subscriptions(rule_id)
            self._coordination_blocks.pop(rule_id, None)

        logger.info("Unregistered automation rule: %s", rule.name)
        return True

    def get_rule(self, rule_id: UUID) -> AutomationRule | None:
        """Get a rule by ID."""
        return self._rules.get(rule_id)

    def get_rules(
        self,
        organization_id: UUID | None = None,
        status: RuleStatus | None = None,
    ) -> list[AutomationRule]:
        """Get rules with optional filters."""
        rules = list(self._rules.values())

        if organization_id:
            rules = [r for r in rules if r.organization_id == organization_id]
        if status:
            rules = [r for r in rules if r.status == status]

        return sorted(rules, key=lambda r: r.priority, reverse=True)

    async def update_rule_status(self, rule_id: UUID, status: RuleStatus) -> bool:
        """Update rule status."""
        async with self._lock:
            if rule_id not in self._rules:
                return False

            self._rules[rule_id].status = status
            self._rules[rule_id].updated_at = datetime.now(UTC)
            if status != RuleStatus.ACTIVE:
                self._coordination_blocks.pop(rule_id, None)
        return True

    # =========================================================================
    # Action Handlers
    # =========================================================================

    def register_action_handler(
        self,
        action_type: ActionType,
        handler: Callable[..., Awaitable[Any]],
    ) -> None:
        """Register an action handler (safe to call sync during init).

        The key must be a real ``ActionType``. A plain string looks like it
        works -- the dict accepts it and ``implemented_action_types()`` happily
        returns it -- but no rule can ever name it (``Action.from_dict`` coerces
        through the enum), and the rule-create endpoint formats this set with
        ``t.value``, so one str key turns its 422 into a 500. The plugin bridge
        used to do exactly that; refuse it here so the next caller finds out
        immediately instead of via a broken error path.
        """
        if not isinstance(action_type, ActionType):
            raise TypeError(
                f"action_type must be an ActionType, got {type(action_type).__name__}: "
                f"{action_type!r}. Plugin actions are not registered here -- they are "
                "projected into the Fabric catalogue instead."
            )
        self._action_handlers[action_type] = handler
        logger.debug("Registered action handler: %s", action_type)

    def implemented_action_types(self) -> set[ActionType]:
        """The action types that actually have a registered handler.

        Single source of truth for what the UI may offer and what rule
        creation accepts — derived from the live registry so it can never
        drift from the set of actions the engine can really execute.
        """
        return set(self._action_handlers)

    async def _authorize_action(self) -> bool:
        """Standalone evaluators have no persistent definition to revalidate."""
        return True

    async def _execute_action(
        self,
        action: Action,
        context: dict[str, Any],
    ) -> ActionResult:
        """Execute a single action."""
        start_time = datetime.now(UTC)

        handler = self._action_handlers.get(action.action_type)
        if not handler:
            return ActionResult(
                success=False,
                action_type=action.action_type,
                error=f"No handler for action type: {action.action_type}",
            )

        try:
            # Apply delay — A-10: cap to prevent indefinite blocking of the event loop
            _MAX_ACTION_DELAY = 300  # 5 minutes max pre-action delay
            if action.delay_seconds > 0:
                delay = min(action.delay_seconds, _MAX_ACTION_DELAY)
                await asyncio.sleep(delay)

            # Revalidate AFTER delay: revocation during a wait must prevent effects.
            if not await self._authorize_action():
                return ActionResult(
                    success=False,
                    action_type=action.action_type,
                    execution_time_ms=(datetime.now(UTC) - start_time).total_seconds() * 1000,
                    error="Automation definition changed or unavailable; action refused",
                    stop_chain=True,
                )

            # Merge context into params
            params = {**action.params, "__context__": context}

            # Execute handler
            output = await handler(params)

            duration = (datetime.now(UTC) - start_time).total_seconds() * 1000

            # A handler signals failure two ways: by RAISING, or by RETURNING
            # ``{"success": False, "error": ...}``. Only the first was honoured,
            # so every graceful failure was recorded as a successful action:
            #
            #   camera.ptz            the camera refused the move
            #   camera.snapshot       the capture failed
            #   camera.motion_detection / camera.reboot   likewise
            #   fabric.operation      unknown op, no org context, non-native op,
            #                         or the rule author having lost the
            #                         permission the op requires
            #
            # All eight of those paths return a failure dict, and the rule
            # history showed green for every one. An operator reading that
            # history has no way to know the action did nothing -- which is
            # strictly worse than a visible error, because it removes the
            # signal that something needs looking at.
            succeeded = True
            error: str | None = None
            if isinstance(output, dict) and output.get("success") is False:
                succeeded = False
                error = str(output.get("error") or "action reported failure")
                logger.warning(
                    "Automation action %s reported failure: %s", action.action_type, error
                )

            return ActionResult(
                success=succeeded,
                action_type=action.action_type,
                execution_time_ms=duration,
                output=output,
                error=error,
            )
        except Exception as e:
            logger.error("Action execution failed: %s - %s", action.action_type, e)
            duration = (datetime.now(UTC) - start_time).total_seconds() * 1000
            return ActionResult(
                success=False,
                action_type=action.action_type,
                execution_time_ms=duration,
                error=reply_text(e),
            )

    # =========================================================================
    # Rule Evaluation
    # =========================================================================

    async def process_event(
        self,
        event_type: str,
        event_data: dict[str, Any],
        event_id: str | None = None,
        event_org_id: str | None = None,
        event_time: datetime | None = None,
        occurred_at: datetime | None = None,
    ) -> list[RuleExecution]:
        """
        Process an event and trigger matching rules (``event_time``, when the event was
        made, and ``occurred_at``, when what it reports happened, are read by the
        durable engine only).

        Args:
            event_type: Event type string
            event_data: Event payload
            event_id: Shared event ID for duplicate suppression while the Redis
                      claim remains present (300 seconds). This is not durable
                      exactly-once delivery or recovery after Redis state loss.

        Returns:
            List of rule executions
        """
        executions = []

        # Find matching rules
        matching_rules = await self._event_rules(event_type, event_org_id)

        # SECURITY (cross-tenant isolation): a rule fires ONLY on events from its
        # OWN organization. Events carry organization_id on the Event object; a
        # system event with no org fires NO org-scoped rule (fail-closed).
        # Without this, an Org-B rule would trigger on an Org-A event (matched by
        # event_type alone) and leak Org-A's payload via its notify/log/webhook
        # actions — the camera.status / ai.budget cross-tenant class.
        matching_rules = [
            r
            for r in matching_rules
            if event_org_id is not None and str(r.organization_id) == str(event_org_id)
        ]

        for rule in matching_rules:
            if rule.status != RuleStatus.ACTIVE:
                continue

            # Only a positively acknowledged shared claim authorizes an event
            # action. A timeout can follow a successful write: never delete the
            # uncertain claim or fall back to a worker-local decision. Native
            # camera actions are not all protected by the Fabric staging gate.
            if event_id:
                try:
                    r = self._get_redis()
                    idempotency_key = f"automation:exec:{rule.id}:{event_id}"
                    acquired = await r.set(idempotency_key, "1", nx=True, ex=300)
                    if acquired is False or acquired is None:
                        self._coordination_blocks.pop(rule.id, None)
                        logger.debug(
                            f"Idempotency skip: rule={rule.id} already processing event={event_id}"
                        )
                        continue
                    if acquired is not True:
                        self._coordination_refused(rule, "invalid event claim response")
                        continue
                except Exception:
                    self._coordination_refused(rule, "event claim unavailable or uncertain")
                    continue

            # Check throttling (Redis-backed, survives restarts)
            if not await self._check_throttle(rule):
                logger.debug("Rule %s throttled", rule.id)
                continue

            # Evaluate conditions
            if rule.conditions and not rule.conditions.evaluate(event_data):
                logger.debug("Rule %s conditions not met", rule.id)
                continue

            # Execute rule
            execution = await self._execute_rule(rule, event_data)
            executions.append(execution)

            # Update in-memory rule stats (DB stats updated by trigger_count column)
            rule.last_triggered = datetime.now(UTC)
            rule.trigger_count += 1

        return executions

    async def _event_rules(
        self, event_type: str, organization_id: str | None
    ) -> list[AutomationRule]:
        """Standalone evaluator selection; production overrides with committed reads."""
        return self._find_matching_rules(event_type)

    def _find_matching_rules(self, event_type: str) -> list[AutomationRule]:
        """Find rules that match an event type."""
        matching = []

        for pattern, rule_ids in self._event_subscriptions.items():
            if self._matches_pattern(event_type, pattern):
                for rule_id in rule_ids:
                    if rule := self._rules.get(rule_id):
                        matching.append(rule)

        # Sort by priority
        return sorted(matching, key=lambda r: r.priority, reverse=True)

    def _matches_pattern(self, event_type: str, pattern: str) -> bool:
        """Check if event type matches pattern (supports wildcards)."""
        if pattern == "*":
            return True

        # SECURITY: Use safe_regex for user-supplied patterns
        from app.core.security_utils import safe_regex

        regex_pattern = pattern.replace(".", r"\.").replace("*", ".*")
        try:
            compiled = safe_regex(f"^{regex_pattern}$", timeout_hint="event pattern")
            return bool(compiled.match(event_type))
        except ValueError:
            return False

    async def _check_throttle(self, rule: AutomationRule) -> bool:
        """
        Check if rule execution should be throttled.

        A-3 fix: cooldown is now Redis-backed so it is shared across all
        workers and survives restarts.  Previously, each worker maintained its
        own in-memory last_triggered; a restart reset the timer, allowing
        immediate re-execution. Now a Redis key with TTL = cooldown_seconds
        acts as the distributed lock.  Rate limiting also uses Redis.
        Unavailable or uncertain coordination refuses execution. A reserved
        claim/cooldown is not undone after a later failure; there is no automatic
        replay or exactly-once guarantee across state loss, eviction or restore.
        """
        now = datetime.now(UTC)

        # A-3: Cooldown — SET NX with TTL equal to cooldown_seconds.
        # Key present = still in cooldown (another worker already ran within window).
        if rule.cooldown_seconds > 0:
            try:
                r = self._get_redis()
                cooldown_key = f"automation:cooldown:{rule.id}"
                # Returns True if key was set (not in cooldown), False if already exists
                can_run = await r.set(cooldown_key, "1", nx=True, ex=rule.cooldown_seconds)
                if can_run is False or can_run is None:
                    self._coordination_blocks.pop(rule.id, None)
                    return False
                if can_run is not True:
                    self._coordination_refused(rule, "invalid cooldown response")
                    return False
            except Exception:
                self._coordination_refused(rule, "cooldown unavailable or uncertain")
                return False

        # A-2: Atomic sliding-window rate limit via Lua script.
        # The Lua script atomically removes stale entries, checks the count,
        # and only records this attempt if under the limit — eliminating the
        # TOCTOU race present in the old pipeline approach.
        try:
            r = self._get_redis()
            key = f"automation:throttle:{rule.id}"
            window_start = (now - timedelta(hours=1)).timestamp()
            now_ts = now.timestamp()

            result = await r.eval(
                _THROTTLE_LUA_SCRIPT,
                1,  # number of KEYS
                key,  # KEYS[1]
                window_start,  # ARGV[1]
                now_ts,  # ARGV[2]
                rule.max_triggers_per_hour,  # ARGV[3]
                3700,  # ARGV[4] — expire after 1h + buffer
                uuid4().hex,  # ARGV[5] — same-timestamp attempts must remain distinct
            )
            if type(result) is not int or result not in (0, 1):
                self._coordination_refused(rule, "invalid rate limit response")
                return False
            self._coordination_blocks.pop(rule.id, None)
            return result == 1
        except Exception:
            self._coordination_refused(rule, "rate limit unavailable or uncertain")
            return False

    async def _execute_rule(
        self,
        rule: AutomationRule,
        trigger_data: dict[str, Any],
    ) -> RuleExecution:
        """Execute a rule's action chain."""
        execution_id = uuid4()
        start_time = datetime.now(UTC)
        action_results: list[ActionResult] = []

        logger.info("Executing rule: %s (%s)", rule.name, rule.id)

        context = {
            "rule_id": str(rule.id),
            "rule_name": rule.name,
            "execution_id": str(execution_id),
            "trigger_data": trigger_data,
            "organization_id": str(rule.organization_id),
            # Author identity for staged-write attribution (e.g. a fabric.operation
            # action that stages a device change is audited to the rule's author).
            "actor_id": str(_rule_author(rule)) if _rule_author(rule) else None,
        }

        overall_success = True
        error_message = None

        for action in rule.actions:
            result = await self._execute_action(action, context)
            action_results.append(result)

            if not result.success:
                overall_success = False
                if result.stop_chain or not action.continue_on_error:
                    error_message = f"Action {action.action_type} failed: {result.error}"
                    break

        if not overall_success and error_message is None:
            # A failed action that lets the chain go on left the run's error empty,
            # and the Automation page shows only that: a failed run without a reason.
            error_message = "; ".join(
                f"Action {r.action_type} failed: {r.error}" for r in action_results if not r.success
            )[:2000]

        duration = (datetime.now(UTC) - start_time).total_seconds() * 1000

        execution = RuleExecution(
            id=execution_id,
            rule_id=rule.id,
            triggered_at=start_time,
            trigger_data=trigger_data,
            actions_executed=action_results,
            success=overall_success,
            error=error_message,
            duration_ms=duration,
        )

        logger.info(
            f"Rule execution complete: {rule.name} - "
            f"success={overall_success}, duration={duration:.1f}ms"
        )

        # Persist execution record to database, in a fresh session so this commit is
        # independent of any parent transaction. A persistence failure never aborts the
        # execution result.
        await self._store_inline_history(
            rule,
            {
                "id": execution_id,
                "organization_id": rule.organization_id,
                "triggered_at": start_time,
                "trigger_data": trigger_data,
                "actions_executed": [
                    {
                        "action_type": (
                            ar.action_type.value
                            if hasattr(ar.action_type, "value")
                            else str(ar.action_type)
                        ),
                        "success": ar.success,
                        "error": reply_text(ar.error),
                        "execution_time_ms": ar.execution_time_ms,
                        "output": ar.output,
                    }
                    for ar in action_results
                ],
                "success": overall_success,
                "error": error_message,
                "duration_ms": duration,
            },
            start_time,
        )

        return execution

    async def _store_inline_history(
        self, rule: AutomationRule, values: dict[str, Any], start_time: datetime
    ) -> None:
        """An inline run's history row (a manual run, an event without an id) and the
        rule's ``trigger_count`` and ``last_triggered``, in one commit. A failed commit
        lost the record of actions that had run, logged only:
        the history alone is then written in a second, to the rule only if it
        still exists (a rule deleted meanwhile keeps its history by name, G03-2), and
        in a third by name alone (a rule deleted between that check and the insert
        failed the second too). The count is the lesser record."""
        from sqlalchemy import func as _sa_func
        from sqlalchemy import select as _sa_select
        from sqlalchemy import update as _sa_update

        from app.db.session import AsyncSessionLocal
        from app.models.automation import AutomationExecutionRecord, AutomationRuleRecord

        linked: tuple[Any, ...] = (
            rule.id,
            _sa_select(AutomationRuleRecord.id)
            .where(AutomationRuleRecord.id == rule.id)
            .scalar_subquery(),
            None,
        )
        for attempt, rule_id in enumerate(linked):
            together = attempt == 0
            try:
                async with AsyncSessionLocal() as _session:
                    _session.add(
                        AutomationExecutionRecord(rule_id=rule_id, rule_name=rule.name, **values)
                    )
                    if together:
                        # The count lives on the rule's row, not the in-memory rule:
                        # every worker had its own copy, and the summary showed 0.
                        await _session.execute(
                            _sa_update(AutomationRuleRecord)
                            .where(AutomationRuleRecord.id == rule.id)
                            .values(
                                trigger_count=AutomationRuleRecord.trigger_count + 1,
                                # A run that started earlier and ends later keeps the
                                # latest.
                                last_triggered=_sa_func.greatest(
                                    _sa_func.coalesce(
                                        AutomationRuleRecord.last_triggered, start_time
                                    ),
                                    start_time,
                                ),
                            )
                        )
                    await _session.commit()
            except Exception:
                # DB driver errors can embed SQL parameters, including action payloads.
                continue
            if not together:
                logger.warning(
                    "Recorded automation execution for rule %s without its trigger count",
                    rule.id,
                )
            return
        # What ran, without the payloads: the record the database did not keep.
        logger.error(
            "Failed to persist automation execution for rule %s: actions %s",
            rule.id,
            [(a["action_type"], a["success"]) for a in values["actions_executed"]],
        )

    # =========================================================================
    # Manual Triggers
    # =========================================================================

    async def trigger_rule(
        self,
        rule_id: UUID,
        data: dict[str, Any] | None = None,
        *,
        organization_id: UUID | None = None,
    ) -> RuleExecution | None:
        """Manually trigger a rule in a standalone evaluator."""
        rule = self._rules.get(rule_id)
        if not rule or (organization_id is not None and rule.organization_id != organization_id):
            return None

        return await self._execute_rule(rule, data or {})

    # =========================================================================
    # Lifecycle
    # =========================================================================

    async def start(self) -> None:
        """Start the automation engine."""
        if self._running:
            return

        self._running = True

        # Subscribe to event bus with correct Event-object handler signature.
        # The event bus calls handlers as: await handler(event: Event)
        # Pass event.id for idempotency protection across workers.
        from app.core.events import event_bus, is_personal

        async def handle_event(event: Any) -> None:
            if not self._running or is_personal(event.event_type):
                return
            try:
                await self.process_event(
                    event.event_type,
                    event.payload,
                    event_id=event.id,
                    event_org_id=getattr(event, "organization_id", None),
                    event_time=getattr(event, "timestamp", None),
                    occurred_at=_occurred_at(event),
                )
            except Exception as exc:
                logger.error(
                    "Automation engine error processing event %s: %s", event.event_type, exc
                )

        self._subscription_id = event_bus.subscribe("*", handle_event)
        logger.info("Automation engine started")

    async def stop(self) -> None:
        """Stop the automation engine."""
        self._running = False
        if self._subscription_id:
            try:
                from app.core.events import event_bus

                event_bus.unsubscribe(self._subscription_id)
            except Exception:
                logger.warning(
                    "Failed to unsubscribe from event bus (sub=%s)",
                    self._subscription_id,
                    exc_info=True,
                )
            self._subscription_id = None
        logger.info("Automation engine stopped")


#: Announcements of resolutions made apart from the actions that committed them.
_ANNOUNCEMENTS: set[asyncio.Task[None]] = set()


def _announce_apart(alert_id: UUID, *, fired: bool = False) -> None:
    """Announce an alert's committed resolution (``fired``: a new alert) in a task of its
    own, with its own session: the action that made it has finished. A failed or stopped
    one stays pending for the sweep."""

    async def _announce() -> None:
        from app.db import async_session_factory
        from app.services.alert_rules import AlertRuleService

        try:
            async with async_session_factory() as db:
                svc = AlertRuleService(db)
                if fired:
                    svc._fired = [alert_id]
                    await svc.deliver_fired()
                else:
                    svc._resolutions = [alert_id]
                    await svc.deliver_resolutions()
                await db.commit()
        except Exception:  # noqa: BLE001 - the change itself is committed
            what = "raised" if fired else "resolved"
            logger.warning("Alert %s %s; announcing it failed", alert_id, what)

    task = asyncio.get_running_loop().create_task(_announce())
    _ANNOUNCEMENTS.add(task)
    task.add_done_callback(_ANNOUNCEMENTS.discard)


#: Sessions an action closes after it is done (kept referenced until closed).
_CLOSING: set[asyncio.Task[None]] = set()


def _close_apart(db: Any) -> None:
    """Close a session in a task of its own: the action that used it has its outcome,
    and a stop while the connection is handed back must not take that outcome away."""
    _end_apart(db.close)


@contextlib.asynccontextmanager
async def _session_closed_apart() -> AsyncIterator[Any]:
    """A session for an action handler, closed apart (:func:`_close_apart`) on the way
    out, whatever the outcome: once the action has one, a stop while the connection is
    handed back must not take it away (the resolution's
    since). Nothing is awaited on the way out."""
    from app.db import async_session_factory

    db = async_session_factory()
    try:
        yield db
    finally:
        _close_apart(db)


#: How long a session's close or exit run apart (``_end_apart``) is given. One that
#: stalled held its connection, and the locks of a transaction not yet ended, for as
#: long as the process ran, and a stop did not wait for those still ending (SORT row
#: 4). Cancelled past it, SQLAlchemy invalidates the connection rather than return
#: it to the pool: closing it ends its transaction.
_END_APART_SECONDS = 10.0


def _end_apart(end: Callable[[], Awaitable[Any]]) -> None:
    """Run ``end`` (a session's close or exit) in a task of its own: what used the
    session has its answer, and a stop or a stall while it ends must not take it away.
    Given :data:`_END_APART_SECONDS`; the engine's stop waits for those still ending
    before the pools close."""

    async def _close() -> None:
        try:
            async with asyncio.timeout(_END_APART_SECONDS):
                await end()
        except TimeoutError:
            logger.warning(
                "A session did not close within %.0f s; its connection was invalidated",
                _END_APART_SECONDS,
            )
        except Exception:  # noqa: BLE001 - what the session did is decided
            logger.debug("A session could not be closed cleanly", exc_info=True)

    task = asyncio.get_running_loop().create_task(_close())
    _CLOSING.add(task)
    task.add_done_callback(_CLOSING.discard)


# =============================================================================
# Default Action Handlers
# =============================================================================


async def handle_device_reboot(params: dict[str, Any]) -> dict[str, Any]:
    """Handle device reboot action."""
    device_id = params.get("device_id")
    if not device_id:
        raise ActionExecutionError("device_id required")

    from app.db.session import AsyncSessionLocal
    from app.services.device_control import DeviceControlService

    async with AsyncSessionLocal() as db:
        svc = DeviceControlService(db)
        await svc.reboot_device(UUID(device_id))
        await db.commit()

    return {"device_id": device_id, "status": "reboot_initiated"}


async def handle_notify_webhook(params: dict[str, Any]) -> dict[str, Any]:
    """Handle webhook notification action."""
    from app.core.channel_secrets import open_value
    from app.core.security_utils import safe_http_request

    url = open_value(params.get("url"))
    payload = params.get("payload", {})

    if not url:
        raise ActionExecutionError("url required")

    # DNS-rebinding-safe request (hostname pinned to validated IP)
    try:
        response = await safe_http_request("POST", url, json=payload, timeout=30.0)
    except ValueError as ssrf_err:
        raise ActionExecutionError(f"SSRF blocked: {ssrf_err}") from ssrf_err
    response.raise_for_status()

    return {"status_code": response.status_code}


async def handle_delay(params: dict[str, Any]) -> dict[str, Any]:
    """Handle delay action."""
    seconds = params.get("seconds", 0)
    # SECURITY: Cap delay to prevent indefinite sleep
    MAX_DELAY_SECONDS = 3600  # 1 hour
    if seconds > MAX_DELAY_SECONDS:
        seconds = MAX_DELAY_SECONDS
    if seconds < 0:
        seconds = 0
    await asyncio.sleep(seconds)
    return {"delayed_seconds": seconds}


# =============================================================================
# Service Class
# =============================================================================


#: The rules whose unreadable conditions are in the log already: once each, not per event.
_UNREADABLE_CONDITIONS: set[Any] = set()


class AutomationService:
    """
    Automation service for managing rules.

    Wraps the automation engine with database persistence.
    """

    def __init__(self, db: Any, engine: AutomationEngine | None = None) -> None:
        from sqlalchemy.ext.asyncio import AsyncSession

        self.db: AsyncSession = db
        self.engine = engine or _PersistentAutomationEngine()

    @staticmethod
    def _rule_from_record(rec: Any) -> AutomationRule:
        """Convert a persisted ``AutomationRuleRecord`` into an engine ``AutomationRule``.

        THE SINGLE conversion. There used to be two hand-written copies -- one in
        ``get_rule`` and one in ``_load_rules_from_db`` -- and they drifted: the
        hydration copy omitted ``created_by``. Startup calls ``_load_rules_from_db``
        (main.py), so after every restart every rule was resurrected with no author,
        ``_execute_rule`` put ``actor_id=None`` in the action context, and
        ``_handle_fabric_operation`` re-checked the author permission with
        ``fabric_permission_checker(None, ...)`` -- which fails closed. Every
        permission-bearing fabric.operation rule silently reported "rule author no
        longer holds the required permission" and did nothing, until an admin
        happened to open the rule in the UI (``get_rule`` warms the engine with the
        good copy, incidentally repairing that one object). Keep this the only
        record -> rule conversion; ``tests/services/test_automation_hydration.py``
        pins the two entry points to identical output.
        """
        conditions = ConditionGroup.stored(rec.conditions)
        if conditions is None or conditions.unreadable is None:
            _UNREADABLE_CONDITIONS.discard(rec.id)
        elif rec.id not in _UNREADABLE_CONDITIONS:
            _UNREADABLE_CONDITIONS.add(rec.id)
            logger.warning(
                "Automation rule %s starts on no event: its conditions cannot be read", rec.id
            )
        return AutomationRule(
            id=rec.id,
            name=rec.name,
            description=rec.description,
            organization_id=rec.organization_id,
            trigger_type=TriggerType(rec.trigger_type),
            trigger_config=rec.trigger_config or {},
            conditions=conditions,
            actions=[Action.from_dict(a) for a in (rec.actions or [])],
            status=RuleStatus(rec.status),
            priority=rec.priority,
            cooldown_seconds=rec.cooldown_seconds,
            max_triggers_per_hour=rec.max_triggers_per_hour,
            created_at=rec.created_at,
            updated_at=rec.updated_at,
            last_triggered=rec.last_triggered,
            trigger_count=rec.trigger_count,
            # The rule AUTHOR. Dropping this here is what broke fabric rules on
            # restart -- see the docstring. Any new field belongs here too.
            created_by=rec.created_by,
            updated_by=rec.updated_by,
        )

    async def _load_rules_from_db(self, organization_id: UUID | None = None) -> None:
        """Load rules from database into the in-memory engine."""
        from sqlalchemy import and_, select

        from app.models.automation import AutomationRuleRecord

        conditions = []
        if organization_id:
            conditions.append(AutomationRuleRecord.organization_id == organization_id)
        conditions.append(AutomationRuleRecord.status == RuleStatus.ACTIVE.value)

        result = await self.db.execute(select(AutomationRuleRecord).where(and_(*conditions)))
        records = result.scalars().all()

        for rec in records:
            if rec.id not in self.engine._rules:
                await self.engine.register_rule(self._rule_from_record(rec))

    async def create_rule(
        self,
        name: str,
        organization_id: UUID,
        trigger_type: TriggerType,
        trigger_config: dict[str, Any],
        actions: list[dict[str, Any]],
        conditions: dict[str, Any] | None = None,
        description: str | None = None,
        priority: int = 0,
        cooldown_seconds: int = 60,
        max_triggers_per_hour: int = 100,
        created_by: UUID | None = None,
    ) -> AutomationRule:
        """Create a new automation rule."""
        from app.models.automation import AutomationRuleRecord

        rule = AutomationRule(
            id=uuid4(),
            name=name,
            description=description,
            organization_id=organization_id,
            trigger_type=trigger_type,
            trigger_config=trigger_config,
            conditions=(
                None
                if conditions is None or ConditionGroup.asks_nothing(conditions)
                else ConditionGroup.from_dict(conditions)
            ),
            actions=[Action.from_dict(a) for a in actions],
            priority=priority,
            cooldown_seconds=cooldown_seconds,
            max_triggers_per_hour=max_triggers_per_hour,
            created_by=created_by,
            # Its creator is its author until another saves it (SORT row 92).
            updated_by=created_by,
        )

        # Persist to database
        record = AutomationRuleRecord(
            id=rule.id,
            organization_id=organization_id,
            name=name,
            description=description,
            trigger_type=trigger_type.value,
            trigger_config=trigger_config,
            conditions=conditions,
            actions=actions,
            status=RuleStatus.ACTIVE.value,
            priority=priority,
            cooldown_seconds=cooldown_seconds,
            max_triggers_per_hour=max_triggers_per_hour,
            created_by=created_by,
            updated_by=created_by,
        )
        self.db.add(record)
        await self.db.flush()

        # Register with engine
        await self.engine.register_rule(rule)

        return rule

    async def get_rule(self, rule_id: UUID) -> AutomationRule | None:
        """Get a rule by ID. Falls back to database if not in memory."""
        rule = self.engine.get_rule(rule_id)
        if rule:
            return rule

        # Try loading from database
        from sqlalchemy import select

        from app.models.automation import AutomationRuleRecord

        result = await self.db.execute(
            select(AutomationRuleRecord).where(AutomationRuleRecord.id == rule_id)
        )
        rec = result.scalar_one_or_none()
        if not rec:
            return None

        rule = self._rule_from_record(rec)
        await self.engine.register_rule(rule)
        return rule

    async def get_rules(
        self,
        organization_id: UUID | None = None,
        status: RuleStatus | None = None,
    ) -> list[AutomationRule]:
        """Get rules with filters. Loads from database."""
        await self._load_rules_from_db(organization_id)
        return self.engine.get_rules(organization_id, status)

    async def update_rule(
        self,
        rule_id: UUID,
        organization_id: UUID | None = None,
        *,
        updated_by: UUID | None = None,
        **updates: Any,
    ) -> AutomationRule | None:
        """Validate an isolated replacement before changing persistent/live state.

        The database lookup remains organization-scoped. A lookup/validation/
        flush failure cannot mutate the currently cached action chain. The caller
        still owns commit; cross-worker invalidation and post-flush rollback are
        separate lifecycle concerns.
        """
        from copy import deepcopy
        from dataclasses import fields
        from types import SimpleNamespace

        from sqlalchemy import select

        from app.models.automation import AutomationRuleRecord

        # The row as committed, held (as the UPDATE below would hold it) until the
        # caller commits: every field the save sets is written against the row as it
        # stands. Read from this session's copy, a field set to the value that copy
        # held was left out of the UPDATE, and another save committed meanwhile (an
        # event trigger) stayed in the database under this saver's authority, while
        # the reply and this worker's rules showed the saver's (High).
        result = await self.db.execute(
            select(AutomationRuleRecord)
            .where(
                AutomationRuleRecord.id == rule_id,
                *(
                    [AutomationRuleRecord.organization_id == organization_id]
                    if organization_id is not None
                    else []
                ),
            )
            .with_for_update(key_share=True)
            .execution_options(populate_existing=True)
        )
        record = result.scalar_one_or_none()
        if record is None:
            return None
        # Keep defense in depth when a caller supplies a custom session adapter.
        if organization_id is not None and record.organization_id != organization_id:
            return None

        writable = {
            "name",
            "description",
            "trigger_type",
            "trigger_config",
            "conditions",
            "actions",
            "status",
            "priority",
            "cooldown_seconds",
            "max_triggers_per_hour",
        }
        if updates.keys() - writable:
            raise ValueError("Unsupported automation rule update field")
        normalized = deepcopy(updates)
        for key, value in normalized.items():
            if key == "conditions" and isinstance(value, ConditionGroup):
                normalized[key] = value.to_dict()
            elif key == "actions" and isinstance(value, list):
                normalized[key] = [a.to_dict() if isinstance(a, Action) else a for a in value]
            elif (
                key == "trigger_type"
                and isinstance(value, TriggerType)
                or key == "status"
                and isinstance(value, RuleStatus)
            ):
                normalized[key] = value.value
        updated_at = datetime.now(UTC)
        snapshot = {
            item.name: deepcopy(getattr(record, item.name)) for item in fields(AutomationRule)
        }
        snapshot.update(normalized, updated_at=updated_at)
        # The trigger as it would be stored: an edit that sends only its type or only its
        # settings was checked on that part alone. One that leaves the trigger as it is
        # goes on, so a rule stored without an event can still be renamed or switched off.
        trigger = (str(snapshot["trigger_type"]), snapshot["trigger_config"] or {})
        if (
            trigger[0] == TriggerType.EVENT.value
            and not str(trigger[1].get("event_pattern") or "").strip()
            and trigger != (str(record.trigger_type), record.trigger_config or {})
        ):
            raise RuleNamesNoEventError
        if not ConditionGroup.asks_nothing(normalized.get("conditions")):
            # Refused when they are saved. Ones stored before only match nothing.
            ConditionGroup.from_dict(normalized["conditions"])
        if updated_by is not None:
            # Whoever saves the rule is its author from then on (SORT row 92).
            snapshot["updated_by"] = updated_by
        replacement = self._rule_from_record(SimpleNamespace(**snapshot))

        from sqlalchemy import inspect as sa_inspect
        from sqlalchemy.orm.attributes import flag_modified

        # A record read from the session (a unit test's stand-in has nothing to flag).
        mapped = sa_inspect(record, raiseerr=False) is not None
        for key, value in normalized.items():
            setattr(record, key, value)
            if mapped and key in {"trigger_config", "conditions", "actions"}:
                # The ORM compares JSON by Python equality: an action parameter 1
                # changed to true was never written, while the reply and this
                # worker's rules showed true.
                flag_modified(record, key)
        record.updated_at = updated_at
        if updated_by is not None:
            record.updated_by = updated_by
            if mapped:
                # Written even when this session read the same author: another save
                # committed since may have named another, and the ORM left an unchanged
                # value out of the UPDATE.
                flag_modified(record, "updated_by")
        await self.db.flush()
        await self.engine.register_rule(replacement)
        return replacement

    async def paused_rule_ids(self, rule_ids: Any) -> set[UUID]:
        """Of ``rule_ids``, the rules paused because their author may no longer edit
        automation rules (SORT row 92): one read for all of them."""
        from sqlalchemy import not_, select

        from app.models.automation import AutomationRuleRecord

        ids = list(rule_ids)
        if not ids:
            return set()
        rows = await self.db.execute(
            select(AutomationRuleRecord.id).where(
                AutomationRuleRecord.id.in_(ids),
                not_(author_may_edit_rules(AutomationRuleRecord)),
            )
        )
        return set(rows.scalars().all())

    async def delete_rule(self, rule_id: UUID, organization_id: UUID | None = None) -> bool:
        """Delete a rule. organization_id must match rule owner (A-5: IDOR fix)."""
        from sqlalchemy import delete as sa_delete

        from app.models.automation import AutomationRuleRecord

        # A-5: scope DELETE to org so admins of other orgs cannot delete foreign rules
        where_clauses = [AutomationRuleRecord.id == rule_id]
        if organization_id is not None:
            where_clauses.append(AutomationRuleRecord.organization_id == organization_id)

        from sqlalchemy import func, select

        from app.models.automation import AutomationRunRecord

        # The rule's row, locked: a run is admitted under a key-share lock on it
        # (``_queue_run``), so none starts between the count below and the delete. The
        # finished runs stay (no foreign key): they stop a redelivery of their events,
        # the rule restored from a backup included, until they expire.
        held = await self.db.execute(
            select(AutomationRuleRecord.id).where(*where_clauses).with_for_update()
        )
        if held.scalar_one_or_none() is None:
            return False
        unfinished = await self.db.scalar(
            select(func.count())
            .select_from(AutomationRunRecord)
            .where(
                AutomationRunRecord.rule_id == rule_id,
                AutomationRunRecord.status != "finished",
            )
        )
        if unfinished:
            raise RuleHasUnfinishedRunsError(int(unfinished))
        # What its events carried and what its actions answered goes with the rule and
        # its history, not when the runs expire days later: a finished run keeps only
        # what stops a redelivery (its rule, event and status; gate 03).
        from sqlalchemy import update as sa_update

        await self.db.execute(
            sa_update(AutomationRunRecord)
            .where(AutomationRunRecord.rule_id == rule_id)
            .values(trigger_data=None, trigger_wire=None, results=[], stopped=None)
            .execution_options(synchronize_session=False)
        )
        result = await self.db.execute(
            sa_delete(AutomationRuleRecord).where(*where_clauses).returning(AutomationRuleRecord.id)
        )
        deleted = result.fetchone() is not None
        await self.db.flush()

        if deleted:
            await self.engine.unregister_rule(rule_id)
        return deleted

    async def enable_rule(self, rule_id: UUID, organization_id: UUID | None = None) -> bool:
        """Enable a rule. A-6: now persisted to DB and org-scoped."""
        from sqlalchemy import select

        from app.models.automation import AutomationRuleRecord

        # A-6: verify ownership and persist — in-memory-only was silently not persisted
        result = await self.db.execute(
            select(AutomationRuleRecord).where(
                AutomationRuleRecord.id == rule_id,
                *(
                    [AutomationRuleRecord.organization_id == organization_id]
                    if organization_id
                    else []
                ),
            )
        )
        record = result.scalar_one_or_none()
        if not record:
            return False
        record.status = RuleStatus.ACTIVE.value
        record.updated_at = datetime.now(UTC)
        await self.db.flush()
        # Warm the engine cache (no-op if already present) so the in-memory status
        # update succeeds even when this worker hasn't loaded the rule yet — otherwise
        # update_rule_status returns False for an uncached rule and the toggle 404s.
        await self.get_rule(rule_id)
        return await self.engine.update_rule_status(rule_id, RuleStatus.ACTIVE)

    async def disable_rule(self, rule_id: UUID, organization_id: UUID | None = None) -> bool:
        """Disable a rule. A-6: now persisted to DB and org-scoped."""
        from sqlalchemy import select

        from app.models.automation import AutomationRuleRecord

        result = await self.db.execute(
            select(AutomationRuleRecord).where(
                AutomationRuleRecord.id == rule_id,
                *(
                    [AutomationRuleRecord.organization_id == organization_id]
                    if organization_id
                    else []
                ),
            )
        )
        record = result.scalar_one_or_none()
        if not record:
            return False
        record.status = RuleStatus.DISABLED.value
        record.updated_at = datetime.now(UTC)
        await self.db.flush()
        # Warm the engine cache (no-op if already present) so the in-memory status
        # update succeeds even when this worker hasn't loaded the rule yet — otherwise
        # update_rule_status returns False for an uncached rule and the toggle 404s.
        await self.get_rule(rule_id)
        return await self.engine.update_rule_status(rule_id, RuleStatus.DISABLED)

    async def trigger_rule(
        self,
        rule_id: UUID,
        data: dict[str, Any] | None = None,
        organization_id: UUID | None = None,
    ) -> RuleExecution | None:
        """Resolve current request scope, then revalidate committed execution state."""
        from sqlalchemy import select

        from app.models.automation import AutomationRuleRecord

        statement = select(AutomationRuleRecord).where(AutomationRuleRecord.id == rule_id)
        if organization_id is not None:
            statement = statement.where(AutomationRuleRecord.organization_id == organization_id)
        record = (await self.db.execute(statement)).scalar_one_or_none()
        if record is None:
            return None
        if record.id in await self.paused_rule_ids([record.id]):
            raise RuleAuthorCannotEditError()
        # Keep explicit standalone engines useful without treating their cache as
        # an ownership check. Production engines independently read committed data.
        await self.engine.register_rule(deepcopy(self._rule_from_record(record)))
        return await self.engine.trigger_rule(rule_id, data, organization_id=organization_id)


#: How long a run's driver holds it without renewing (renewed while an action runs).
_T = TypeVar("_T")

RUN_LEASE_SECONDS = 60
#: How often each API process looks for runs to resume or account for.
RUN_RECOVERY_SECONDS = 30
#: How long a finished run stays: the same event cannot start the rule again meanwhile.
#: Longer than any publisher redelivers under one id with a time of its own: an alert's
#: resolution is announced again, stamped with the time of the retry, for up to a day
#: after it (``ANNOUNCE_GIVE_UP_SECONDS``), and this leaves two more days for the bus
#: and the clocks.
RUN_KEEP_FINISHED = timedelta(days=3)
#: A stopped run whose records could not be read now is read again after this: the
#: passes between take the other runs (the same unreadable runs could fill
#: every pass's hundred).
RUN_READ_AGAIN_AFTER = timedelta(minutes=1)
#: An event whose time is older than this starts no run: a publisher that republishes
#: under the event's own id and time (the in-app notification outbox) could otherwise
#: start the rule again once the finished run was gone. Well
#: inside :data:`RUN_KEEP_FINISHED`, so a redelivery that is admitted finds its run.
RUN_ADMIT_EVENTS_FOR = timedelta(hours=12)
#: How far ahead of this clock an event's time may be (another process's clock).
RUN_EVENT_TIME_AHEAD = timedelta(hours=1)


class _AnswerUnreadable(Exception):
    """The records a stopped run's answer is read from could not be read now."""


#: The ``core.platform_settings`` row saying when this installation's durable runs
#: began (``{"at": ...}``, written by migration 058 before this release ran an event).
RUNS_SINCE_KEY = "automation_runs_since"


def _runs_since(value: Any) -> datetime | None:
    """The time a :data:`RUNS_SINCE_KEY` row holds; None when it holds none."""
    at = value.get("at") if isinstance(value, dict) else None
    if not isinstance(at, str):
        return None
    try:
        since = datetime.fromisoformat(at)
    except ValueError:
        return None
    return since if since.tzinfo is not None else since.replace(tzinfo=UTC)


def _occurred_at(event: Any) -> datetime | None:
    """An event's ``occurred_at`` metadata (ISO 8601; a time without a zone is UTC)."""
    meta = getattr(event, "metadata", None)
    at = meta.get("occurred_at") if isinstance(meta, dict) else None
    if not isinstance(at, str):
        return None
    try:
        when = datetime.fromisoformat(at)
    except ValueError:
        return None
    return when if when.tzinfo is not None else when.replace(tzinfo=UTC)


#: How long an event's admission (its runs recorded) may take: inside the event bus's
#: 10 s for a handler, which cancels it unseen and records nothing (SORT row 9: the API
#: pool alone may keep it waiting 30 s for a connection). Past it, the event's rules
#: are refused, counted and logged; runs whose commit landed before are queued, and the
#: recovery pass drives them.
RUN_ADMIT_SECONDS = 8.0

#: Rules held, and runs inserted, per statement of an event's admission: a run row
#: binds 12 values and asyncpg takes at most 32,767 per statement, so one insert
#: for an event 3,000 rules matched was refused whole (12-18 review).
_ADMIT_ROWS = 1000


def _event_admitted(event_time: datetime) -> bool:
    """Whether an event made at ``event_time`` may start a run now (a time without a
    zone is read as UTC, as the bus writes it)."""
    if event_time.tzinfo is None:
        event_time = event_time.replace(tzinfo=UTC)
    now = datetime.now(UTC)
    return now - RUN_ADMIT_EVENTS_FOR <= event_time <= now + RUN_EVENT_TIME_AHEAD


# ``admitting``: past its claim, its throttle check under way; a run that stops there
# is closed without running (whether the throttle let it run is not known).
_OPEN_RUN = ("queued", "admitting", "running", "waiting")
#: A closed run, its actions over: ``recording``, its history still to write
#: (``_record_run``); ``counting``, the rule's trigger count still to take
#: (``_count_run``); ``finished``, counted too.
_CLOSED_RUN = ("recording", "counting", "finished")


#: Whether a rule's cooldown is on and how many runs its throttle counted within the
#: hour (``_throttled_now``), read without changing either: KEYS the cooldown and the
#: throttle key, ARGV the window's start (the throttle drops what is at or before it).
_THROTTLED_NOW_LUA_SCRIPT = """
local cooling = redis.call('EXISTS', KEYS[1])
local counted = redis.call('ZCOUNT', KEYS[2], '(' .. ARGV[1], '+inf')
return {cooling, counted}
"""


def _reconnect_share() -> float:
    """What a run's next database attempt keeps at least, when its bound allows:
    eleven hundred-and-twentieths of the lease (5.5 s), a full wait for a pooled
    connection of the run engine (``RUN_DB_POOL_TIMEOUT``, 5 s) and half a second to be
    answered; it holds a new connection's open too (``RUN_DB_CONNECT_TIMEOUT``, 3 s). A
    fifteenth (4 s) gave up on an attempt still queued for a connection a busy pool
    would have handed it, and the next queued again at the back.
    """
    return RUN_LEASE_SECONDS * 11 / 120


def _retry_pause(left: float) -> float:
    """The pause before a run's next database attempt, with ``left`` seconds of its
    bound: the usual one (a twentieth of the lease), no more than a twentieth of what
    is left, and cut so that the next attempt still has a reconnect's share of the
    bound; a short breath once only that is left. A stalled attempt followed by a full
    pause slept through the seconds a reserved connection was back,
    one cut to a last second left a reconnect no time, and in a
    stop's last bound (then ten seconds) two connect timeouts with the full pause
    between them left a healthy reconnect under one."""
    keep = _reconnect_share()
    if left > keep:
        return min(RUN_LEASE_SECONDS / 20, left / 20, left - keep)
    return max(0.0, min(left, RUN_LEASE_SECONDS / 1200))


def _attempt_bound(left: float) -> float:
    """How long one database attempt of a run may take with ``left`` seconds of its
    bound: a sixth of the lease, and no more than half of what is left beyond a
    reconnect's share (``_reconnect_share``; never less than that share), so an attempt
    that stalls leaves time for two more. One that checked out an existing connection
    whose pre-ping stalled took the whole last bound, while another reserved connection
    was back; half of what was left, followed by a connect
    timeout, left a healthy reconnect under two seconds."""
    share = _reconnect_share()
    return max(0.0, min(RUN_LEASE_SECONDS / 6, max(share, (left - share) / 2), left))


def _stop_bound() -> float:
    """How long a run's last step is asked once a stop (shutdown) cancels its driver:
    three tenths of the lease (18 s). It holds three attempts of which any two fail at
    their bound (``_attempt_bound``), with the pauses between them, and still leaves the
    third a reconnect's share (``_reconnect_share``): in a sixth of the lease, a stalled
    attempt and a connect timeout left a healthy reconnect under two seconds.
    The drivers' last steps and the abandoned attempts' cancelling (a
    sixth of the lease) fit in the API's graceful shutdown
    (``GUNICORN_GRACEFUL_TIMEOUT``, 62 s) after the requests in flight are given their
    drain (``app.server_worker.REQUEST_DRAIN_SECONDS``, 30 s; gunicorn's clock starts
    before it, and an unbounded drain left the teardown too little), counted from the
    teardown's first step: the application starts the
    engine's stop there, beside the rest of the teardown (begun after the plugin
    scheduler and the camera streams, up to fifteen seconds, the last bound ran past
    it)."""
    return RUN_LEASE_SECONDS * 3 / 10


def _deciding_margin() -> float:
    """The lease a driver must still hold, by the database's clock, to decide on a run's
    definition: the check-and-close transaction's bound (a sixth of the lease) and a
    decided close's window (``_stop_bound``) after it, so a close whose commit failed
    is asked again while no other driver can claim the run."""
    return RUN_LEASE_SECONDS / 6 + _stop_bound()


#: Attempts of one decided write (an action's result, a decided close) out at once:
#: one not answered within its bound (``_attempt_bound``) is not cut, another starts
#: beside it (``_hedged``).
_ATTEMPTS_AT_ONCE = 4


class _RowWait:
    """A write's one turn at its row (``_hedged``): taken by an attempt once it has a
    usable connection (one stalled before it had a connection took the turn from a
    sibling that had one), it waits out a locked row on that
    connection, and it is given back when the attempt's transaction has ended. While it
    is taken, every other attempt of the write asks nothing: given back when the
    statement ended, before the commit, the next attempt took it and waited behind the
    first one's own update while that commit stalled, and the run pool's two
    connections were both held from another run's result; an attempt that
    asked beside the waiter could land while the waiter paused and leave it waiting
    behind that attempt's update in the same way.

    A holder that stalls where it holds no lock of the row (opening its savepoint, or
    rolling back to it after the lock wait) loses the turn once it has not been answered
    for its attempt's bound (``bound``, set by ``_hedged``): the next attempt takes it.
    Kept, every later attempt asked nothing until the stalled connection's 30 s command
    timeout, past a stop's bound, and recovery recorded a finished action as
    interrupted (G03-6). A holder past its statement keeps the
    turn whatever it waits on: it may hold the row.

    While the run pool has no connection left, the holder waiting out a locked row hands
    its connection back at each lock wait and queues for one again, as the same attempt
    (``_wait_out_row_lock``): one it took the turn from held the other connection, and
    another run's result found none (G03-6 delta review); trying once and ending the
    attempt lost the write's place to work that came later (the next one); ending the
    stalled holder's connection left another run a place only a new connection could
    fill, refused by a database at its limit (the one after)."""

    __slots__ = ("bound", "holder", "idle_since")

    def __init__(self) -> None:
        #: The attempt holding the turn (an object of its own), None when it is free.
        self.holder: object | None = None
        #: When the holder began a round trip in which it holds no lock of the row;
        #: None while it is at its statement, past it, or pausing between two tries.
        self.idle_since: float | None = None
        #: How long such a round trip may go unanswered before the turn passes on.
        self.bound = math.inf

    def give_back(self, holder: object) -> None:
        if self.holder is holder:
            self.holder = self.idle_since = None

    @property
    def taken(self) -> bool:
        return self.holder is not None

    def stalled(self) -> bool:
        """Whether the holder has gone unanswered past ``bound`` where it holds no lock."""
        since = self.idle_since
        return since is not None and time.monotonic() - since > self.bound


#: What ``_wait_out_row_lock`` answers when the holder handed its connection back to a
#: full run pool and queues for one again.
_QUEUE_AGAIN = object()


def _run_pool_full(db: Any) -> bool:
    """Whether every connection the run pool may open is checked out (another run asking
    for one waits). False for a pool without a limit (a connection per step)."""
    try:
        pool = db.get_bind().pool
        return bool(pool.checkedout() >= pool.size() + max(0, pool._max_overflow))
    except Exception:
        return False


#: The turn of the write this attempt belongs to (``_hedged``); None outside a write's
#: attempts, where a locked row is given up at the lock wait.
_ROW_WAIT: ContextVar[_RowWait | None] = ContextVar("freesdn_automation_row_wait", default=None)

#: How long the one waiter pauses between two tries at a locked row (the lock wait).
_ROW_WAIT_PAUSE_SHARE = 600


def _lock_wait_sql() -> Any:
    """``SET LOCAL lock_timeout`` for a run's bookkeeping transaction that locks a rule
    or an organization row: a six-hundredth of the lease (100 ms). Behind PgBouncer
    every waiting transaction holds one of the run alias's few server connections:
    finishes waiting on a rule row held elsewhere took them all for up to the 30 s
    statement timeout, and queued two seconds at a time they
    still held them ahead of a stopping worker's result. A rule row is held
    by another finish or last check only for its own short transaction. One that gives
    up is asked again (a finish by the next driver or recovery; a last check hands the
    run back)."""
    from sqlalchemy import text

    return text(f"SET LOCAL lock_timeout = '{max(1, int(RUN_LEASE_SECONDS * 1000 / 600))}ms'")


#: How long a driver waits for an action's result to be kept apart
#: (``_keep_result``) before it asks the run's row for the step regardless: the step
#: has the rest of the lease.
_KEEP_RESULT_SECONDS = 3.0


def _result_sessions() -> Any:
    """The session factory a durable run keeps its actions' results through: one
    connection of its own (``result_session_factory``, G03-6)."""
    from app.db import session as db_session

    return db_session.result_session_factory


def _run_sessions() -> Any:
    """The session factory a durable run's own bookkeeping uses (its claim, its steps,
    its lease renewals): connections of its own, never the pool actions' handlers hold
    (``run_session_factory``)."""
    from app.db import session as db_session

    return db_session.run_session_factory


class _LeaseBound:
    """How long a driver goes on asking to record a step: while the database may still
    hold its lease, and no later than ``until``. ``lease``: when the last acknowledged
    grant or renewal was sent, then when the last call that may have granted or
    renewed it ended (answered, or given up on), both ``time.monotonic()``: the
    database holds the lease at most a lease past that, and a short margin (a call
    given up on that lands late). A grant answered after the lease as measured from
    before it, or renewals made but never answered, still leave the driver its lease to
    record in; every step it asks is guarded by its token, so one past the real lease
    is safe to ask: the database decides. Sampled once per attempt."""

    def __init__(self, lease: list[float], until: float | None) -> None:
        self._lease = lease
        self._until = until

    def left(self) -> float:
        end = max(self._lease) + RUN_LEASE_SECONDS + RUN_LEASE_SECONDS / 6
        if self._until is not None:
            end = min(end, self._until)
        return end - time.monotonic()

    def sure(self) -> float:
        """How long the database surely still holds the lease: a lease from when the
        last acknowledged grant or renewal was sent (``lease[0]``)."""
        return self._lease[0] + RUN_LEASE_SECONDS - time.monotonic()


_CLAIMABLE_RUN = ("queued", "running", "waiting")


def _wire(value: Any) -> Any:
    """``value`` as the event bus publishes it: UUIDs and times as text, nothing else
    changed (a NUL character, NaN or an unpaired surrogate stays as it is)."""
    return json.loads(json.dumps(value, default=str))


def _surrogate(ch: str) -> bool:
    return 0xD800 <= ord(ch) <= 0xDFFF


def _jsonable(value: Any) -> Any:
    """``value`` as PostgreSQL's JSONB can hold it: UUIDs and times as text, no NUL
    character and no unpaired surrogate in text (it becomes U+FFFD), no NaN or
    infinity. Lossy: what a run records, never what decides whether a rule runs."""

    def clean(item: Any) -> Any:
        if isinstance(item, str):
            item = item.replace("\x00", "")
            if any(_surrogate(ch) for ch in item):
                item = "".join("\ufffd" if _surrogate(ch) else ch for ch in item)
            return item
        if isinstance(item, float) and not math.isfinite(item):
            return None
        if isinstance(item, dict):
            return {clean(k): clean(v) for k, v in item.items()}
        if isinstance(item, list):
            return [clean(v) for v in item]
        return item

    return clean(_wire(value))


def _action_entry(result: ActionResult) -> dict[str, Any]:
    """One action's result as the history row (and a run under way) keep it."""
    entry: dict[str, Any] = _jsonable(
        {
            "action_type": (
                result.action_type.value
                if hasattr(result.action_type, "value")
                else str(result.action_type)
            ),
            "success": result.success,
            "error": reply_text(result.error),
            "execution_time_ms": result.execution_time_ms,
            "output": result.output,
        }
    )
    return entry


class _PersistentAutomationEngine(AutomationEngine):
    """Production selection reads committed definitions, never cached authority.

    The base engine remains a standalone evaluator. Both production construction
    sites use this implementation; database failure never selects cached rules.

    An event with an id runs each matching rule as a durable run
    (:class:`~app.models.automation.AutomationRunRecord`, one per rule and event):
    the event bus's handler only records the run and returns, and the run's actions
    are driven outside the bus's time limit, each recorded as it starts and ends. A
    delay before an action is a recorded ``resume_at``, served in full (up to the
    API's 86,400 s) and across a restart. An action whose run stopped while it ran
    is never repeated: its outcome is unknown, and the run says so. Manual runs and
    events without an id stay inline, as before.
    """

    def __init__(self) -> None:
        super().__init__()
        self._execution_authority: ContextVar[AutomationRule | None] = ContextVar(
            "automation_execution_authority", default=None
        )
        # The run (its driver's token, and when its last acknowledged lease renewal
        # was sent, ``time.monotonic()``) whose action is about to start, and whether
        # the lease could not be renewed right before it.
        self._run_hold: ContextVar[tuple[UUID, UUID, list[float]] | None] = ContextVar(
            "automation_run_hold", default=None
        )
        self._hold_missed: ContextVar[list[bool] | None] = ContextVar(
            "automation_hold_missed", default=None
        )
        # Set once the action's handler is about to be called: a driver stopped
        # before that hands its run back; one stopped after it leaves the outcome
        # unknown.
        self._hold_entered: ContextVar[list[bool] | None] = ContextVar(
            "automation_hold_entered", default=None
        )
        # Set by the last check the moment it refuses the action: a driver stopped
        # after that, its answer not yet taken, leaves the run to recovery (which
        # closes it, the action never run) instead of handing it back to run once the
        # rule is on again.
        self._hold_refused: ContextVar[list[bool] | None] = ContextVar(
            "automation_hold_refused", default=None
        )
        self._drivers: set[asyncio.Task[Any]] = set()
        # Database attempts given up on: they finish (or cancel) on their own, never
        # holding up the driver that gave up on them.
        self._abandoned: set[asyncio.Task[Any]] = set()
        #: Results being kept apart (``_keep_result``) whose driver was stopped.
        self._keeping: set[asyncio.Task[Any]] = set()
        self._recovery: asyncio.Task[Any] | None = None
        # Set as a stop begins (before it takes its list of drivers): nothing new is
        # driven after that.
        self._stopping = False
        # When this installation's durable runs began, once read: ``[time or None]``.
        self._since: list[datetime | None] | None = None
        # Runs this process admitted whose throttle has not answered yet (run id ->
        # rule id), and how many per rule: admission counts them with the throttle's own
        # state (``_throttled_now``, SORT row 2).
        self._deciding: dict[UUID, Any] = {}
        self._deciding_by_rule: dict[Any, int] = {}

    # ── durable runs ──────────────────────────────────────────────────────

    @classmethod
    def _digest(cls, rule: AutomationRule) -> str:
        """The rule's definition when the event selected it: a run whose rule
        changed meanwhile stops."""
        encoded = json.dumps(cls._definition(rule), sort_keys=True, default=str)
        return hashlib.sha256(encoded.encode()).hexdigest()

    async def process_event(
        self,
        event_type: str,
        event_data: dict[str, Any],
        event_id: str | None = None,
        event_org_id: str | None = None,
        event_time: datetime | None = None,
        occurred_at: datetime | None = None,
    ) -> list[RuleExecution]:
        """Record one run per matching rule and start it; the runs report through
        the execution history. Without an event id, the inline evaluator runs. An
        event whose time is outside :data:`RUN_ADMIT_EVENTS_FOR` (or too far ahead)
        starts no run. ``occurred_at``: when what the event reports happened, which a
        republished event keeps (its ``occurred_at`` metadata); the upgrade boundary
        reads it, so an event the previous release ran and republished after the
        upgrade is not run again."""
        if not event_id:
            return await super().process_event(event_type, event_data, event_id, event_org_id)
        # The whole admission within RUN_ADMIT_SECONDS of the event's arrival, the reads
        # and claims before the runs' insert included: the bus cancels a handler at 10 s,
        # unseen and uncounted, and a bound that began at the insert left it that last
        # word (12-18 review of rows 15 and 9).
        deadline = asyncio.get_running_loop().time() + RUN_ADMIT_SECONDS
        if event_time is not None and not _event_admitted(event_time):
            # A delivery this late (a bus or worker outage) is counted, not run: the
            # limit keeps a republished event from running its rule twice.
            from app.core.metrics import automation_events_not_run_total

            automation_events_not_run_total.labels(reason="outside_window").inc()
            logger.warning(
                "Automation: event %s (%s) was made at %s, outside the window a run is "
                "started for (%s old at most, %s ahead); it starts no run",
                str(event_id)[:64],
                event_type[:64],
                event_time.isoformat(),
                RUN_ADMIT_EVENTS_FOR,
                RUN_EVENT_TIME_AHEAD,
            )
            return []
        matched: list[AutomationRule] = []
        # The rules the event selected whose claim is still to take, the first under
        # way: refused with ``matched`` when the bound ends there. Only ``matched`` was,
        # and a bound that ended during the first claim refused no rule (F21).
        claiming: list[AutomationRule] = []
        # Matched rules the throttle would refuse now: recorded closed, not driven.
        throttled: set[Any] = set()
        try:
            async with asyncio.timeout_at(deadline) as bound:
                made = occurred_at or event_time
                before = False if made is None else await self._made_before_runs_began(made)
                if before is not False:
                    from app.core.metrics import automation_events_not_run_total

                    # A database that cannot say is counted as that, not as an old
                    # event: a new event skipped in an outage was counted as made
                    # before the durable runs began (12-17 review of c80, E40).
                    automation_events_not_run_total.labels(
                        reason="before_runs_began" if before else "database_unavailable"
                    ).inc()
                    logger.warning(
                        "Automation: event %s (%s) %s; the previous release may have run "
                        "it, so it starts no run",
                        str(event_id)[:64],
                        event_type[:64],
                        "was made before this installation's durable runs began"
                        if before
                        else "came while the database could not say when this "
                        "installation's durable runs began",
                    )
                    return []
                rules = await self._event_rules(event_type, event_org_id)
                # As the bus publishes it: a UUID or a time in a local event's payload is
                # text, for the conditions and in the recorded run alike. The conditions
                # see it whole; the run records it as JSONB can hold it (a NUL dropped,
                # NaN null), which never decides whether a rule runs.
                event_data = _wire(event_data)
                recorded = _jsonable(event_data)
                # What the actions receive, after a restart too: the event whole.
                published = json.dumps({**event_data, _WIRE_EVENT_TYPE: event_type})
                for rule in rules:
                    # A rule fires only on its own organization's events (fail-closed).
                    if event_org_id is None or str(rule.organization_id) != str(event_org_id):
                        continue
                    if rule.status != RuleStatus.ACTIVE:
                        continue
                    try:
                        if rule.conditions and not rule.conditions.evaluate(event_data):
                            continue
                    except Exception:
                        # One rule's conditions that cannot compare this event leave the
                        # others.
                        logger.warning(
                            "Automation rule %s: its conditions could not be evaluated",
                            rule.id,
                        )
                        continue
                    claiming.append(rule)
                while claiming:
                    rule = claiming[0]
                    if await self._previous_release_claim(rule, str(event_id)):
                        if await self._throttled_now(rule):
                            throttled.add(rule.id)
                        matched.append(rule)
                    claiming.pop(0)
        except TimeoutError:
            if not bound.expired():
                raise
            self._admitted_late([*matched, *claiming], str(event_id))
            return []
        except asyncio.CancelledError:
            # Past the bound, its work's cleanup (a rollback, a session close) is
            # awaited: one taking past the bus's 10 s let the bus cancel this before
            # the event was counted (12-18 recheck). Counted, then the cancel goes on.
            if bound.expired():
                self._admitted_late([*matched, *claiming], str(event_id))
            raise
        # Every matched rule's run in one transaction (SORT row 15), in what is left of
        # the bound.
        runs = await self._queue_runs(
            matched, str(event_id), recorded, published, deadline=deadline, throttled=throttled
        )
        for rule in matched:
            run_id = runs.get(rule.id)
            if run_id is not None and rule.id not in throttled:
                self._drive_admitted(run_id, rule.id)
        return []

    async def _throttled_now(self, rule: AutomationRule) -> bool:
        """Whether the throttle would refuse ``rule``'s run now: its cooldown still on,
        or its hour's count, with the runs this process admitted whose throttle has not
        answered yet, at the limit (a cooldown lets one such run through). Every event
        a rule matched was recorded and driven until the throttle refused it, after a
        claim and two writes: a flood of events took the run pool and the run table
        with runs the throttle would refuse (SORT row 2). Such a run is recorded closed
        at once (``_queue_runs``), so a redelivery of its event still finds it, and no
        driver starts. Read only: Valkey that does not answer (or answers what it should
        not) leaves the decision to the throttle, which refuses what it cannot check."""
        now = datetime.now(UTC)
        deciding = self._deciding_by_rule.get(rule.id, 0)
        try:
            answer = await self._get_redis().eval(
                _THROTTLED_NOW_LUA_SCRIPT,
                2,
                f"automation:cooldown:{rule.id}",
                f"automation:throttle:{rule.id}",
                (now - timedelta(hours=1)).timestamp(),
            )
        except Exception:  # noqa: BLE001 - the throttle decides
            return False
        if (
            not isinstance(answer, list)
            or len(answer) != 2
            or any(type(value) is not int for value in answer)
        ):
            return False
        cooling, counted = answer
        if rule.cooldown_seconds > 0 and (cooling or deciding):
            self._coordination_blocks.pop(rule.id, None)
            return True
        if counted + deciding >= rule.max_triggers_per_hour:
            self._coordination_blocks.pop(rule.id, None)
            return True
        return False

    def _drive_admitted(self, run_id: UUID, rule_id: Any) -> None:
        """Drive a run this process admitted, counted for its rule as deciding until its
        throttle has answered or its driver ended (``_throttled_now``)."""
        task = self._spawn(self._drive(run_id))
        if task is None:
            return
        self._deciding[run_id] = rule_id
        self._deciding_by_rule[rule_id] = self._deciding_by_rule.get(rule_id, 0) + 1
        task.add_done_callback(lambda _task: self._decided(run_id))

    def _decided(self, run_id: UUID) -> None:
        """A run's throttle has answered, or its driver ended without asking it."""
        rule_id = self._deciding.pop(run_id, None)
        if rule_id is None:
            return
        left = self._deciding_by_rule.get(rule_id, 0) - 1
        if left > 0:
            self._deciding_by_rule[rule_id] = left
        else:
            self._deciding_by_rule.pop(rule_id, None)

    async def _made_before_runs_began(self, event_time: datetime) -> bool | None:
        """Whether an event made at ``event_time`` is older than this installation's
        durable runs (:data:`RUNS_SINCE_KEY`). The previous release kept no durable
        record of an event it ran, only its 300 s Valkey claim: a retry of that event
        published after the upgrade (the same id and time) came once the claim was
        gone, and ran its actions again. Such an
        event starts no run here; a worker of the previous release still running
        takes it as before. None when the database cannot say (not run, as an
        uncertain claim is not); no row: False."""
        if self._since is None:
            from sqlalchemy import select

            from app.db.session import AsyncSessionLocal
            from app.models.platform_settings import PlatformSetting

            try:
                async with AsyncSessionLocal() as db:
                    value = (
                        await db.execute(
                            select(PlatformSetting.value).where(
                                PlatformSetting.key == RUNS_SINCE_KEY
                            )
                        )
                    ).scalar_one_or_none()
            except Exception:
                logger.warning("Automation: when durable runs began could not be read")
                return None
            self._since = [_runs_since(value)]
        since = self._since[0]
        if since is None:
            return False
        if event_time.tzinfo is None:
            event_time = event_time.replace(tzinfo=UTC)
        return event_time < since

    async def _previous_release_claim(self, rule: AutomationRule, event_id: str) -> bool:
        """The event claim a worker of the previous release takes in Valkey, taken
        too, so that during an upgrade, with one of each version running, they do
        not both run the event (remove in 27.02). The claim lasts 300 seconds, as
        the previous release's did: an old worker that receives the same event after
        that runs it on its own (the upgrade window this covers is a restart, not a
        long mixed-version run). False: one has it, or Valkey
        cannot say (as before, and as the throttle does, an uncertain claim does
        not run the event)."""
        try:
            acquired = await self._get_redis().set(
                f"automation:exec:{rule.id}:{event_id}", "1", nx=True, ex=300
            )
        except Exception:
            self._coordination_refused(rule, "event claim unavailable or uncertain")
            return False
        if acquired is not True:
            if acquired is not None and acquired is not False:
                self._coordination_refused(rule, "invalid event claim response")
            return False
        return True

    async def _queue_run(
        self,
        rule: AutomationRule,
        event_id: str,
        event_data: dict[str, Any],
        published: str | None = None,
    ) -> UUID | None:
        """The run for this rule and event (:meth:`_queue_runs` for one rule)."""
        runs = await self._queue_runs([rule], event_id, event_data, published)
        return runs.get(rule.id)

    async def _queue_runs(
        self,
        rules: list[AutomationRule],
        event_id: str,
        event_data: dict[str, Any],
        published: str | None = None,
        *,
        deadline: float | None = None,
        throttled: set[Any] | None = None,
    ) -> dict[Any, UUID]:
        """The new runs for these rules and this event, by rule id: one transaction
        that holds each rule's row and inserts every run not recorded yet (another
        process, or a redelivery, has it: the insert is the claim across processes).
        A session and a commit per rule could outlast the bus's 10 s for an event many
        rules match, and the rules after lost their runs (SORT row 15). By ``deadline``
        (the event loop's clock), or within :data:`RUN_ADMIT_SECONDS` (row 9). The run
        of a rule in ``throttled`` is recorded finished, as a run the throttle refused
        ends: nothing ran, no history (row 2)."""
        refused = throttled or set()
        if not rules:
            return {}
        from sqlalchemy import select
        from sqlalchemy.dialects.postgresql import insert

        from app.db.session import AsyncSessionLocal
        from app.models.automation import AutomationRuleRecord, AutomationRunRecord

        # In rule id order, as PostgreSQL orders the ids: two processes admitting one
        # event insert the same keys in the same order, so neither waits on the other in
        # a cycle (a unique key one has inserted holds the other until it commits).
        ordered = sorted({str(rule.id): rule for rule in rules}.values(), key=lambda r: str(r.id))
        now = datetime.now(UTC)

        async def _admit() -> tuple[list[AutomationRule], dict[str, UUID]]:
            async with AsyncSessionLocal() as db:
                # Each rule's row under a key-share lock: a delete (which locks it for
                # update and counts the unfinished runs) either committed first, and the
                # rule is gone, or waits for these runs and then sees them. Each must
                # still be its snapshot's organization's: a rule id that came back under
                # another organization is not admitted.
                owners: dict[str, str] = {}
                for at in range(0, len(ordered), _ADMIT_ROWS):
                    held = await db.execute(
                        select(AutomationRuleRecord.id, AutomationRuleRecord.organization_id)
                        .where(
                            AutomationRuleRecord.id.in_(
                                [rule.id for rule in ordered[at : at + _ADMIT_ROWS]]
                            )
                        )
                        .order_by(AutomationRuleRecord.id)
                        .with_for_update(read=True, key_share=True)
                    )
                    owners.update((str(rule_id), str(owner)) for rule_id, owner in held.all())
                kept = [r for r in ordered if owners.get(str(r.id)) == str(r.organization_id)]
                if not kept:
                    await db.rollback()
                    return [], {}
                rows: list[dict[str, Any]] = [
                    {
                        "id": uuid4(),
                        "rule_id": rule.id,
                        "organization_id": rule.organization_id,
                        "event_id": event_id[:128],
                        "status": "finished" if rule.id in refused else "queued",
                        "finished_at": now if rule.id in refused else None,
                        "definition_digest": self._digest(rule),
                        "triggered_at": now,
                        "trigger_data": event_data,
                        "trigger_wire": published,
                        "next_action": 0,
                        "action_count": len(rule.actions or []),
                        "results": [],
                    }
                    for rule in kept
                ]
                runs: dict[str, UUID] = {}
                for at in range(0, len(rows), _ADMIT_ROWS):
                    made = await db.execute(
                        insert(AutomationRunRecord)
                        .values(rows[at : at + _ADMIT_ROWS])
                        .on_conflict_do_nothing(constraint="uq_automation_runs_rule_id")
                        .returning(AutomationRunRecord.rule_id, AutomationRunRecord.id)
                    )
                    runs.update((str(rule_id), run_id) for rule_id, run_id in made.all())
                await db.commit()
                return kept, runs

        loop = asyncio.get_running_loop()
        budget = RUN_ADMIT_SECONDS if deadline is None else deadline - loop.time()
        if budget <= 0:
            self._admitted_late(ordered, event_id)
            return {}
        ends = loop.time() + budget
        try:
            kept, runs = await asyncio.wait_for(_admit(), budget)
        except TimeoutError:
            self._admitted_late(ordered, event_id)
            return {}
        except asyncio.CancelledError:
            # As in process_event: cancelled while the insert's cleanup was awaited
            # past the bound, the event is counted before the cancel goes on.
            if loop.time() >= ends:
                self._admitted_late(ordered, event_id)
            raise
        except Exception:  # noqa: BLE001 - DB errors can embed the event's payload
            for rule in ordered:
                self._coordination_refused(rule, "the run could not be recorded")
            return {}
        for rule in kept:
            self._coordination_blocks.pop(rule.id, None)
        return {rule.id: runs[str(rule.id)] for rule in kept if str(rule.id) in runs}

    def _admitted_late(self, rules: list[AutomationRule], event_id: str) -> None:
        """An event whose runs could not be recorded within its bound: counted once,
        logged, and each matched rule shown refused. A run whose commit landed before
        the bound is queued, and the recovery pass drives it."""
        from app.core.metrics import automation_events_not_run_total

        automation_events_not_run_total.labels(reason="admission_timeout").inc()
        logger.warning(
            "Automation: event %s: its runs could not be recorded within %.0f s; %d "
            "matched rule(s) refused",
            event_id[:64],
            RUN_ADMIT_SECONDS,
            len(rules),
        )
        for rule in rules:
            self._coordination_refused(rule, "the run could not be recorded in time")

    def _spawn(self, work: Coroutine[Any, Any, Any]) -> asyncio.Task[Any] | None:
        if self._stopping:
            # A stop has begun and cancels the drivers it found: one started now (an
            # event already in flight) would outlive it, its lease lapsing mid-action.
            # The run is recorded and waits for the next start.
            work.close()
            return None
        task = asyncio.create_task(work)
        self._drivers.add(task)
        task.add_done_callback(self._drivers.discard)
        return task

    async def _hand_back_queued(self, run_id: UUID, token: UUID, lease: list[float]) -> None:
        """A run admitted but not yet asked of the throttle, left queued for the next
        start within a stop's bound: no lease, so it is claimed at once."""
        await self._step_until_lapse(
            run_id,
            token,
            lease,
            until=time.monotonic() + _stop_bound(),
            renew=False,
            status="queued",
            lease_token=None,
            lease_until=None,
        )

    async def _wake_later(self, run_id: UUID, seconds: int) -> None:
        await asyncio.sleep(seconds)
        if self._stopping:
            # A stop began while it slept: the run waits for the next start.
            return
        await self._drive(run_id)

    async def _claim_run(self, run_id: UUID, token: UUID) -> tuple[Any, bool] | None:
        """Take a run that is free to go on (no live lease, its delay served, not
        stopped during an action), and whether this is its first start."""
        from sqlalchemy import func, or_, select, update

        from app.models.automation import AutomationRunRecord as Run

        async with _run_sessions()() as db:
            row = (
                await db.execute(
                    select(Run.status)
                    .where(
                        Run.id == run_id,
                        Run.status.in_(_CLAIMABLE_RUN),
                        or_(Run.lease_until.is_(None), Run.lease_until < func.now()),
                        or_(Run.resume_at.is_(None), Run.resume_at <= func.now()),
                        Run.action_started_at.is_(None),
                    )
                    .with_for_update(skip_locked=True)
                )
            ).first()
            if row is None:
                await db.rollback()
                return None
            claimed = (
                await db.execute(
                    update(Run)
                    .where(Run.id == run_id)
                    .values(
                        lease_token=token,
                        lease_until=func.now() + timedelta(seconds=RUN_LEASE_SECONDS),
                        updated_at=func.now(),
                    )
                    .returning(
                        Run.id,
                        Run.rule_id,
                        Run.organization_id,
                        Run.definition_digest,
                        Run.triggered_at,
                        Run.trigger_data,
                        Run.trigger_wire,
                        Run.next_action,
                        Run.results,
                        Run.resume_at,
                    )
                )
            ).first()
            await db.commit()
        return claimed, row.status == "queued"

    async def _step_run(self, run_id: UUID, token: UUID, **values: Any) -> bool | None:
        """Record a step of a run this driver still holds; False when it lost it,
        None when the database could not record it."""
        from sqlalchemy import func, update

        from app.models.automation import AutomationRunRecord as Run

        if values.pop("renew", True):
            values["lease_until"] = func.now() + timedelta(seconds=RUN_LEASE_SECONDS)
        conditions = [Run.id == run_id, Run.lease_token == token, Run.status.notin_(_CLOSED_RUN)]
        at_action = values.pop("at_action", None)
        if at_action is not None:
            # Only while the run still stands at that action, started: an earlier
            # attempt the database answered late cannot land over a later step.
            conditions += [Run.next_action == at_action, Run.action_started_at.isnot(None)]
        turn = _ROW_WAIT.get()
        if turn is not None and turn.taken and not turn.stalled():
            # Another attempt of this write holds its turn: no connection is checked
            # out for an attempt that would ask nothing (G03-7, Low).
            return None
        mine = False
        me = object()
        try:
            try:
                while True:
                    if mine and turn is not None and turn.holder is not me:
                        # Queued again and the turn passed on meanwhile: no connection is
                        # checked out to find it out (gate 03 delta review, Low 3).
                        return None
                    async with _run_sessions()() as db:
                        # A step waits on no row lock past the run engine's lock wait:
                        # hedged attempts of one write (and of others) held a connection
                        # each for the 30 s command bound behind a row another attempt
                        # had updated and not committed, and took the run pool from an
                        # unrelated result. One refused so is
                        # asked again after the usual pause.
                        await db.execute(_lock_wait_sql())
                        statement = (
                            update(Run).where(*conditions).values(**values, updated_at=func.now())
                        )
                        if turn is None:
                            result = await db.execute(statement)
                        elif mine:
                            # Queued again (``_QUEUE_AGAIN``): the turn may have passed on
                            # meanwhile.
                            if turn.holder is not me:
                                return None
                            result = await self._wait_out_row_lock(db, statement, turn, me)
                        elif turn.taken and not turn.stalled():
                            # Another attempt of this write holds its turn
                            # (``_RowWait``): at the row, or ending its transaction.
                            # Asked again after the usual pause.
                            return None
                        else:
                            # A usable connection (the lock wait was set on it): this
                            # attempt takes its write's turn, free or held by one
                            # stalled where it holds no lock of the row.
                            turn.holder, turn.idle_since = me, None
                            mine = True
                            result = await self._wait_out_row_lock(db, statement, turn, me)
                        if result is None:
                            return None  # the turn passed on: this attempt asks nothing
                        if result is not _QUEUE_AGAIN:
                            await db.commit()
                    # The session closed: a connection handed back went to a run waiting
                    # for one first.
                    if result is not _QUEUE_AGAIN:
                        break
            finally:
                # Given back once the transaction has ended: committed, or rolled back
                # as the session closed; not by one whose turn passed on.
                if mine and turn is not None:
                    turn.give_back(me)
        except Exception:
            logger.warning("Could not record a step of automation run %s", run_id)
            return None
        return bool(getattr(result, "rowcount", 0))

    @staticmethod
    async def _wait_out_row_lock(db: Any, statement: Any, turn: _RowWait, me: object) -> Any:
        """``statement`` in a savepoint, tried again on the connection the attempt holds
        each time it gives up at the lock wait (``55P03``), until it lands or the attempt
        is abandoned (the write's bounds cancel it). Only the attempt holding its
        write's turn (``_RowWait``) asks, so a write holds at most one connection at its
        row. None once the turn has passed on from this attempt (it stalled where it
        held no lock of the row): it asks nothing more. ``_QUEUE_AGAIN`` when the run
        pool is full at a lock wait: the caller hands its connection back and asks again
        on the next it gets."""
        from sqlalchemy.exc import DBAPIError

        def idle(since: float | None) -> None:
            # Only the holder's own round trips count toward its stall.
            if turn.holder is me:
                turn.idle_since = since

        pause = RUN_LEASE_SECONDS / _ROW_WAIT_PAUSE_SHARE
        while True:
            if turn.holder is not me:
                return None
            idle(time.monotonic())  # opening the savepoint
            try:
                async with db.begin_nested():
                    # The SAVEPOINT itself, sent here while the holder counts as idle:
                    # left to the statement, a stall sending it kept the turn (G03-6
                    # delta review).
                    await db.connection()
                    if turn.holder is not me:
                        return None
                    idle(None)  # at the statement: it may take the row
                    try:
                        return await db.execute(statement)
                    except DBAPIError:
                        idle(time.monotonic())  # rolling back to the savepoint
                        raise
            except DBAPIError as error:
                state = getattr(error.orig, "sqlstate", None) or getattr(error.orig, "pgcode", None)
                if state != "55P03":
                    raise
            if _run_pool_full(db):
                # Another run may be waiting for a connection: this one goes back to the
                # pool, and the attempt queues for one again (``_RowWait``), as one that
                # holds no lock of the row.
                idle(time.monotonic())
                return _QUEUE_AGAIN
            idle(None)  # pausing between two tries
            await asyncio.sleep(pause)

    async def _within(
        self,
        step: Coroutine[Any, Any, _T],
        seconds: float,
        *,
        ended: Callable[[], None] | None = None,
    ) -> _T | None:
        """``step`` (a database step of a run) given ``seconds``; None when it did not
        answer in time. ``asyncio.wait_for`` waits for what it cancels to finish
        cancelling: a database call whose cleanup outlasted the lease left nothing of
        it for the steps that follow. The attempt given up on is cancelled and left to
        finish on its own (a step only lands while the run's lease token is this
        driver's, so a late one cannot land over a later step that gave the run up),
        kept in ``_abandoned`` until it has; so is one whose caller was cancelled.
        ``ended`` is called when the attempt itself ends, answered or not: a renewal
        that lands after it was given up on bounds the lease it may have taken."""
        task: asyncio.Task[_T] = asyncio.ensure_future(step)
        if ended is not None:
            task.add_done_callback(lambda _task: ended())
        try:
            done, _ = await asyncio.wait({task}, timeout=max(seconds, 0))
        except asyncio.CancelledError:
            self._abandon(task)
            raise
        if task in done:
            return task.result()
        self._abandon(task)
        return None

    def _abandon_all(self, tasks: set[asyncio.Task[tuple[float, Any]]]) -> None:
        """The attempts still out of a write that is done with (``_hedged``)."""
        for task in list(tasks):
            self._abandon(task)
        tasks.clear()

    def _abandon(self, task: asyncio.Task[Any]) -> None:
        if not task.done():
            task.cancel()
            self._abandoned.add(task)
            task.add_done_callback(self._abandoned.discard)

    async def _hand_back_through_stop(
        self, run_id: UUID, token: UUID, *, delay_served: bool, lease: list[float]
    ) -> None:
        """:meth:`_hand_back`, which itself goes on through a stop (shutdown) that comes
        while it asks the database: the action did not start, and recovery would close
        as interrupted an action that never ran."""
        await self._hand_back(run_id, token, delay_served=delay_served, lease=lease)

    async def _step_until_lapse(
        self,
        run_id: UUID,
        token: UUID,
        lease: list[float],
        *,
        until: float | None = None,
        closing: bool = False,
        pending: set[asyncio.Task[tuple[float, Any]]] | None = None,
        **values: Any,
    ) -> bool | None:
        """``_step_run`` asked again while the database may still hold the lease
                (:class:`_LeaseBound`; given ``until``, no later than that), each attempt given
                a sixth of the lease. True recorded; False the run is not this driver's (an
                earlier attempt the database answered late may have recorded a step that gives
                the lease up); None never recorded. An admission the database answered late is
                still followed by its first delay.

                Its attempts are hedged (``_hedged``), never cut: ``pending`` holds those still
                out for the caller (a stop's last bound goes on with them).

                ``closing``: a decided close is asked until the lease lapses or, if later, for
                a window of its own from when it is first asked (``_stop_bound``; no later than
                ``until``). Guarded by the
                token, it lands only while no other driver has claimed the run: a refusal
                decided after a read of the rule that outlasted the lease was never asked, the
                run stayed open, and recovery ran the refused action once the rule was on again;
        asked once past the lease, its one attempt was given
                four seconds, less than the run pool's checkout wait, or what was left of a
                lease about to lapse, and none after."""
        bound = _LeaseBound(lease, until)
        window: float | None = None
        if closing:
            window = time.monotonic() + _stop_bound()
            if until is not None:
                window = min(window, until)

        def left() -> float:
            held = bound.left()
            if window is None:
                return held
            return max(held, window - time.monotonic())

        # Every step asked here is hedged (``_hedged``), not cut at an attempt's bound: a
        # first delay or a hand-back cut while it queued for the run pool, then
        # PgBouncer, went to the back of both queues, and the run was closed unrun or
        # its action recorded as interrupted.
        out: set[asyncio.Task[tuple[float, Any]]] = set() if pending is None else pending
        try:
            answer, _sent = await self._hedged(
                lambda: self._step_run(run_id, token, **values), left, out, sure=bound.sure
            )
        finally:
            if pending is None:
                self._abandon_all(out)
        return cast(bool | None, answer)

    @staticmethod
    def _trigger_payload(run: Any) -> tuple[dict[str, Any], str | None]:
        """The trigger as the bus published it, which the actions receive, and its
        event's type (None for a run queued before that was kept): the recorded
        ``trigger_data`` lost what JSONB cannot hold (a NUL, NaN, an unpaired surrogate).
        A run queued before it was kept gets the recorded one."""
        published = getattr(run, "trigger_wire", None)
        if published:
            try:
                payload = json.loads(published)
            except ValueError:
                payload = None
            if isinstance(payload, dict):
                event_type = payload.pop(_WIRE_EVENT_TYPE, None)
                return payload, event_type
        return dict(run.trigger_data or {}), None

    async def _record_wait(
        self, run_id: UUID, token: UUID, lease: list[float], waiting: dict[str, Any]
    ) -> bool | None:
        """An action's first delay recorded (``waiting``): past an admission the throttle
        allowed, a missed write would leave the run to be closed unrun. Asked again while
        the lease lasts, and once more within a short bound when a stop comes while it
        is asked, the attempts still out going on in that bound (cut, one queued for the
        run pool, then PgBouncer, went to the back of both queues).
        """
        out: set[asyncio.Task[tuple[float, Any]]] = set()
        try:
            try:
                return await self._step_until_lapse(run_id, token, lease, pending=out, **waiting)
            except asyncio.CancelledError:
                await self._step_until_lapse(
                    run_id,
                    token,
                    lease,
                    until=time.monotonic() + _stop_bound(),
                    pending=out,
                    **waiting,
                )
                raise
        finally:
            self._abandon_all(out)

    async def _hand_back(
        self,
        run_id: UUID,
        token: UUID,
        *,
        delay_served: bool,
        lease: list[float],
        until: float | None = None,
    ) -> None:
        """Leave a run whose action did not start to a later driver, from that action:
        no action started, no lease, and a delay served before it still served (a
        ``resume_at`` already past). A database that cannot record it is asked again
        while it may still hold the lease (:class:`_LeaseBound`); after that, recovery
        closes the run as interrupted. A stop (shutdown) while it is asked (``until``
        None) hands it back once more within a short bound, the attempts still out going
        on in that bound: abandoned when the stop came, the one queued attempt that
        could land was lost, and recovery closed unrun an admitted run.
        """
        from sqlalchemy import func

        values: dict[str, Any] = {
            "renew": False,
            # Admitted (the throttle let it in): a later driver claims it and goes on
            # from this action without asking the throttle again.
            "status": "running",
            "action_started_at": None,
            "lease_token": None,
            "lease_until": None,
            # The database's clock, which the claim compares it with.
            "resume_at": func.now() if delay_served else None,
        }
        out: set[asyncio.Task[tuple[float, Any]]] = set()
        try:
            try:
                answer = await self._step_until_lapse(
                    run_id, token, lease, until=until, pending=out, **values
                )
            except asyncio.CancelledError:
                if until is None:
                    await self._step_until_lapse(
                        run_id,
                        token,
                        lease,
                        until=time.monotonic() + _stop_bound(),
                        pending=out,
                        **values,
                    )
                raise
        finally:
            self._abandon_all(out)
        if answer is None:
            logger.warning("Automation run %s could not be handed back", run_id)

    async def _record_result(
        self, run_id: UUID, token: UUID, lease: list[float], *, at_action: int, **values: Any
    ) -> bool:
        """Record an action's result on a run this driver still holds. The action has
        run, so a write the database missed is never a reason to run it again: the same
        result is recorded again until the lease would lapse (``lease[0]``: when the
        last acknowledged renewal was sent). False when the run is not this driver's.

        A stop (shutdown) while it is asked again records it once more within a short
        bound before the driver ends: the action ran, and the run's next step (go on,
        or end the chain) is in the same write. Unrecorded, recovery would close the
        run as interrupted and the actions after it would never run. The attempts still
        out when the stop comes go on in that bound (cut, one queued for a connection
        went to the back of the queue)."""
        out: set[asyncio.Task[tuple[float, Any]]] = set()
        try:
            try:
                return await self._record_result_until(
                    run_id, token, lease, at_action=at_action, until=None, pending=out, **values
                )
            except asyncio.CancelledError:
                await self._record_result_until(
                    run_id,
                    token,
                    lease,
                    at_action=at_action,
                    until=time.monotonic() + _stop_bound(),
                    pending=out,
                    **values,
                )
                raise
        finally:
            self._abandon_all(out)

    async def _record_result_until(
        self,
        run_id: UUID,
        token: UUID,
        lease: list[float],
        *,
        at_action: int,
        until: float | None,
        pending: set[asyncio.Task[tuple[float, Any]]] | None = None,
        **values: Any,
    ) -> bool:
        # Past the lease as this driver last heard of it, renewals the database made
        # may have gone unanswered (the keeper's, all through a long action): the result
        # is still asked for a short last bound, as guarded as every attempt (this
        # driver's token, the run still at this action with its start recorded). Its
        # attempts are hedged (``_hedged``): ``pending`` holds those still out.
        bound = _LeaseBound(lease, until)
        out: set[asyncio.Task[tuple[float, Any]]] = set() if pending is None else pending
        try:
            while True:
                done, sent = await self._hedged(
                    lambda: self._step_run(run_id, token, at_action=at_action, **values),
                    bound.left,
                    out,
                    sure=bound.sure,
                )
                if done:
                    lease[0] = max(lease[0], sent)
                    return True
                if done is None:
                    logger.warning("Automation run %s: an action's result was not recorded", run_id)
                    return False
                # No longer at that action: an attempt the database answered late (or
                # another attempt of this one) may have recorded it. Asked within the
                # same bound (a stop is not held up by a read that does not answer).
                recorded = await self._within(
                    self._result_recorded(run_id, token, values["next_action"]),
                    _attempt_bound(bound.left()),
                )
                if recorded is not None:
                    return recorded
                await asyncio.sleep(_retry_pause(bound.left()))
        finally:
            if pending is None:
                self._abandon_all(out)

    async def _hedged(
        self,
        step: Callable[[], Coroutine[Any, Any, Any]],
        left: Callable[[], float],
        pending: set[asyncio.Task[tuple[float, Any]]],
        *,
        sure: Callable[[], float] | None = None,
    ) -> tuple[Any, float]:
        """``step`` (a guarded database step of a run) asked until an attempt answers:
        (its answer, when it was sent); (None, 0.0) once ``left()`` runs out. An attempt
        not answered within its bound (``_attempt_bound``) is not cut: another starts
        beside it, up to ``_ATTEMPTS_AT_ONCE`` out at once, and the first answer is
        taken (each lands only while the run is this driver's, at that step: a second
        that lands after the first changes nothing). Cut, an attempt still queued for a
        connection (the run pool's, then PgBouncer's) went to the back of both queues,
        and the next one was cut there too. One that fails is
        followed by the usual pause (``_retry_pause``). ``pending``: the attempts still
        out, the caller's to abandon (``_abandon_all``) or hand on to a stop's bound.

        ``sure``: how long the database surely still holds the run's lease
        (``_LeaseBound.sure``). While it lasts, the next attempt starts by half of what
        is left of it, early enough to leave a healthy reconnect its share
        (``_reconnect_share``) while that leaves a quarter of it or half a second,
        whichever is less; past it, after a
        hundred-and-twentieth of the lease (half a second; one that answered at once,
        refused, is followed by the usual pause, which may be shorter): timed from the
        lease as last renewed, with its margin, a hand-back whose first attempt stalled
        before a connection asked again after the real lease, and another worker's
        recovery closed the allowed run unrun first (G03-7); half
        alone left a reconnect too little, and the schedule jumped back to a whole attempt
        bound once the sure lease was out (its delta review), and half a second at the
        least while it lasted came after a lease of less (the next one), and a quarter
        of six seconds after a reconnect needing all but half a second of them (the one
        after)."""

        # One attempt at a time waits out a locked row (``_RowWait``): it waits on the
        # connection it got, trying again at each lock wait, so the write keeps one
        # place; the others give up at the lock wait and go back to the queues. All
        # giving up, a write whose row came free late was asked by attempts each queued
        # anew for a connection, and the last of them came after the stop's bound.
        # The turn is the write's, whichever call
        # asks it: attempts carried into a stop's bound (``pending``) bring theirs, and
        # a stop gave the write a second waiter, holding the run pool's last connection
        # from another run's result.
        turn = (
            next(
                (
                    carried
                    for task in pending
                    if (carried := task.get_context().get(_ROW_WAIT)) is not None
                ),
                None,
            )
            or _RowWait()
        )

        async def _attempt(sent: float) -> tuple[float, Any]:
            _ROW_WAIT.set(turn)
            return sent, await step()

        next_at = time.monotonic()
        while True:
            remaining = left()
            if remaining <= 0:
                return None, 0.0
            now = time.monotonic()
            if now >= next_at and len(pending) < _ATTEMPTS_AT_ONCE:
                bound = _attempt_bound(remaining)
                if sure is not None:
                    held = sure()
                    bound = min(
                        bound,
                        min(
                            held / 2,
                            max(held - _reconnect_share(), min(held / 4, RUN_LEASE_SECONDS / 120)),
                        )
                        if held > 0
                        else RUN_LEASE_SECONDS / 120,
                    )
                # A holder unanswered this long where it holds no lock of the row
                # gives the turn to the next attempt (G03-6).
                turn.bound = bound
                pending.add(asyncio.ensure_future(_attempt(now)))
                next_at = now + bound
            if len(pending) >= _ATTEMPTS_AT_ONCE:
                wait = remaining  # until one of them answers
            else:
                wait = max(0.0, min(next_at - time.monotonic(), remaining))
            if not pending:
                await asyncio.sleep(wait)
                continue
            done, _ = await asyncio.wait(pending, timeout=wait, return_when=asyncio.FIRST_COMPLETED)
            failed = False
            for task in done:
                pending.discard(task)
                sent, answer = task.result()
                if answer is not None:
                    return answer, sent
                failed = True
            if failed:
                next_at = min(next_at, time.monotonic() + _retry_pause(left()))

    async def _result_recorded(self, run_id: UUID, token: UUID, next_action: int) -> bool | None:
        """Whether this driver's result step is what the run shows (still its, at
        ``next_action``, no action started); None when the database cannot say."""
        from sqlalchemy import select

        from app.models.automation import AutomationRunRecord as Run

        try:
            async with _run_sessions()() as db:
                row = (
                    await db.execute(
                        select(
                            Run.lease_token, Run.status, Run.next_action, Run.action_started_at
                        ).where(Run.id == run_id)
                    )
                ).one_or_none()
        except Exception:
            logger.warning("Could not read automation run %s", run_id)
            return None
        return bool(
            row is not None
            and row.lease_token == token
            and row.status not in _CLOSED_RUN
            and row.next_action == next_action
            and row.action_started_at is None
        )

    async def _lease_for_deciding(
        self, run_id: UUID, token: UUID, lease: list[float]
    ) -> bool | None:
        """Whether the lease leaves, counted from when its last acknowledged renewal was
        sent (``lease[0]``), the deciding margin (``_deciding_margin``): the decision's
        own bound and its first durable step's window after it. An admission answered
        late left the database's lease (from its transaction's start) nearly gone; the
        throttle let the run in and the first delay, queued for a connection, came after
        the lease, and recovery closed unrun a run the throttle had counted.
        Short, the lease is renewed first, twice at most; still
        short (or not answered), None; the run no longer this driver's, False."""
        for attempt in range(3):
            if RUN_LEASE_SECONDS - (time.monotonic() - lease[0]) > _deciding_margin():
                return True
            if attempt == 2:
                break
            sent = time.monotonic()
            renewed = await self._step_until_lapse(
                run_id, token, lease, until=time.monotonic() + RUN_LEASE_SECONDS / 6
            )
            if renewed is False:
                return False
            if not renewed:
                return None
            lease[0] = max(lease[0], sent)
        return None

    async def _keep_lease(self, run_id: UUID, token: UUID, lease: list[float]) -> None:
        """Renew the lease while an action runs (the task is cancelled when the action
        ends). A renewal the database did not answer is tried again, past the lease as
        this keeper last heard of it too: renewals the database made may have gone
        unanswered, and a keeper that stopped let the lease lapse under a handler still
        at work (recovery closed the run and the rest of the chain was lost). Every
        renewal is guarded by this driver's token: one that finds the run no longer this
        driver's stops. ``lease``: when the last acknowledged renewal was sent (this
        keeper's, or the one before the action), and when the last renewal that may
        have been made ended (:class:`_LeaseBound`)."""
        # A third of the lease after the last acknowledged renewal was sent, not after
        # the keeper started: started late in a lease (a throttle asked past a late
        # admission), its first renewal came after most of it.
        next_at = lease[0] + RUN_LEASE_SECONDS / 3

        def _ended() -> None:
            # A renewal given up on (or cut off when the action ended) may land late,
            # while its cancelling finishes: the lease it took counts from its end.
            lease[1] = max(lease[1], time.monotonic())

        while True:
            await asyncio.sleep(max(0.0, next_at - time.monotonic()))
            left = RUN_LEASE_SECONDS - (time.monotonic() - lease[0])
            sent = time.monotonic()
            # A database that does not answer is given a sixth of the lease, so a
            # stalled renewal (however long its cancelling takes) leaves time for
            # another before the lease lapses.
            held = await self._within(
                self._step_run(run_id, token),
                min(left, RUN_LEASE_SECONDS / 6) if left > 0 else RUN_LEASE_SECONDS / 6,
                ended=_ended,
            )
            # Answered or not, the database may have made it.
            lease[1] = max(lease[1], time.monotonic())
            if held is False:
                return
            if held:
                lease[0] = max(lease[0], sent)
                next_at = lease[0] + RUN_LEASE_SECONDS / 3
            else:
                next_at = time.monotonic() + RUN_LEASE_SECONDS / 20

    async def _drive(self, run_id: UUID) -> None:
        """Run a run's actions from where it stands, recording each."""
        if self._stopping:
            # A driver scheduled before a stop began claims nothing: the run stays as
            # it stands for the next start.
            return
        token = uuid4()
        # When this driver's lease was last taken or renewed with an answer (sent), and
        # when the last call that may have taken or renewed it ended (_LeaseBound).
        held = [time.monotonic(), 0.0]
        claimed = await self._claim_run(run_id, token)
        held[1] = time.monotonic()
        if claimed is None:
            return
        run, first_start = claimed
        results: list[dict[str, Any]] = list(run.results or [])
        selected = await self._close_if_changed(
            run, token, results, counted=not first_start, lease=held
        )
        if isinstance(selected, str):
            if selected == "closed":
                # Closed in the transaction that found the change: its history row and
                # count follow (or recovery writes them, once).
                await self._record_run(run.id)
            return  # or "lost": the run is not this driver's
        if selected is None:
            # The database could not say what the rule is: nothing ran and nothing was
            # decided, so the run is left as it stands (still queued, or admitted at
            # this action) for a later driver, not closed as a changed definition.
            await self._step_until_lapse(
                run.id,
                token,
                held,
                until=time.monotonic() + RUN_LEASE_SECONDS / 6,
                renew=False,
                lease_token=None,
                lease_until=None,
            )
            return
        rule = selected[0]
        # A queued run is admitted once. It is ``admitting`` while the throttle
        # decides; the first step recorded past it (running, or waiting out a delay)
        # admits it, and a refusal finishes it. A run that stops while admitting is
        # closed by recovery without running: never checked twice, never run after a
        # refusal it could not record.
        if first_start and self._stopping:
            # A stop began after the claim: the run is not admitted now. Handed back
            # queued, for the next start; never admitting while the engine stops, where
            # a cancelled throttle check would close it unrun.
            await self._step_until_lapse(
                run.id,
                token,
                held,
                until=time.monotonic() + _stop_bound(),
                renew=False,
                lease_token=None,
                lease_until=None,
            )
            return
        if first_start:
            sent = time.monotonic()
            try:
                if not await self._step_run(run.id, token, status="admitting"):
                    return
                held[:] = [sent, time.monotonic()]
                if self._stopping:
                    # The stop began while the admission was written: its throttle not
                    # yet asked, the run is handed back queued as above.
                    await self._hand_back_queued(run.id, token, held)
                    return
                deciding = await self._lease_for_deciding(run.id, token, held)
            except asyncio.CancelledError:
                # Cancelled itself (a stop that came during the admission's write or the
                # renewal before the throttle; the flag above only sees one that came
                # before): the throttle not yet asked, the run is handed back queued in
                # the stop's bound. Left admitting, recovery closed it unrun (SORT row 3).
                await self._hand_back_queued(run.id, token, held)
                raise
            if not deciding:
                # Not asked: the throttle let nothing in. Recovery closes the admitting
                # run unrun, as any admission it cannot carry.
                return
        allowed = True
        if first_start:
            # The throttle answers under a keeper of the lease (a slow answer outlasted
            # the lease, and the first step after it missed it).
            keeper = asyncio.create_task(self._keep_lease(run.id, token, held))
            try:
                allowed = await self._check_throttle(rule)
            finally:
                keeper.cancel()
                held[1] = max(held[1], time.monotonic())
                # Its answer is in the throttle's own count now (``_throttled_now``).
                self._decided(run.id)
            # Allowed, the run is counted, and its first step (the first action's start
            # and its hand-back, or the first delay) needs the deciding margin: a
            # throttle that answered slowly left the lease checked before it too short
            # for both, and recovery closed unrun a run the throttle had counted.
            # Short of it (the keeper's renewals not answered while
            # the throttle was asked), the admitted run is handed back at once, from its
            # first action, for a later driver to go on without asking the throttle
            # again: a renewal first was a stop point that left the counted run
            # admitting, and its own bound could outlast what was left of the lease
            # A stop while it is handed back asks again in the stop's bound
            # (``_hand_back``).
            if allowed and RUN_LEASE_SECONDS - (time.monotonic() - held[0]) <= _deciding_margin():
                await self._hand_back(run.id, token, delay_served=False, lease=held)
                return
        if first_start and not allowed:
            # Throttled as an inline run was: nothing ran, no history. Asked again
            # while the lease lasts; never recorded, recovery closes it unrun.
            await self._step_until_lapse(
                run.id,
                token,
                held,
                renew=False,
                status="finished",
                finished_at=datetime.now(UTC),
                lease_token=None,
                lease_until=None,
            )
            return
        authority = self._execution_authority.set(deepcopy(rule))
        try:
            trigger_data, event_type = self._trigger_payload(run)
            context = {
                "rule_id": str(rule.id),
                "rule_name": rule.name,
                "execution_id": str(run.id),
                "event_type": event_type,
                "trigger_data": trigger_data,
                "organization_id": str(rule.organization_id),
                "actor_id": str(_rule_author(rule)) if _rule_author(rule) else None,
            }
            delay_served = run.resume_at is not None
            index = run.next_action
            while index < len(rule.actions):
                action = rule.actions[index]
                if action.delay_seconds > 0 and not delay_served:
                    resume_at = datetime.now(UTC) + timedelta(seconds=action.delay_seconds)
                    waiting: dict[str, Any] = {
                        "renew": False,
                        "status": "waiting",
                        "resume_at": resume_at,
                        "lease_token": None,
                        "lease_until": None,
                    }
                    # Past an admission the throttle allowed, a missed write would
                    # leave the run to be closed unrun (``_record_wait``).
                    waits = await self._record_wait(run.id, token, held, waiting)
                    if waits:
                        self._spawn(self._wake_later(run.id, action.delay_seconds))
                    return
                leased = time.monotonic()
                # When the run's lease was last taken or renewed with an answer (sent):
                # the start, then each renewal, the last check's included; and when the
                # last call that may have taken or renewed it ended (_LeaseBound).
                lease = [leased, held[1]]
                entered = [False]
                refused = [False]
                # A hand-back under way asks again in a stop's bound itself
                # (``_hand_back``): the stop's handler below does not ask a second
                # time (two bounds ran past the graceful timeout).
                handing = [False]
                try:
                    # A sixth of the lease: a start the database recorded but does not
                    # answer leaves the rest of the lease to hand the run back.
                    started = await self._within(
                        self._step_run(
                            run.id,
                            token,
                            status="running",
                            resume_at=None,
                            action_started_at=datetime.now(UTC),
                        ),
                        RUN_LEASE_SECONDS / 6,
                    )
                    lease[1] = max(lease[1], time.monotonic())
                    if started is None:
                        # The database may have recorded the start or not; the action
                        # was not called. Hand the run back from this action, or
                        # recovery would close as interrupted an action that never
                        # started.
                        handing[0] = True
                        await self._hand_back(
                            run.id, token, delay_served=action.delay_seconds > 0, lease=lease
                        )
                        return
                    if not started:
                        return
                    keeper = asyncio.create_task(self._keep_lease(run.id, token, lease))
                    hold = self._run_hold.set((run.id, token, lease))
                    hold_missed = [False]
                    missed = self._hold_missed.set(hold_missed)
                    entering = self._hold_entered.set(entered)
                    refusing = self._hold_refused.set(refused)
                    # The shared write helpers record the device's answer under this
                    # run and action, for recovery to read (G03-7).
                    from app.services.device_writes import automation_action

                    marking = automation_action.set((run.id, index))
                    try:
                        result = await self._execute_action(
                            replace(action, delay_seconds=0), context
                        )
                    finally:
                        automation_action.reset(marking)
                        self._hold_refused.reset(refusing)
                        self._hold_entered.reset(entering)
                        self._hold_missed.reset(missed)
                        self._run_hold.reset(hold)
                        keeper.cancel()
                        # A renewal may be in flight as the keeper stops, and the
                        # database may still make it: the result is asked through the
                        # lease that renewal may take. Marked here, before the result's
                        # first attempt (the keeper stops only at its next turn).
                        lease[1] = max(lease[1], time.monotonic())
                except asyncio.CancelledError:
                    if not entered[0] and not refused[0] and not handing[0]:
                        # Stopped (a shutdown) before the handler was called: its start
                        # may be recorded, and recovery would close as interrupted an
                        # action that never ran. Handed back within a short bound, so a
                        # stop is not held up by a database that does not answer, and
                        # from the last acknowledged renewal: a check that outlasted
                        # the first lease while the keeper renewed it still has its
                        # lease to hand the run back in. A run whose last check refused
                        # the action is not handed back: recovery closes it with the
                        # action's start recorded, and nothing after it runs.
                        await self._hand_back(
                            run.id,
                            token,
                            delay_served=action.delay_seconds > 0,
                            lease=lease,
                            until=time.monotonic() + _stop_bound(),
                        )
                    raise
                if hold_missed[0]:
                    # The action did not start: the run is left for a later driver,
                    # from this action, if it is still this driver's.
                    await self._hand_back_through_stop(
                        run.id, token, delay_served=action.delay_seconds > 0, lease=lease
                    )
                    return
                entry = _action_entry(result)
                results.append(entry)
                index += 1
                delay_served = False
                stop = not result.success and (result.stop_chain or not action.continue_on_error)
                next_action = len(rule.actions) if stop else index
                # Kept apart first, where no run's row is waited on: a step that is then
                # not recorded leaves the result to recovery, which folds it in and
                # goes on, instead of closing the run as unknown (G03-6).
                kept = asyncio.ensure_future(
                    self._keep_result(run.id, index - 1, entry, next_action)
                )
                try:
                    await asyncio.shield(kept)
                except asyncio.CancelledError:
                    # A stop: the result goes on being kept, and the step is asked once
                    # more within the stop's bound, as ``_record_result`` asks it.
                    self._keeping.add(kept)
                    kept.add_done_callback(self._keeping.discard)
                    await self._record_result_until(
                        run.id,
                        token,
                        lease,
                        at_action=index - 1,
                        until=time.monotonic() + _stop_bound(),
                        results=results,
                        next_action=next_action,
                        action_started_at=None,
                    )
                    raise
                # A failed action that ends the chain ends it in the same commit as
                # its result: a restart then finishes the run, never goes on.
                if not await self._record_result(
                    run.id,
                    token,
                    lease,
                    at_action=index - 1,
                    results=results,
                    next_action=next_action,
                    action_started_at=None,
                ):
                    return
                held = lease
                if stop:
                    break
            await self._finish_run(run, token, results, lease=held)
        finally:
            self._execution_authority.reset(authority)

    async def _keep_result(
        self, run_id: UUID, action_index: int, entry: dict[str, Any], next_action: int
    ) -> bool:
        """Keep a finished action's result apart from its run's row (G03-6), within
        :data:`_KEEP_RESULT_SECONDS`; whether it was kept. Never raises: a result not
        kept here is still recorded with the run's step, as before."""
        from sqlalchemy.dialects.postgresql import insert

        from app.models.automation import AutomationRunResultRecord as Kept

        async def _insert() -> None:
            async with _result_sessions()() as db:
                await db.execute(
                    insert(Kept)
                    .values(
                        run_id=run_id,
                        action_index=action_index,
                        entry=entry,
                        next_action=next_action,
                    )
                    .on_conflict_do_nothing(index_elements=["run_id", "action_index"])
                )
                await db.commit()

        try:
            await asyncio.wait_for(_insert(), _KEEP_RESULT_SECONDS)
        except Exception:  # noqa: BLE001 - DB errors can carry the entry's payload
            logger.warning(
                "Automation run %s: action %d's result was not kept apart",
                run_id,
                action_index + 1,
            )
            return False
        return True

    async def _kept_result(self, row: Any) -> tuple[dict[str, Any], int] | None:
        """The result a stopped run's driver kept apart for the action the run was in
        (``_keep_result``), with the step it decided; None when none was kept.
        :class:`_AnswerUnreadable` when it could not be read."""
        from sqlalchemy import select

        from app.db.session import AsyncSessionLocal
        from app.models.automation import AutomationRunResultRecord as Kept

        try:
            async with AsyncSessionLocal() as db:
                kept = (
                    await db.execute(
                        select(Kept.entry, Kept.next_action).where(
                            Kept.run_id == row.id, Kept.action_index == row.next_action
                        )
                    )
                ).first()
        except Exception:
            raise _AnswerUnreadable from None
        if kept is None or not isinstance(kept.entry, dict):
            return None
        return dict(kept.entry), int(kept.next_action)

    async def _fold_kept_result(
        self, row: Any, results: list[dict[str, Any]], next_action: int
    ) -> bool:
        """Record a kept result as the step its driver did not record (G03-6): the run
        goes on from ``next_action`` (or ends there). Guarded as recovery's close is:
        only the action recovery saw stop. True when this pass recorded it."""
        from sqlalchemy import func, update

        from app.models.automation import AutomationRunRecord as Run

        try:
            async with _run_sessions()() as db:
                result = await db.execute(
                    update(Run)
                    .where(
                        Run.id == row.id,
                        Run.status.notin_(_CLOSED_RUN),
                        Run.lease_until < func.now(),
                        Run.lease_token == row.lease_token,
                        Run.next_action == row.next_action,
                        Run.action_started_at == row.action_started_at,
                    )
                    .values(
                        results=results,
                        next_action=next_action,
                        action_started_at=None,
                        updated_at=func.now(),
                    )
                )
                await db.commit()
        except Exception:
            # DB driver errors can embed SQL parameters, including action payloads.
            logger.error("Automation run %s: a kept result could not be recorded", row.id)
            return False
        return bool(getattr(result, "rowcount", 0))

    async def _finish_run(
        self,
        run: Any,
        token: UUID | None,
        results: list[dict[str, Any]],
        *,
        stopped: str | None = None,
        counted: bool = True,
        lease: list[float] | None = None,
    ) -> bool:
        """Close the run, then write its history row (``_record_run``), then count its
                trigger (``_count_run``); True once it is closed. ``token`` None: recovery
                closes a run whose driver stopped (``stopped`` says where). ``counted`` False:
                the run never got past its admission, so the rule's trigger count is left as it
                was. ``lease`` (:class:`_LeaseBound`): a driver asks again while the database
                may still hold its lease, and once more within a short bound when a stop comes
                meanwhile.

                The closing is the run's row alone (``recording``, with what its history says),
                so it waits on no other row: a stop is decided once it commits. The history row
                that follows checks its keys against the rule's and the organization's rows,
                and one held elsewhere (an organization locked for update) timed the insert out
                and, in one commit, rolled the closing back with it: a run its driver had
                stopped (its rule turned off) was recovered and run once the rule was on again.
        A history row or a count not written now is
                written by recovery, once."""
        from sqlalchemy import func, update

        from app.models.automation import AutomationRunRecord as Run

        values = self._closing_values(results, stopped=stopped, counted=counted)
        if token is not None:
            if lease is None:
                closed = await self._step_run(run.id, token, renew=False, **values)
            else:
                closed = await self._close_through_stop(run.id, token, lease, values)
        else:
            try:
                async with _run_sessions()() as db:
                    result = await db.execute(
                        update(Run)
                        .where(
                            Run.id == run.id,
                            Run.status.notin_(_CLOSED_RUN),
                            # Only the action recovery saw stop: a driver that renewed,
                            # finished it and went on since is not closed from that
                            # old reading.
                            Run.lease_until < func.now(),
                            Run.lease_token == run.lease_token,
                            Run.next_action == run.next_action,
                            Run.action_started_at == run.action_started_at,
                        )
                        .values(**values, updated_at=func.now())
                    )
                    await db.commit()
                closed = bool(getattr(result, "rowcount", 0))
            except Exception:
                # DB driver errors can embed SQL parameters, including action payloads.
                logger.error("Failed to close automation run %s", run.id)
                closed = None
        if not closed:
            return False
        await self._record_run(run.id)
        return True

    @staticmethod
    def _closing_values(
        results: list[dict[str, Any]], *, stopped: str | None, counted: bool
    ) -> dict[str, Any]:
        """What a run's close writes (``_finish_run``)."""
        return {
            "status": "recording",
            "finished_at": datetime.now(UTC),
            "lease_token": None,
            "lease_until": None,
            "action_started_at": None,
            "results": results,
            "stopped": stopped[:2000] if stopped else None,
            "counted": counted,
        }

    async def _close_if_changed(
        self,
        run: Any,
        token: UUID,
        results: list[dict[str, Any]],
        *,
        counted: bool,
        lease: list[float],
    ) -> list[AutomationRule] | str | None:
        """The run's rule as committed (``_read_rules``), read in one transaction with
        the run's row held while it is this driver's and open; a definition changed or
        gone closes the run in that same transaction: "closed". Decided and closed in
        two steps, a close that queued for a connection past the lease let recovery
        claim the run meanwhile, and the rule on again ran the refused action;
        a claim passes over a row held here (``skip_locked``) and
        finds it closed after. "lost": the run is not this driver's. None: the database
        could not answer, and nothing was decided or written.

        The transaction is given a sixth of the lease (each of its statements could
        wait the engine's 30 s command bound while it held the run's row).
        A close it decided and did not commit (an error, its
        bound, a stop) is asked as a decided close (``_step_until_lapse``, guarded by
        the token; through a stop, within a stop's last bound): rolled back with the
        transaction, the run was handed back (or left to recovery), and the rule on
        again ran the action it had refused.

        It decides only while the database's own clock gives the lease time for the
        transaction and that decided close (``_deciding_margin``): a claim slow to be
        answered left a lease about to lapse, the close's commit failed, and another
        driver claimed the run before the close was asked again.
        Short of it, the lease is renewed first (committed), and the check asked
        once more; still short, nothing is decided (None)."""
        decided: list[dict[str, Any]] = []
        for _turn in range(2):
            answer = await self._decide(
                run, token, results, counted=counted, decided=decided, lease=lease
            )
            if answer != "short":
                return answer
            sent = time.monotonic()
            renewed = await self._step_until_lapse(
                run.id, token, lease, until=time.monotonic() + RUN_LEASE_SECONDS / 6
            )
            if renewed is False:
                return "lost"
            if not renewed:
                return None
            lease[0] = max(lease[0], sent)
        return None

    async def _decide(
        self,
        run: Any,
        token: UUID,
        results: list[dict[str, Any]],
        *,
        counted: bool,
        decided: list[dict[str, Any]],
        lease: list[float],
    ) -> list[AutomationRule] | str | None:
        """One turn of :meth:`_close_if_changed`: "short" when the lease could not hold
        the decision."""
        try:
            answer = await self._within(
                self._check_definition(run, token, results, counted=counted, decided=decided),
                RUN_LEASE_SECONDS / 6,
            )
        except asyncio.CancelledError:
            if decided:
                out: set[asyncio.Task[tuple[float, Any]]] = set()
                try:
                    await self._step_until_lapse(
                        run.id,
                        token,
                        lease,
                        until=time.monotonic() + _stop_bound(),
                        renew=False,
                        closing=True,
                        pending=out,
                        **decided[0],
                    )
                finally:
                    self._abandon_all(out)
            raise
        if answer is None and decided:
            closed = await self._close_through_stop(run.id, token, lease, decided[0])
            return "closed" if closed else "lost"
        return answer

    async def _check_definition(
        self,
        run: Any,
        token: UUID,
        results: list[dict[str, Any]],
        *,
        counted: bool,
        decided: list[dict[str, Any]],
    ) -> list[AutomationRule] | str | None:
        """The transaction of :meth:`_close_if_changed`; ``decided`` gets the close's
        values once it finds the definition changed or gone, before it writes them."""
        from sqlalchemy import func, select, update

        from app.models.automation import AutomationRunRecord as Run

        try:
            async with contextlib.AsyncExitStack() as ending:
                db = await ending.enter_async_context(_run_sessions()())
                await db.execute(_lock_wait_sql())
                held = (
                    await db.execute(
                        select(
                            Run.id,
                            # The database's clock (this transaction began with the
                            # lock wait just before): the lease it holds, not the one
                            # this driver measured from before its claim was answered.
                            Run.lease_until > func.now() + timedelta(seconds=_deciding_margin()),
                        )
                        .where(
                            Run.id == run.id,
                            Run.lease_token == token,
                            Run.status.notin_(_CLOSED_RUN),
                        )
                        .with_for_update()
                    )
                ).one_or_none()
                if held is None:
                    _end_apart(ending.pop_all().aclose)
                    return "lost"
                if not held[1]:
                    _end_apart(ending.pop_all().aclose)
                    return "short"
                selected = await self._read_rules(
                    organization_id=run.organization_id, rule_id=run.rule_id, db=db
                )
                if selected is None:
                    _end_apart(ending.pop_all().aclose)
                    return None
                if len(selected) == 1 and self._digest(selected[0]) == run.definition_digest:
                    await db.commit()
                    _end_apart(ending.pop_all().aclose)
                    return selected
                values = self._closing_values(
                    results,
                    stopped="Automation definition changed or unavailable; the run stopped",
                    counted=counted,
                )
                decided.append(values)
                await db.execute(
                    update(Run)
                    .where(Run.id == run.id, Run.lease_token == token)
                    .values(**values, updated_at=func.now())
                )
                await db.commit()
                _end_apart(ending.pop_all().aclose)
        except Exception:
            logger.warning("Could not check the definition of automation run %s", run.id)
            return None
        return "closed"

    async def _close_through_stop(
        self, run_id: UUID, token: UUID, lease: list[float], values: dict[str, Any]
    ) -> bool | None:
        """The closing step (``_step_until_lapse``); a stop (shutdown) while it asks
        the database again asks once more within a short bound before it ends the
        driver: a closing that never landed left the run open, and a driver after the
        restart decided it again. The attempts still out go
        on in that bound."""
        out: set[asyncio.Task[tuple[float, Any]]] = set()
        try:
            try:
                return await self._step_until_lapse(
                    run_id, token, lease, renew=False, closing=True, pending=out, **values
                )
            except asyncio.CancelledError:
                await self._step_until_lapse(
                    run_id,
                    token,
                    lease,
                    until=time.monotonic() + _stop_bound(),
                    renew=False,
                    closing=True,
                    pending=out,
                    **values,
                )
                raise
        finally:
            self._abandon_all(out)

    async def _record_run(self, run_id: UUID) -> bool:
        """Write a closed run's history row (under the run's id), once: the run moves on
        from ``recording`` (to ``counting``, or ``finished`` when its trigger is not
        counted) in the same commit; then count it (``_count_run``). The row's key
        checks wait on the rule's and the organization's rows no longer than
        ``_lock_wait_sql``; a row not written now (a row held elsewhere, the database
        away) leaves the run ``recording`` for recovery, its stop decided all the
        same."""
        from sqlalchemy import case, func, select, update

        from app.models.automation import AutomationExecutionRecord, AutomationRuleRecord
        from app.models.automation import AutomationRunRecord as Run

        try:
            async with _run_sessions()() as db:
                # The history row's key checks wait no longer than this (a rule being
                # deleted, an organization locked for update, holds its row).
                await db.execute(_lock_wait_sql())
                row = (
                    await db.execute(
                        update(Run)
                        .where(Run.id == run_id, Run.status == "recording")
                        .values(
                            status=case((Run.counted, "counting"), else_="finished"),
                            updated_at=func.now(),
                        )
                        .returning(
                            Run.rule_id,
                            Run.organization_id,
                            Run.triggered_at,
                            Run.trigger_data,
                            Run.results,
                            Run.stopped,
                            Run.counted,
                            Run.finished_at,
                        )
                        # Read from the row, not matched to objects a session holds.
                        .execution_options(synchronize_session=False)
                    )
                ).first()
                if row is None:
                    await db.rollback()
                    return False
                results = list(row.results or [])
                failed = [r for r in results if not r.get("success")]
                error = row.stopped
                if error is None and failed:
                    error = "; ".join(
                        f"Action {r.get('action_type')} failed: {r.get('error')}" for r in failed
                    )
                finished_at = row.finished_at or datetime.now(UTC)
                db.add(
                    AutomationExecutionRecord(
                        id=run_id,
                        # The rule while it exists, else none: a previous release's
                        # worker deletes a rule whatever its runs (this release refuses
                        # while one is unfinished), and a history naming the deleted
                        # rule was refused by its key on every recovery pass, the run
                        # left ``recording`` for good (gate 03, SORT row 140).
                        rule_id=select(AutomationRuleRecord.id)
                        .where(AutomationRuleRecord.id == row.rule_id)
                        .scalar_subquery(),
                        # The name the rule has now: the history keeps it once the
                        # rule is deleted (G03-2).
                        rule_name=select(AutomationRuleRecord.name)
                        .where(AutomationRuleRecord.id == row.rule_id)
                        .scalar_subquery(),
                        organization_id=row.organization_id,
                        triggered_at=row.triggered_at,
                        trigger_data=row.trigger_data,
                        actions_executed=results,
                        success=not failed and row.stopped is None,
                        error=error[:2000] if error else None,
                        duration_ms=(finished_at - row.triggered_at).total_seconds() * 1000,
                    )
                )
                await db.commit()
        except Exception:
            # DB driver errors can embed SQL parameters, including action payloads.
            logger.warning(
                "Could not write the history of automation run %s yet; recovery writes it",
                run_id,
            )
            return False
        if row.counted:
            await self._count_run(run_id, row.rule_id, row.triggered_at)
        return True

    async def _count_run(self, run_id: UUID, rule_id: UUID, triggered_at: datetime) -> bool:
        """Count a closed run's trigger on its rule, once: the run moves from
        ``counting`` to ``finished`` in the same commit. The rule's row is waited on
        no longer than ``_lock_wait_sql``; a count not taken now (the row held
        elsewhere, the database away) leaves the run ``counting`` for recovery."""
        from sqlalchemy import func, update

        from app.models.automation import AutomationRuleRecord
        from app.models.automation import AutomationRunRecord as Run

        try:
            async with _run_sessions()() as db:
                # The rule's count waits on its row no longer than this.
                await db.execute(_lock_wait_sql())
                moved = await db.execute(
                    update(Run)
                    .where(Run.id == run_id, Run.status == "counting")
                    .values(status="finished", updated_at=func.now())
                )
                if not getattr(moved, "rowcount", 0):
                    await db.rollback()
                    return False
                await db.execute(
                    update(AutomationRuleRecord)
                    .where(AutomationRuleRecord.id == rule_id)
                    .values(
                        trigger_count=AutomationRuleRecord.trigger_count + 1,
                        last_triggered=func.greatest(
                            func.coalesce(AutomationRuleRecord.last_triggered, triggered_at),
                            triggered_at,
                        ),
                    )
                )
                await db.commit()
        except Exception:
            logger.warning("Could not count automation run %s yet; recovery counts it", run_id)
            return False
        return True

    async def recover_runs(self) -> None:
        """Resume what can go on and account for what stopped, once.

        A run free of a live lease resumes from its next action (a delay served
        resumes too). A run whose lease lapsed during an action is closed: that
        action's outcome is unknown, so it is not repeated, and the history says so.
        Finished runs older than :data:`RUN_KEEP_FINISHED` are removed.
        """
        from sqlalchemy import delete, func, or_, select

        from app.db.session import AsyncSessionLocal
        from app.models.automation import AutomationRunRecord as Run
        from app.models.automation import AutomationRunResultRecord as Kept

        try:
            async with AsyncSessionLocal() as db:
                rows = (
                    await db.execute(
                        select(
                            Run.id,
                            Run.rule_id,
                            Run.organization_id,
                            Run.triggered_at,
                            Run.trigger_data,
                            Run.next_action,
                            Run.results,
                            Run.action_started_at,
                            Run.lease_token,
                            Run.status,
                            Run.definition_digest,
                            Run.action_count,
                        )
                        .where(
                            Run.status.in_(_OPEN_RUN),
                            or_(Run.lease_until.is_(None), Run.lease_until < func.now()),
                            or_(Run.resume_at.is_(None), Run.resume_at <= func.now()),
                        )
                        .limit(100)
                    )
                ).all()
                # Closed runs whose history (``_record_run``) or trigger count
                # (``_count_run``) is still to write.
                recording = (
                    await db.execute(select(Run.id).where(Run.status == "recording").limit(100))
                ).all()
                counting = (
                    await db.execute(
                        select(Run.id, Run.rule_id, Run.triggered_at)
                        .where(Run.status == "counting")
                        .limit(100)
                    )
                ).all()
                await db.execute(
                    delete(Run).where(
                        Run.status == "finished",
                        Run.finished_at < datetime.now(UTC) - RUN_KEEP_FINISHED,
                    )
                )
                # Kept results of runs no longer kept (G03-6): a day's margin past
                # the oldest run kept, so a result kept as its run is inserted stays.
                await db.execute(
                    delete(Kept).where(
                        Kept.recorded_at
                        < datetime.now(UTC) - RUN_KEEP_FINISHED - timedelta(days=1),
                        ~select(Run.id).where(Run.id == Kept.run_id).exists(),
                    )
                )
                await db.commit()
        except Exception:
            logger.warning("Automation run recovery could not read the runs")
            return
        for unwritten in recording:
            await self._record_run(unwritten.id)
        for closed in counting:
            await self._count_run(closed.id, closed.rule_id, closed.triggered_at)
        for row in rows:
            if row.status == "admitting":
                await self._finish_run(
                    row,
                    None,
                    list(row.results or []),
                    stopped=(
                        "The run stopped while it was being admitted: whether the throttle "
                        "let it run is not known, so it did not run"
                    ),
                    counted=False,
                )
                continue
            if row.action_started_at is None:
                self._spawn(self._drive(row.id))
                continue
            results = list(row.results or [])
            # The action's result, kept apart by its driver, whose step was not
            # recorded: the run goes on as the driver would have (G03-6).
            try:
                kept = await self._kept_result(row)
            except _AnswerUnreadable:
                await self._read_again_later(row)
                continue
            if kept is not None:
                entry, next_action = kept
                if row.action_count is not None and next_action >= row.action_count:
                    # The chain ended with this action (its last, or a failure that
                    # stops it): the run is closed here. Handed to a driver, a rule
                    # edited meanwhile made its definition check record the done chain
                    # as stopped (12-18 review of G03-6, High).
                    await self._finish_run(row, None, [*results, entry])
                    continue
                if await self._fold_kept_result(row, [*results, entry], next_action):
                    self._spawn(self._drive(row.id))
                continue
            rule = await self._read_rules(organization_id=row.organization_id, rule_id=row.rule_id)
            if rule is None:
                # Not a rule gone: one read again later (a done last action read now
                # without its definition was recorded as stopped,).
                await self._read_again_later(row)
                continue
            # Named only from the definition the run started with: a rule changed
            # since may hold another action at that place.
            same = len(rule) == 1 and self._digest(rule[0]) == row.definition_digest
            actions = rule[0].actions if same else []
            kind = (
                actions[row.next_action].action_type if row.next_action < len(actions) else "action"
            )
            # The run's own length, recorded when it was admitted: the rule's as it is now
            # made a run whose every action succeeded read as stopped once the rule had
            # changed (SORT row 5). A run admitted before 065 has none: its rule's, when
            # unchanged.
            total = row.action_count
            if total is None and same:
                total = len(actions)
            try:
                answer = await self._recorded_answer(row)
            except _AnswerUnreadable:
                # Read again later: a database that did not answer now must not close an
                # action the device took as unknown.
                await self._read_again_later(row)
                continue
            if answer is not None:
                where = answer.pop("recorded_in")
                results.append(
                    {
                        "action_type": kind.value if hasattr(kind, "value") else str(kind),
                        "execution_time_ms": 0,
                        "output": {"recorded_in": where},
                        **answer,
                    }
                )
                # The run's last action, answered as done: the run is done.
                done = answer["success"] and total is not None and row.next_action == total - 1
                after = (
                    "its rule has changed since, so whether actions followed it is not known"
                    if total is None and answer["success"]
                    else "the actions after it did not run"
                )
                await self._finish_run(
                    row,
                    None,
                    results,
                    stopped=None
                    if done
                    else (
                        f"The run stopped during action {row.next_action + 1}, after the "
                        f"device answered (read from its {where} record); {after}"
                    ),
                )
                continue
            results.append(
                {
                    "action_type": kind.value if hasattr(kind, "value") else str(kind),
                    "success": False,
                    "error": "outcome unknown: the run stopped while this action ran; "
                    "it was not repeated",
                    "execution_time_ms": 0,
                    "output": None,
                }
            )
            await self._finish_run(
                row,
                None,
                results,
                stopped=(
                    f"The run stopped during action {row.next_action + 1}; its outcome is "
                    "unknown and it was not repeated: check what it acts on"
                ),
            )

    async def _read_again_later(self, row: Any) -> None:
        """A stopped run whose records could not be read now: it waits
        :data:`RUN_READ_AGAIN_AFTER`, so the next passes take the other runs first.
        Best effort: a database that takes no write leaves it to the next pass."""
        from sqlalchemy import func, update

        from app.db.session import AsyncSessionLocal
        from app.models.automation import AutomationRunRecord as Run

        try:
            async with AsyncSessionLocal() as db:
                await db.execute(
                    update(Run)
                    .where(
                        Run.id == row.id,
                        Run.status == row.status,
                        Run.lease_token.is_not_distinct_from(row.lease_token),
                    )
                    .values(resume_at=func.now() + RUN_READ_AGAIN_AFTER)
                )
                await db.commit()
        except Exception:
            logger.warning("Automation run %s: its next read could not be put off", row.id)

    async def _recorded_answer(self, row: Any) -> dict[str, Any] | None:
        """The device's answer to the action a stopped run was in, as the shared write
        helpers recorded it under the run and action (G03-7): the staging ledger row of
        a configuration write (applied, or refused with its reason), or the audit record
        of an operational action such as a reboot (written once the device accepts it).
        None when neither holds a settled answer: the action's outcome stays unknown.
        :class:`_AnswerUnreadable` when the records could not be read."""
        from sqlalchemy import select

        from app.db.session import AsyncSessionLocal
        from app.models.security_audit import AuditLogRecord
        from app.models.staging import AdapterPendingChange
        from app.services.device_writes import automation_audit_tag, automation_ledger_note

        # Both are written after the action started: the bound keeps the audit read on
        # its time index (a minute's margin for the clocks of two processes). Read only
        # for a run stopped during an action, which is rare.
        since = row.action_started_at - timedelta(minutes=1)
        try:
            async with AsyncSessionLocal() as db:
                change = (
                    await db.execute(
                        select(AdapterPendingChange.status, AdapterPendingChange.failure_reason)
                        .where(
                            AdapterPendingChange.notes
                            == automation_ledger_note(row.id, row.next_action),
                            AdapterPendingChange.created_at >= since,
                        )
                        .order_by(AdapterPendingChange.created_at.desc())
                        .limit(1)
                    )
                ).first()
                if change is not None:
                    if change.status == "applied":
                        return {"success": True, "error": None, "recorded_in": "staging ledger"}
                    if change.status == "failed":
                        return {
                            "success": False,
                            "error": change.failure_reason or "the device refused the change",
                            "recorded_in": "staging ledger",
                        }
                    return None
                accepted = await db.scalar(
                    select(AuditLogRecord.id)
                    .where(
                        AuditLogRecord.timestamp >= since,
                        AuditLogRecord.action.like("device_action:%"),
                        AuditLogRecord.tags.contains(
                            [automation_audit_tag(row.id, row.next_action)]
                        ),
                    )
                    .limit(1)
                )
        except Exception as exc:
            logger.warning(
                "Automation run %s: its recorded answer could not be read (%s); "
                "read again by the next recovery pass",
                row.id,
                type(exc).__name__,
            )
            raise _AnswerUnreadable from exc
        if accepted is not None:
            return {"success": True, "error": None, "recorded_in": "audit"}
        return None

    async def _recover_forever(self) -> None:
        while self._running:
            # The run path's reserved connections, kept open and checked every pass
            # (an idle timeout or a restart dropped them otherwise, and a run would
            # first need a new one when the database may refuse it).
            from app.db.session import reserve_run_connections

            try:
                await reserve_run_connections()
            except Exception as exc:  # noqa: BLE001 - the loop goes on: runs still recover
                logger.warning(
                    "Automation runs could not check their reserved database connections: %s",
                    type(exc).__name__,
                )
            await self.recover_runs()
            await asyncio.sleep(RUN_RECOVERY_SECONDS)

    async def start(self) -> None:
        was_running = self._running
        self._stopping = False
        await super().start()
        if not was_running and self._recovery is None:
            self._recovery = asyncio.create_task(self._recover_forever())

    def begin_stop(self) -> None:
        """The first step of the application's teardown, before it awaits anything:
                from here no driver starts, a delay that ends drives nothing, and no handler is
                entered (its run is handed back). The teardown starts :meth:`stop` right after,
                beside its other steps (the plugin scheduler, cameras, modules and plugins); a
                delayed run that woke meanwhile entered its handler, only to be cancelled.
        A start clears it."""
        self._stopping = True

    async def stop(self) -> None:
        self._stopping = True
        await super().stop()
        # The drivers and the recovery loop are cancelled together: a delayed run that
        # woke while the stop waited for recovery entered its handler, only to be
        # cancelled. A driver stopped mid-action leaves its
        # lease to lapse: the run is then closed as unknown, never repeated; one
        # waiting resumes after a restart.
        recovery, self._recovery = self._recovery, None
        drivers = list(self._drivers)
        if recovery is not None:
            recovery.cancel()
        for task in drivers:
            task.cancel()
        if recovery is not None:
            # Its hand-back of the reserved connections ends before the pools are
            # disposed, within a short bound.
            await asyncio.wait({recovery}, timeout=RUN_LEASE_SECONDS / 6)
        await asyncio.gather(*drivers, return_exceptions=True)
        # Attempts given up on finish cancelling, and sessions closed apart
        # (``_end_apart``, each within _END_APART_SECONDS) end, before the pools close,
        # within a short bound (each attempt is guarded by its run's token: one that
        # lands is safe). Left out, a session still closing at the pools' disposal
        # kept its connection and the locks of its open transaction (SORT row 4).
        still = await self._wait_ending(RUN_LEASE_SECONDS / 6, keeping=False)
        # Results a stopped driver was keeping apart land before the pools close
        # (each bounded by _KEEP_RESULT_SECONDS; one per run and action).
        if self._keeping:
            still = await self._wait_ending(RUN_LEASE_SECONDS / 6, keeping=True)
        if still:
            # Past the bound the stop goes on: what is left ends with the process.
            # Each step is guarded by its run's token (one that lands is the step its
            # driver meant), and the run's lease lapses for recovery after the restart.
            # Said, not left silent (gate 03, SORT row 141).
            logger.warning(
                "Automation stopped with %d database step(s) or session close(s) still "
                "ending; their runs are recovered after the restart",
                len(still),
            )

    async def _wait_ending(self, seconds: float, *, keeping: bool) -> set[asyncio.Task[Any]]:
        """Wait up to ``seconds`` for the attempts given up on (``_abandoned``) and the
        sessions closing apart (``_CLOSING``), with ``keeping`` the results kept apart
        too; the tasks still out when it runs out. Read again as each ends: one handed
        apart while the stop waited (a close an ending attempt or recovery handed on) was
        not in the set the stop had taken, and was left to outlive it."""
        deadline = time.monotonic() + seconds
        while True:
            out = {
                task
                for task in (*self._abandoned, *_CLOSING, *(self._keeping if keeping else ()))
                if not task.done()
            }
            left = deadline - time.monotonic()
            if not out or left <= 0:
                return out
            await asyncio.wait(out, timeout=left, return_when=asyncio.FIRST_COMPLETED)

    @staticmethod
    def _definition(rule: AutomationRule) -> dict[str, Any]:
        definition = {
            **rule.to_dict(),
            "created_by": str(rule.created_by) if rule.created_by else None,
        }
        # The author a run acts as is part of what it runs: a rule another administrator
        # saved meanwhile (and took over) is a changed one. Named only when it is not
        # the creator, so the definition of a rule no one else saved is as it was.
        if rule.updated_by and rule.updated_by != rule.created_by:
            definition["updated_by"] = str(rule.updated_by)
        return definition

    async def _execute_rule(
        self, rule: AutomationRule, trigger_data: dict[str, Any]
    ) -> RuleExecution:
        # ContextVars isolate concurrent and nested chains. Copying also prevents
        # a request's cache edits from mutating this execution's authority.
        token = self._execution_authority.set(deepcopy(rule))
        # A rule run inline from inside a durable action is not that action: it
        # neither renews the outer run's lease nor marks it missed or entered (a
        # nested renewal that failed after the outer handler had acted made the outer
        # driver hand that action back, and it ran again).
        hold = self._run_hold.set(None)
        missed = self._hold_missed.set(None)
        entering = self._hold_entered.set(None)
        refusing = self._hold_refused.set(None)
        # Nor are its device writes the outer action's answer (G03-7).
        from app.services.device_writes import automation_action

        marking = automation_action.set(None)
        try:
            return await super()._execute_rule(rule, trigger_data)
        finally:
            automation_action.reset(marking)
            self._hold_refused.reset(refusing)
            self._hold_entered.reset(entering)
            self._hold_missed.reset(missed)
            self._run_hold.reset(hold)
            self._execution_authority.reset(token)

    async def _authorize_action(self) -> bool:
        selected = self._execution_authority.get()
        if selected is None:
            return False
        hold = self._run_hold.get()
        if hold is None:
            current = await self._persisted_rules(
                organization_id=selected.organization_id, rule_id=selected.id
            )
            return len(current) == 1 and self._digest(current[0]) == self._digest(selected)
        # A durable run's action starts only on its rule as the run holds it and on a
        # lease renewed now, both in one transaction (:meth:`_renew_for_action`): a
        # disable or an edit committed while the rule was read and the lease renewed
        # one after the other let the old handler run. The renewal must be
        # acknowledged soon enough that the lease still holds (one acknowledged late
        # may have come after recovery closed the run).
        run_id, token, lease = hold
        started = time.monotonic()
        budget = RUN_LEASE_SECONDS / 6
        answer = (
            None
            if self._stopping
            else await self._within(self._renew_for_action(run_id, token, selected), budget)
        )
        lease[1] = max(lease[1], time.monotonic())
        if answer == "changed":
            return False
        # Once a stop has begun no handler is entered: the stop cancels it next, and
        # recovery would close as interrupted an action that did nothing. The run is
        # handed back from this action.
        if answer == "renewed" and not self._stopping and time.monotonic() - started < budget:
            lease[0] = max(lease[0], started)
            entered = self._hold_entered.get()
            if entered is not None:
                # Nothing is awaited from here to the handler's call.
                entered[0] = True
            return True
        missed = self._hold_missed.get()
        if missed is not None:
            missed[0] = True
        return False

    async def _persisted_rules(
        self,
        *,
        organization_id: UUID | str | None,
        rule_id: UUID | None = None,
        event_only: bool = False,
    ) -> list[AutomationRule]:
        """The committed rules; none when the database cannot answer."""
        return (
            await self._read_rules(
                organization_id=organization_id, rule_id=rule_id, event_only=event_only
            )
            or []
        )

    @staticmethod
    def _rules_statement(
        *,
        organization_id: UUID | str | None,
        rule_id: UUID | None = None,
        event_only: bool = False,
    ) -> Any:
        """The committed rules of an active, undeleted organization; None when the
        arguments name none."""
        from sqlalchemy import select

        from app.models.automation import AutomationRuleRecord
        from app.models.core import Organization

        if organization_id is None and rule_id is None:
            return None
        if organization_id is not None:
            try:
                organization_id = UUID(str(organization_id))
            except (TypeError, ValueError):
                return None
        statement = (
            select(AutomationRuleRecord)
            .join(Organization, Organization.id == AutomationRuleRecord.organization_id)
            .where(Organization.is_active.is_(True), Organization.deleted_at.is_(None))
        )
        if organization_id is not None:
            statement = statement.where(AutomationRuleRecord.organization_id == organization_id)
        if rule_id is not None:
            statement = statement.where(AutomationRuleRecord.id == rule_id)
        # A rule whose author may no longer edit automation rules is none here: no
        # event starts it (SORT row 92), and a run's definition check, its lease
        # renewal before each action and recovery read it from here, so a run already
        # under way stops at its next action (an author deactivated during a
        # delay still had the delayed webhook sent).
        statement = statement.where(author_may_edit_rules(AutomationRuleRecord))
        if event_only:
            statement = statement.where(
                AutomationRuleRecord.status == RuleStatus.ACTIVE.value,
                AutomationRuleRecord.trigger_type == TriggerType.EVENT.value,
            )
        return statement

    async def _read_rules(
        self,
        *,
        organization_id: UUID | str | None,
        rule_id: UUID | None = None,
        event_only: bool = False,
        db: Any = None,
    ) -> list[AutomationRule] | None:
        """The committed rules, highest priority first; None when the database could
        not answer (never mistaken for a rule that is gone). ``db``: read in that
        session's transaction (:meth:`_close_if_changed`), which answers for it."""
        from app.db.session import AsyncSessionLocal

        statement = self._rules_statement(
            organization_id=organization_id, rule_id=rule_id, event_only=event_only
        )
        if statement is None:
            return []
        if db is not None:
            records = (await db.execute(statement)).scalars().all()
            found = [rule for rule in (self._snapshot(record) for record in records) if rule]
            return sorted(found, key=lambda rule: (-rule.priority, str(rule.id)))
        try:
            async with contextlib.AsyncExitStack() as ending:
                db = await ending.enter_async_context(AsyncSessionLocal())
                records = (await db.execute(statement)).scalars().all()
                snapshots = [
                    rule for rule in (self._snapshot(record) for record in records) if rule
                ]
                # Read: the session ends apart, nothing awaited between the read and its
                # answer. An end that failed, or a stop while it ended, turned a read
                # that found the rule disabled into no answer, and the run was tried
                # again once the rule was on again.
                _end_apart(ending.pop_all().aclose)
        except Exception:
            logger.warning("Committed automation definitions unavailable; execution refused")
            return None
        return sorted(snapshots, key=lambda rule: (-rule.priority, str(rule.id)))

    @staticmethod
    def _snapshot(record: Any) -> AutomationRule | None:
        """A committed definition as a rule, None when it is not a valid one."""
        try:
            if (
                not isinstance(record.trigger_config, dict)
                or not isinstance(record.actions, list)
                or (record.conditions is not None and not isinstance(record.conditions, dict))
            ):
                raise ValueError("Invalid definition shape")
            rule = AutomationService._rule_from_record(record)
            if (
                type(rule.priority) is not int
                or type(rule.cooldown_seconds) is not int
                or rule.cooldown_seconds < 0
                or type(rule.max_triggers_per_hour) is not int
                or rule.max_triggers_per_hour < 1
                or any(
                    not isinstance(action.params, dict)
                    or type(action.delay_seconds) is not int
                    or action.delay_seconds < 0
                    or type(action.continue_on_error) is not bool
                    for action in rule.actions
                )
            ):
                raise ValueError("Invalid definition fields")
            return deepcopy(rule)
        except (AttributeError, KeyError, RecursionError, TypeError, ValueError):
            logger.warning("Ignored an invalid persisted automation definition")
            return None

    def _refuse_held_action(self) -> None:
        """Mark the held action refused (see ``_hold_refused``), nothing awaited."""
        refused = self._hold_refused.get()
        if refused is not None:
            refused[0] = True

    @staticmethod
    async def _author_held(db: Any, record: Any) -> bool:
        """Whether ``record``'s author may still edit automation rules, judged with the
        author's user row held (a share lock) until the caller's transaction ends: a
        deactivation, deletion or demotion either committed before, and is seen, or
        waits for that transaction. The rule's read judged the author through EXISTS,
        unheld: a deactivation committed between that read and the renewal's commit,
        and the action still ran for an author who may no longer edit rules (
        High)."""
        from sqlalchemy import select

        from app.models.automation import AutomationRuleRecord
        from app.models.core import User

        author = record.updated_by or record.created_by
        if author is None:
            return True
        # freesdn:include-deleted -- only the lock: the author's row is held whatever its
        # state, and the check below judges a removed author as one who may not edit.
        await db.execute(select(User.id).where(User.id == author).with_for_update(read=True))
        allowed = await db.execute(
            select(AutomationRuleRecord.id).where(
                AutomationRuleRecord.id == record.id,
                author_may_edit_rules(AutomationRuleRecord),
            )
        )
        return allowed.scalar_one_or_none() is not None

    async def _renew_for_action(
        self, run_id: UUID, token: UUID, selected: AutomationRule
    ) -> str | None:
        """The last check before a durable action's handler, in one transaction: the
        rule and its organization are read under a share lock (an edit, a disable or
        an organization deactivated either committed before, and is seen, or waits for
        this transaction), and only while it is still the
        definition the run holds is the run's lease renewed. "renewed"; "changed" (the
        rule is no longer that definition, or gone); "lost" (the run is not this
        driver's); None when the database could not answer."""
        from sqlalchemy import func, update

        from app.models.automation import AutomationRuleRecord
        from app.models.automation import AutomationRunRecord as Run
        from app.models.core import Organization

        statement = self._rules_statement(
            organization_id=selected.organization_id, rule_id=selected.id
        )
        if statement is None:
            self._refuse_held_action()
            return "changed"
        try:
            async with contextlib.AsyncExitStack() as ending:
                db = await ending.enter_async_context(_run_sessions()())
                # A rule or organization row held elsewhere is waited on briefly: the
                # run is then handed back from this action (no answer).
                await db.execute(_lock_wait_sql())
                # The organization's row too: deactivating or deleting it either
                # committed before (and is seen) or waits for this transaction.
                record = (
                    await db.execute(
                        statement.with_for_update(
                            read=True, of=[AutomationRuleRecord, Organization]
                        ).execution_options(populate_existing=True)
                    )
                ).scalar_one_or_none()
                current = self._snapshot(record) if record is not None else None
                # The author's row is waited for only while the rule is still the
                # definition the run holds. Taken first, a wait on it that ran out (the
                # author's profile saved meanwhile) handed back a run whose rule had
                # been seen disabled, and the rule turned on again before recovery ran
                # the action that check had refused (High). A wait that runs
                # out here hands back a rule still unchanged.
                if (
                    current is not None
                    and self._digest(current) == self._digest(selected)
                    and not await self._author_held(db, record)
                ):
                    current = None
                # By digest, as the driver compares it: as Python values a JSON true
                # equals 1, and a parameter changed from one to the other is another
                # definition.
                if current is None or self._digest(current) != self._digest(selected):
                    # Decided: the session ends apart, nothing awaited between this and
                    # the answer. Awaited, a session end that outlasted the check's time,
                    # or a stop while it ended, turned the refusal the check had seen
                    # into a run handed back, and a rule turned on again before recovery
                    # ran the refused action.
                    _end_apart(ending.pop_all().aclose)
                    self._refuse_held_action()
                    return "changed"
                result = await db.execute(
                    update(Run)
                    .where(
                        Run.id == run_id,
                        Run.lease_token == token,
                        Run.status.notin_(_CLOSED_RUN),
                    )
                    .values(
                        lease_until=func.now() + timedelta(seconds=RUN_LEASE_SECONDS),
                        updated_at=func.now(),
                    )
                )
                await db.commit()
        except Exception:
            logger.warning("Could not renew automation run %s for its action", run_id)
            return None
        return "renewed" if getattr(result, "rowcount", 0) else "lost"

    async def _event_rules(
        self, event_type: str, organization_id: str | None
    ) -> list[AutomationRule]:
        rules = await self._persisted_rules(organization_id=organization_id, event_only=True)
        matching = []
        for rule in rules:
            pattern = str(rule.trigger_config.get("event_pattern") or "").strip()
            if pattern and self._matches_pattern(event_type, pattern):
                # Diagnostics may remember a copy, but edits to that copy must
                # never change an execution's isolated committed snapshot.
                await self.register_rule(deepcopy(rule))
                matching.append(rule)
        return matching

    async def trigger_rule(
        self,
        rule_id: UUID,
        data: dict[str, Any] | None = None,
        *,
        organization_id: UUID | None = None,
    ) -> RuleExecution | None:
        rules = await self._persisted_rules(organization_id=organization_id, rule_id=rule_id)
        if len(rules) != 1:
            return None
        # Explicit manual execution retains the existing disabled/paused-rule
        # behavior. Event selection requires ACTIVE; neither path trusts cache.
        return await self._execute_rule(rules[0], data or {})


# Production event-bus and API engine: persistence is mandatory here.
automation_engine = _PersistentAutomationEngine()
