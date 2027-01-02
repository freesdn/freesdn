# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Plan an organization-scoped configuration merge before mutating ORM rows."""

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field, ValidationError, field_validator
from sqlalchemy import JSON, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.url_secrets import reply_text
from app.models import Controller, Credential, Device, Site, User, UserRole
from app.models.core import ControllerStatus
from app.models.devices import ConnectionType, DeviceStatus
from app.models.enterprise import SiteGroup
from app.schemas.core import ControllerBase, SiteCreate, SiteSubnet
from app.schemas.devices import DeviceBase
from app.services.backup_contributors.restore_helpers import (
    CONTROLLER_LOGIN,
    another_address,
    controller_serves_site,
    dropping,
    with_kept_logins,
)
from app.services.backup_contributors.row_order import REFERRED_TO, lock_in_order


class ConfigImportError(ValueError):
    """A reviewed import refusal; never wrap database or uploaded value text."""


_MODELS = {"sites": Site, "controllers": Controller, "devices": Device, "users": User}
_SYSTEM_FIELDS = {
    "id",
    "organization_id",
    "created_at",
    "updated_at",
    "created_by",
    "updated_by",
    "deleted_at",
    # Counted by the controller's own saves (US-2): an import never sets it.
    "reach_revision",
    # Only the audited VoIP endpoint turns it on (``backup._NOT_EXPORTED``).
    "voip_zero_touch_provisioning",
}
_USER_PROFILE_FIELDS = {"full_name", "language", "preferences"}
_USER_CREATE_FIELDS = _USER_PROFILE_FIELDS | {"email", "username"}


class _ControllerRules(ControllerBase):
    status: ControllerStatus
    sync_interval_seconds: int = Field(ge=60, le=86400)


_ADDRESS_OR_NAME = re.compile(r"[\w.:%\[\]-]*")


class _DeviceRules(DeviceBase):
    # Any: one this version does not know is shown as "other" (E344).
    device_type: str  # type: ignore[assignment]
    status: DeviceStatus
    connection_type: ConnectionType | None

    @field_validator("ip_address")
    @classmethod
    def _validate_ip(cls, v: str | None) -> str | None:
        """A name too: a firewall, a PBX or a camera that is its own controller is stored
        with the host of that one, and an export lost it."""
        if v is not None and not _ADDRESS_OR_NAME.fullmatch(v):
            raise ValueError("Invalid address")
        return v


#: What the pages accept for a field of these; the other fields have no such rule.
_RULES: dict[Any, type[BaseModel]] = {
    Site: SiteCreate,
    Controller: _ControllerRules,
    Device: _DeviceRules,
}
# The reply names this many records of a kind of problem, and counts the rest.
_MAX_NAMED = 20


def _uuid(value: Any) -> UUID:
    try:
        return value if isinstance(value, UUID) else UUID(str(value))
    except (TypeError, ValueError, AttributeError):
        raise ConfigImportError("Import contains an invalid resource identifier.") from None


def _label(model: Any, record: dict[str, Any], existing: Any) -> str:
    """How the reply names a record: by its name in the file, else by the one here."""
    names = ("username", "email") if model is User else ("name",)
    found = [record.get(name) for name in names] + [getattr(existing, n, None) for n in names]
    name = next((n for n in found if isinstance(n, str) and n), str(record.get("id")))
    return f"{model.__name__.lower()} {reply_text(name)[:100]}"


def _named(labels: list[str]) -> str:
    more = len(labels) - _MAX_NAMED
    return ", ".join(labels[:_MAX_NAMED]) + (f" and {more} more" if more > 0 else "")


@dataclass
class _Row:
    model: Any
    identifier: UUID
    existing: Any
    values: dict[str, Any]
    apply: bool
    label: str = ""

    def value(self, key: str) -> Any:
        if self.apply and key in self.values:
            return self.values[key]
        return getattr(self.existing, key, None) if self.existing is not None else None


@dataclass
class ConfigImportPlan:
    summary: dict[str, dict[str, int]] = field(default_factory=dict)
    rows: dict[tuple[Any, UUID], _Row] = field(default_factory=dict)
    new_disabled_users: int = 0
    left_out: dict[tuple[Any, UUID], str] = field(default_factory=dict)
    without_credential: list[str] = field(default_factory=list)
    without_controller: list[str] = field(default_factory=list)
    login_kept: list[str] = field(default_factory=list)
    not_taken: list[str] = field(default_factory=list)
    taken_anyway: list[str] = field(default_factory=list)

    def notes(self) -> list[str]:
        """What came in differently from the file, by name (E574)."""
        notes = []
        if self.left_out:
            notes.append(
                "Left out, because the record, or the site or controller it belongs to, was "
                f"deleted here: {_named(list(self.left_out.values()))}"
            )
        if self.not_taken:
            notes.append(
                "These fields have a value in the file that FreeSDN does not accept, so it was "
                f"not taken: {_named(self.not_taken)}"
            )
        if self.taken_anyway:
            notes.append(
                "These cannot be empty, so they came in with such a value and need a "
                f"correction: {_named(self.taken_anyway)}"
            )
        if self.without_credential:
            notes.append(
                "The stored credential in the file is no longer here; choose one again for: "
                f"{_named(self.without_credential)}"
            )
        if self.without_controller:
            notes.append(
                "The controller in the file does not serve the site of these devices, so they "
                "came in without it; check its site mappings: "
                f"{_named(self.without_controller)}"
            )
        # Last: a reply hides a text in which "password" stands before a colon.
        if self.login_kept:
            notes.append(
                "These kept their present address and login, because the file has another "
                f"address or user name, but no login for it: {_named(self.login_kept)}. To use "
                "what the file has, enter it on the page of the controller with the password"
            )
        return notes

    def apply(self, session: AsyncSession) -> None:
        """Apply only after the entire plan and its references were validated."""
        for row in self.rows.values():
            if not row.apply:
                continue
            if row.existing is None:
                session.add(row.model(id=row.identifier, **row.values))
            else:
                for key, value in row.values.items():
                    setattr(row.existing, key, value)


def _fields(model: Any, record: dict[str, Any], existing: Any) -> dict[str, Any]:
    """Only mapped columns can travel; relationships and Python attributes cannot."""
    values: dict[str, Any] = {}
    user_fields = _USER_CREATE_FIELDS if existing is None else _USER_PROFILE_FIELDS
    for prop in model.__mapper__.column_attrs:
        key, column = prop.key, prop.columns[0]
        if key not in record or key in _SYSTEM_FIELDS:
            continue
        if model is User and key not in user_fields:
            continue
        value = record[key]
        if value is None:
            if not column.nullable:
                raise ConfigImportError("Import contains an empty required field.")
        else:
            try:
                kind = column.type.python_type
            except NotImplementedError:
                kind = None
            if kind is UUID:
                value = _uuid(value)
            elif kind is datetime:
                try:
                    value = value if isinstance(value, datetime) else datetime.fromisoformat(value)
                except (TypeError, ValueError):
                    raise ConfigImportError("Import contains an invalid timestamp.") from None
            elif kind in (str, bool, int, float):
                valid = isinstance(value, kind)
                if kind in (int, float) and isinstance(value, bool):
                    valid = False
                if kind is float and isinstance(value, int) and not isinstance(value, bool):
                    valid = True
                if not valid:
                    raise ConfigImportError("Import contains a field with an invalid type.")
            if isinstance(column.type, JSON):
                expected = list if model is Site and key == "subnets" else dict
                if not isinstance(value, expected):
                    raise ConfigImportError("Import contains invalid structured configuration.")
            length = getattr(column.type, "length", None)
            if length and isinstance(value, str) and len(value) > length:
                raise ConfigImportError("Import contains a field that exceeds its size limit.")
        values[key] = value

    if existing is None:
        for prop in model.__mapper__.column_attrs:
            column = prop.columns[0]
            if prop.key in _SYSTEM_FIELDS or (model is User and prop.key not in user_fields):
                continue
            if not column.nullable and column.default is None and column.server_default is None:
                if values.get(prop.key) is None:
                    raise ConfigImportError("Import is missing a required resource field.")
    return values


def _is_accepted(rules: type[BaseModel], name: str, value: Any) -> bool:
    try:
        rules.__pydantic_validator__.validate_assignment(rules.model_construct(), name, value)
    except ValidationError:
        return False
    return True


def _refused_fields(
    model: Any, values: dict[str, Any], existing: Any
) -> tuple[list[str], list[str]]:
    """Take what the model's page would not accept out of ``values``; the names of those
    fields, and of those that had to stay because a new record cannot be without them.

    One such value took the whole list of sites, controllers or devices away (E1081). The
    file is not refused for it: the rest of it is what the operator wants back.
    """
    dropped: list[str] = []
    kept: list[str] = []
    rules = _RULES.get(model)
    if rules is None:
        return dropped, kept
    columns = {prop.key: prop.columns[0] for prop in model.__mapper__.column_attrs}
    for name in [name for name in values if name in rules.model_fields]:
        value, column = values[name], columns[name]
        if existing is not None and getattr(existing, name) == value:
            continue
        if name == "subnets":
            good = [s for s in value if _is_accepted_subnet(s)]
            if len(good) == len(value):
                continue
            dropped.append(name)
            if good:
                values[name] = good
            else:  # an empty list would take the ones away that are here
                del values[name]
        elif value is None or _is_accepted(rules, name, value):
            continue
        elif existing is None and not column.nullable and column.default is None:
            kept.append(name)
        else:
            del values[name]
            dropped.append(name)
    return dropped, kept


def _refused_settings(config: dict[str, Any], existing: Any) -> list[str]:
    """As ``_refused_fields``, for the two settings in ``config`` that the list of
    controllers shows. A controller that is here keeps its own."""
    refused = []
    if config.get("connection_mode") not in (None, "local", "cloud"):
        refused.append("connection_mode")
        del config["connection_mode"]
    here = (existing.config or {}) if existing is not None else {}
    mappings = config.get("site_mappings") or {}
    good = (
        {k: v for k, v in mappings.items() if isinstance(v, str) and max(len(k), len(v)) <= 64}
        if isinstance(mappings, dict)
        else {}
    )
    if good != mappings:
        refused.append("site_mappings")
        del config["site_mappings"]
        if good:
            # Where the file has a wrong value the stored one stays; it was lost with the
            # refused one, and the controller with it a site (E1274).
            stored = here.get("site_mappings")
            stored = stored if isinstance(stored, dict) else {}
            kept = {k: stored[k] for k in mappings if k not in good and k in stored}
            config["site_mappings"] = {**kept, **good}
    for name in refused:
        if name in here:
            config.setdefault(name, here[name])
    return refused


def _is_accepted_subnet(entry: Any) -> bool:
    try:
        SiteSubnet.model_validate(entry)
    except ValidationError:
        return False
    return True


async def plan_config_import(
    session: AsyncSession,
    data: dict[str, Any],
    organization_id: UUID,
    *,
    overwrite_existing: bool,
    dry_run: bool,
    controller_secret_fields: tuple[str, ...],
    filtered_json_fields: frozenset[str] = frozenset(),
) -> ConfigImportPlan:
    """Validate ownership, references and input types without writing any rows.

    Applying callers lock existing resources and references until commit/rollback.
    A dry run takes no row locks and is advisory; application always plans again.
    A record deleted here is left out with the records that belong to it: refusing the
    whole file made an export useless after any deletion (E574). A device in a site its
    controller does not serve comes in without the controller, as in a restore (E617).
    A record of another organization still refuses it.
    A value that the page of the record would not accept is left out and named (E1081).
    A controller that has a login here keeps it with its address, for the file has none
    (``StoredLogin``); everything else of it is the file's.
    ``filtered_json_fields`` are the JSON columns an export leaves secrets out of: an
    import keeps the entries the file does not have, so it never removes a secret.
    Database uniqueness and concurrent insertion still require a successful commit.
    """
    if not isinstance(data, dict):
        raise ConfigImportError("Import resource data must be an object.")
    organization_id = _uuid(organization_id)
    plan = ConfigImportPlan()
    cache: dict[tuple[Any, UUID], Any] = {}
    without_login = dropping(controller_secret_fields)
    if not dry_run:
        await lock_in_order(session, data, organization_id)

    async def load(model: Any, identifier: UUID) -> Any:
        key = (model, identifier)
        if key not in cache:
            query = (
                select(model)
                .where(model.id == identifier)
                .execution_options(populate_existing=True)
            )
            if not dry_run:
                query = query.with_for_update(key_share=model in REFERRED_TO)
            cache[key] = (await session.execute(query)).scalars().first()
        return cache[key]

    async def owned(model: Any, row: Any) -> bool:
        if row is None or getattr(row, "deleted_at", None) is not None:
            return False
        if model in (Controller, Device):
            site = await load(Site, row.site_id)
            return await owned(Site, site)
        return getattr(row, "organization_id", None) == organization_id

    async def foreign(model: Any, row: Any) -> bool:
        """A stored row of another organization, unlike one that was deleted here."""
        if model in (Controller, Device):
            row = await load(Site, row.site_id)
        return getattr(row, "organization_id", None) != organization_id

    async def reference(model: Any, identifier: Any) -> _Row | None:
        """The row in the file or here; None for one that was deleted here."""
        if identifier is None:
            raise ConfigImportError("Import is missing a required resource reference.")
        identifier = _uuid(identifier)
        pending = plan.rows.get((model, identifier))
        if pending is not None:
            return pending
        if (model, identifier) in plan.left_out:
            return None
        existing = await load(model, identifier)
        # No file holds a credential itself, so one that is absent was removed here.
        if existing is None and model is Credential:
            return None
        if existing is None or await foreign(model, existing):
            raise ConfigImportError("Import references a missing or out-of-scope resource.")
        if not await owned(model, existing):
            return None
        return _Row(model, identifier, existing, {}, False)

    def count(model: Any, *outcomes: str) -> None:
        """The outcomes have the names the restore gives them (``_restore_data``)."""
        summary = next(plan.summary[name] for name, known in _MODELS.items() if known is model)
        for outcome in outcomes:
            summary[outcome] = summary.get(outcome, 0) + 1

    for resource, model in _MODELS.items():
        records = data.get(resource, [])
        if not isinstance(records, list):
            raise ConfigImportError("Import resource sections must contain lists of records.")
        if not records:
            continue
        plan.summary[resource] = {
            "created": 0,
            "updated": 0,
            "skipped": 0,
            "rejected_cross_org": 0,
        }
        for record in records:
            if not isinstance(record, dict):
                raise ConfigImportError("Import contains a record that is not an object.")
            identifier = _uuid(record.get("id"))
            key = (model, identifier)
            if key in plan.rows or key in plan.left_out:
                raise ConfigImportError("Import contains duplicate resource identifiers.")
            recorded_org = record.get("organization_id")
            if recorded_org is not None and _uuid(recorded_org) != organization_id:
                raise ConfigImportError("Import contains a record from another organization.")
            existing = await load(model, identifier)
            label = _label(model, record, existing)
            if existing is not None and not await owned(model, existing):
                if await foreign(model, existing):
                    raise ConfigImportError("Import would change an out-of-scope resource.")
                plan.left_out[key] = label
                count(model, "skipped", "rejected_deleted")
                continue
            apply = existing is None or overwrite_existing
            values = _fields(model, record, existing) if apply else {}
            not_taken, taken_anyway = _refused_fields(model, values, existing)
            if apply and model is Controller:
                config = None
                if "config" in values:
                    if not isinstance(values["config"], dict):
                        raise ConfigImportError(
                            "Import controller configuration must be an object."
                        )
                    config = without_login(values["config"])
                elif existing is None and record.get("site_mappings"):
                    # An export has no ``config`` (it holds the login), only the mappings:
                    # a device of a mapped site is refused without them (E330).
                    config = {"site_mappings": record["site_mappings"]}
                if config is not None:
                    not_taken += _refused_settings(config, existing)
                    values["config"] = config
            if not_taken:
                plan.not_taken.append(f"{label} ({', '.join(not_taken)})")
            if taken_anyway:
                plan.taken_anyway.append(f"{label} ({', '.join(taken_anyway)})")
            if existing is None and model in (Site, User):
                values["organization_id"] = organization_id
            if existing is None and model is User:
                # A config snapshot is not account recovery. This sentinel is
                # deliberately not a password hash; verification always fails.
                values.update(
                    hashed_password="!", role=UserRole.VIEWER, is_active=False, is_verified=False
                )
                plan.new_disabled_users += 1
            if apply and model is Controller and existing is not None:
                values, another, _ = with_kept_logins(
                    existing, values, [CONTROLLER_LOGIN], {"config": without_login}
                )
                if another:
                    plan.login_kept.append(f"{label} ({another_address(another)})")
            if existing is not None:
                for name in filtered_json_fields & values.keys():
                    if isinstance(values[name], dict):
                        values[name] = {**(getattr(existing, name) or {}), **values[name]}
            plan.rows[key] = _Row(model, identifier, existing, values, apply, label)

    async def known_site_mappings(mappings: dict[str, Any]) -> dict[str, Any]:
        """The mappings to a live site of this organization, in the file or here."""
        kept = {}
        for upstream, target in mappings.items():
            try:
                site = await reference(Site, target)
            except ConfigImportError:
                continue
            if site is not None:
                kept[upstream] = target
        return kept

    async def without_its_controller(row: _Row, site: UUID) -> None:
        """The device keeps the controller it has here if that one serves the site."""
        here = getattr(row.existing, "controller_id", None)
        current = await reference(Controller, here) if here is not None else None
        if current is not None and controller_serves_site(
            _uuid(current.value("site_id")), current.value("config"), site
        ):
            del row.values["controller_id"]
        else:
            row.values["controller_id"] = None
        count(Device, "controllers_missing")
        plan.without_controller.append(row.label)

    # Validate against the complete planned graph, including newly created IDs.
    # References cannot rely on another row that was silently skipped or rejected: one
    # left out leaves the plan before its dependents, which come after it, are checked.
    for key, row in list(plan.rows.items()):
        if not row.apply:
            continue
        if row.model is Site and row.value("site_group_id") is not None:
            await reference(SiteGroup, row.value("site_group_id"))
        if row.model in (Controller, Device):
            site = await reference(Site, row.value("site_id"))
            controller_id = row.value("controller_id") if row.model is Device else None
            controller = None
            if controller_id is not None:
                controller = await reference(Controller, controller_id)
            if site is None or (controller_id is not None and controller is None):
                plan.left_out[key] = row.label
                del plan.rows[key]
                count(row.model, "skipped", "rejected_parent")
                continue
            if site.value("organization_id") != organization_id:
                raise ConfigImportError("Import references a site from another organization.")
            if row.model is Controller and row.existing is None:
                planned = row.values.get("config")
                if planned and isinstance(planned.get("site_mappings"), dict):
                    planned["site_mappings"] = await known_site_mappings(planned["site_mappings"])
            if controller is not None and not controller_serves_site(
                _uuid(controller.value("site_id")),
                controller.value("config"),
                site.identifier,
            ):
                await without_its_controller(row, site.identifier)
            credential_id = row.value("credential_id")
            # One of another site is allowed, as in the app itself (E330).
            if credential_id is not None and await reference(Credential, credential_id) is None:
                if row.values.get("credential_id") is not None:
                    if row.existing is None:
                        row.values["credential_id"] = None
                    else:
                        del row.values["credential_id"]  # keeps the one it has now
                    count(row.model, "credentials_missing")
                    plan.without_credential.append(row.label)

    for row in plan.rows.values():
        outcome = "created" if row.existing is None else "updated" if row.apply else "skipped"
        count(row.model, outcome)
        if row.apply and row.model is Controller and row.existing is not None:
            if row.value("site_id") != row.existing.site_id:
                query = (
                    select(Device)
                    .where(Device.controller_id == row.identifier, Device.deleted_at.is_(None))
                    .order_by(Device.id)
                    .execution_options(populate_existing=True)
                )
                if not dry_run:
                    query = query.with_for_update(key_share=True)
                for device in (await session.execute(query)).scalars().all():
                    pending = plan.rows.get((Device, device.id))
                    if pending is not None and pending.value("controller_id") != row.identifier:
                        continue  # comes in without it, or with another one
                    final_site = pending.value("site_id") if pending is not None else device.site_id
                    if not controller_serves_site(
                        _uuid(row.value("site_id")), row.value("config"), _uuid(final_site)
                    ):
                        raise ConfigImportError(
                            "Import would leave a controller's devices in another site."
                        )
    return plan
