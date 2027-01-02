# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — Gateway MikroTik Firewall service
=============================================

Read-and-stage for RouterOS firewall configuration: the three classic
chains (filter / NAT / mangle) plus address lists. Mirrors the shape
of ``adapter_opnsense_firewall.py`` so the same Pending Changes UX
works for MikroTik alongside OPNsense / pfSense / Omada. The contract
for every vendor is identical:

- Reads run live against the controller.
- Writes are STAGED in ``core.adapter_pending_changes`` (table is
  vendor-agnostic despite the historical name).
- Apply uses the existing dispatcher in ``gateway_vpn.apply_change``
  and the dual-gate (``ADAPTER_READ_ONLY=false`` AND ``force=true``).

A managed MikroTik may be carrying PRODUCTION traffic, so this service
is the ONLY sanctioned write path. Every other entry point (raw client.post,
ad-hoc scripts, accidental code) is refused at the client layer by
the universal ``ADAPTER_READ_ONLY`` gate. The applier passes
``force=True`` because the operator already cleared the high-level
``force=true`` gate on the apply endpoint.

Supported features::

    mikrotik.firewall.filter_rule    create | update | delete
    mikrotik.firewall.filter_toggle  create  (target_id=rule id, payload {enabled: bool})
    mikrotik.firewall.nat_rule       create | update | delete
    mikrotik.firewall.mangle_rule    create | update | delete
    mikrotik.firewall.address_list   create | delete
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from fastapi import HTTPException

from app.adapters.exceptions import AdapterOutcomeUnknownError, AdapterRefusedError
from app.adapters.mikrotik.client import MikroTikAPIError
from app.core.stale_rows import changed_keys
from app.core.url_secrets import exception_text, reply_text
from app.services.adapter_base import GatewayServiceBase
from app.services.adapter_redaction import redact_secrets

# (feature, operation) → bound MikroTik client method name. The
# applier looks up the method here and dispatches by feature shape.
# Only what the underlying client actually exposes is wired in;
# missing methods would raise 501 at apply time.
_APPLY: dict[tuple[str, str], str] = {
    # Filter chain — full CRUD.
    ("mikrotik.firewall.filter_rule", "create"): "add_firewall_filter_rule",
    ("mikrotik.firewall.filter_rule", "update"): "update_firewall_filter_rule",
    ("mikrotik.firewall.filter_rule", "delete"): "delete_firewall_filter_rule",
    # Filter toggle — special op that flips ``disabled``. ``create`` is
    # the only op shape (target_id=rule id, payload={"enabled": bool}).
    # The applier inspects the payload to pick enable vs disable.
    ("mikrotik.firewall.filter_toggle", "create"): "enable_firewall_filter_rule",
    # Filter reorder — emits a sequence of /ip/firewall/filter/move
    # calls to reposition the ordered ID list.
    ("mikrotik.firewall.filter_reorder", "update"): "move_firewall_filter_rule",
    # NAT chain — full CRUD.
    ("mikrotik.firewall.nat_rule", "create"): "add_firewall_nat_rule",
    ("mikrotik.firewall.nat_rule", "update"): "update_firewall_nat_rule",
    ("mikrotik.firewall.nat_rule", "delete"): "delete_firewall_nat_rule",
    # Mangle chain — full CRUD.
    ("mikrotik.firewall.mangle_rule", "create"): "add_firewall_mangle_rule",
    ("mikrotik.firewall.mangle_rule", "update"): "update_firewall_mangle_rule",
    ("mikrotik.firewall.mangle_rule", "delete"): "delete_firewall_mangle_rule",
    # Address lists — RouterOS analogue of OPNsense aliases. The
    # adapter exposes add+delete only (no native update; entries are
    # immutable on RouterOS — operators delete+re-add).
    ("mikrotik.firewall.address_list", "create"): "add_firewall_address_list",
    ("mikrotik.firewall.address_list", "delete"): "delete_firewall_address_list",
}

# (feature) → list-method name on the client. Used by the IDOR guard
# below to fetch the live items for a feature and verify ``target_id``
# is in the set BEFORE we let an update/delete dispatch into the
# adapter. RouterOS PATCH /ip/firewall/filter/{id} accepts ANY ``.id``
# value — if an operator can guess or enumerate an id from another
# tenant's box, they could update/delete it. The org check at
# ``_resolve_controller_or_gateway`` already binds the request to the
# operator's controller; this guard binds ``target_id`` to that
# controller's actual config.
_LIST_FOR_VERIFY: dict[str, str] = {
    "mikrotik.firewall.filter_rule": "get_firewall_filter_rules",
    "mikrotik.firewall.filter_toggle": "get_firewall_filter_rules",
    "mikrotik.firewall.filter_reorder": "get_firewall_filter_rules",
    "mikrotik.firewall.nat_rule": "get_firewall_nat_rules",
    "mikrotik.firewall.mangle_rule": "get_firewall_mangle_rules",
    "mikrotik.firewall.address_list": "get_firewall_address_lists",
}


#: What the pages call one row of each feature, and its list, for a refusal's words: it
#: showed ``target_id='...' not found ... for feature='...'`` (E1621, as E1609 for OpenWrt).
_ROWS: dict[str, tuple[str, str]] = {
    "mikrotik.firewall.filter_rule": ("firewall rule", "firewall rules"),
    "mikrotik.firewall.filter_toggle": ("firewall rule", "firewall rules"),
    "mikrotik.firewall.filter_reorder": ("firewall rule", "firewall rules"),
    "mikrotik.firewall.nat_rule": ("NAT rule", "NAT rules"),
    "mikrotik.firewall.mangle_rule": ("mangle rule", "mangle rules"),
    "mikrotik.firewall.address_list": ("address list entry", "address list entries"),
}


def _strict_enabled(value: Any) -> bool:
    """``enabled`` of a filter toggle: a JSON boolean, or true/false spelt out.

    ``bool("false")`` is True, so a toggle sent as text switched a disabled
    rule on. Anything else is refused before the router is contacted.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in ("true", "false"):
        return value.strip().lower() == "true"
    raise HTTPException(
        400,
        detail='filter_toggle needs "enabled": true or false; nothing was written',
    )


RULE_FEATURES = frozenset(
    {
        "mikrotik.firewall.filter_rule",
        "mikrotik.firewall.nat_rule",
        "mikrotik.firewall.mangle_rule",
    }
)


# 26.12.0 stages a MikroTik rule edit as the fields the operator changed, and
# says so in the payload. Older versions, and a page loaded before the
# upgrade, sent the whole form, the action included: applying one could undo
# a change made on the router since (a drop set there went back to accept).
# An edit without the mark is refused when staged and when applied; the mark
# is taken out before the router sees the edit.
EDIT_FORMAT_FIELD = "_edit_format"
CHANGED_FIELDS = "changed_fields"
OLD_PAGE_DETAIL = (
    "This MikroTik rule edit came from a page loaded before FreeSDN was upgraded, "
    "which sends the whole rule and could undo a change made on the router since. "
    "Nothing was staged: reload the page and make the edit again (API clients: send "
    f'only the fields to change, with "{EDIT_FORMAT_FIELD}": "{CHANGED_FIELDS}")'
)
STALE_EDIT_DETAIL = (
    "This MikroTik rule edit was staged by an older FreeSDN, which sent the whole "
    "rule; applying it could undo a change made on the router since. Nothing was "
    "written: discard it and stage the edit again"
)


# The rule as the tab read it (project decision D5, stale edits), sent with a rule edit:
# the edit is applied only while the router holds that rule as it was then, traffic
# counters aside. Optional; taken out before the router sees the edit.
OPENED_FIELD = "_opened"
#: What RouterOS says about a rule beside the rule itself: its counters, and whether it can
#: work just now. That changed by itself a moment after the rule was made (lab CHR 12-29),
#: and an edit was refused for it (E1629).
RULE_STATE = frozenset({"bytes", "packets", "invalid"})


def refuse_misplaced_opened(feature: str, operation: str, payload: dict[str, Any]) -> None:
    """Only a rule edit carries the rule it opened, as one object."""
    if OPENED_FIELD not in payload:
        return
    if feature not in RULE_FEATURES or operation != "update":
        raise HTTPException(
            400,
            detail=f'"{OPENED_FIELD}" goes only with a rule edit; nothing was staged',
        )
    if not isinstance(payload[OPENED_FIELD], dict):
        raise HTTPException(
            400,
            detail=(
                f'"{OPENED_FIELD}" is the rule as the page read it (one object); nothing was staged'
            ),
        )


def refuse_rule_changed_since_opened(opened: Any, current: dict[str, Any]) -> None:
    """409 when the router's rule differs from the one the edit was made from.

    The tab reads rules through ``redact_secrets``, so the live rule is compared in
    that form."""
    if not isinstance(opened, dict):
        raise HTTPException(
            400,
            detail=f'"{OPENED_FIELD}" is not one object; nothing was written',
        )
    changed = changed_keys(opened, redact_secrets(current), RULE_STATE)
    if changed:
        raise HTTPException(
            409,
            detail=(
                f"This MikroTik rule changed on the router since you opened it "
                f"({', '.join(changed)}); nothing was written. Discard this change and "
                "stage the edit again"
            ),
        )


def is_changed_fields_edit(payload: dict[str, Any]) -> bool:
    """Whether a rule edit says it names only the fields to change."""
    return payload.get(EDIT_FORMAT_FIELD) == CHANGED_FIELDS


# The RouterOS menu each rule feature edits (for an edit that clears a match).
_RULE_MENUS = {
    "mikrotik.firewall.filter_rule": "filter",
    "mikrotik.firewall.nat_rule": "nat",
    "mikrotik.firewall.mangle_rule": "mangle",
}


def refuse_unsent_clears(feature: str, operation: str, payload: dict[str, Any]) -> None:
    """Refuse a rule edit that empties a property RouterOS cannot clear.

    An emptied match is cleared on the router when the edit is applied
    (``app.adapters.mikrotik.rule_clears``, checked on RouterOS 7.25). The
    chain, the action and ``disabled`` are required by RouterOS: an edit that
    empties one is refused when staged and again when applied, before the
    router is contacted. Whether the rule that is left is one RouterOS takes
    (ports need tcp or udp) is checked at apply time against the live rule.
    """
    if feature not in RULE_FEATURES or operation != "update":
        return
    from app.adapters.mikrotik.rule_clears import NOT_CLEARABLE, split_edit

    _sets, clears = split_edit(payload)
    fixed = [key for key in clears if key in NOT_CLEARABLE]
    if fixed:
        raise HTTPException(
            400,
            detail=(
                f"RouterOS requires {' and '.join(fixed)} on a firewall rule, so it cannot "
                "be cleared; nothing was written"
            ),
        )


async def _verify_complete_order(client: Any, order: list[str]) -> list[str]:
    """The staged order must be every filter rule on the router, once each.

    Moving a partial or stale list put the rules it named at the tail, so a
    rule the operator never saw (added since, or past the rows the tab
    loaded) landed above all of them: an unseen pass could overtake a block.
    Returns the order without dynamic rules, which RouterOS does not move.
    This check also proves every id lives on this router.
    """
    try:
        live = await client.get_firewall_filter_rules()
    except Exception as exc:
        raise HTTPException(
            502, detail="could not read the router's filter rules to check the order"
        ) from exc
    rows = [r for r in live if isinstance(r, dict) and r.get(".id")]
    dynamic = {str(r[".id"]) for r in rows if str(r.get("dynamic", "false")).lower() == "true"}
    if len(set(order)) != len(order):
        raise HTTPException(400, detail="the order names a rule twice; nothing was moved")
    if set(order) != {str(r[".id"]) for r in rows}:
        raise HTTPException(
            409,
            detail=(
                "the router's filter rules changed since this order was staged, or the "
                "order leaves some out; nothing was moved. Load the rules again and "
                "stage the order again"
            ),
        )
    return [rid for rid in order if rid not in dynamic]


async def _verify_target_owned(
    client: Any,
    feature: str,
    target_id: str,
) -> dict[str, Any]:
    """Verify ``target_id`` (RouterOS ``.id``) actually lives on this
    controller. Closes the IDOR — without this,
    ``target_id`` is opaque FE input that the applier interpolates
    straight into a RouterOS REST URL.

    Raises 404 if not found (matches RouterOS's own behaviour for a
    missing id), 502 if we couldn't fetch the live list to verify.
    """
    list_method_name = _LIST_FOR_VERIFY.get(feature)
    if list_method_name is None:
        raise HTTPException(
            501,
            detail=(
                f"no verify-list mapping for feature={feature!r}; "
                "refuse write until target ownership can be checked"
            ),
        )
    list_method = getattr(client, list_method_name, None)
    if list_method is None:
        raise HTTPException(
            501,
            detail=(
                f"MikroTik adapter missing {list_method_name!r} — cannot verify target ownership"
            ),
        )
    try:
        items = await list_method()
    except Exception as exc:
        raise HTTPException(
            502,
            detail=(
                reply_text(
                    f"The router's list of {_ROWS[feature][1]} could not be read, so nothing was "
                    f"changed: {exception_text(exc)}"
                )
            ),
        ) from exc
    if not isinstance(items, list):
        raise HTTPException(
            502,
            detail=(
                f"The router's list of {_ROWS[feature][1]} could not be read, so nothing was "
                "changed: its answer was not a list"
            ),
        )
    target_str = str(target_id)
    found = next(
        (
            item
            for item in items
            if isinstance(item, dict) and str(item.get(".id") or item.get("id")) == target_str
        ),
        None,
    )
    if found is None:
        raise HTTPException(
            404,
            detail=(
                f"This {_ROWS[feature][0]} was changed or deleted on the router since this change "
                "was staged; nothing was sent. Discard the change, load the list again and make "
                "it anew"
            ),
        )
    return found


class GatewayMikrotikFirewallService(GatewayServiceBase):
    """Live reads + staged writes for RouterOS firewall config."""

    SUPPORTED_CONTROLLER_TYPE = "mikrotik"
    STAGED_WRITES = _APPLY
    NO_TARGET = frozenset({"mikrotik.firewall.filter_reorder"})

    # ── Live reads ───────────────────────────────────────────────────

    # Defensive redaction on every read response: rule comments
    # routinely contain operator notes with credentials, ticket
    # references, or temporary passwords ("temp pass: hunter2 — DEL
    # ON FRIDAY"). The shared redactor masks anything matching the
    # sensitive-key allowlist and is harmless on rule rows that
    # don't contain such fields.

    async def list_filter_rules(
        self,
        controller_id: UUID,
        organization_id: UUID,
        *,
        is_superuser: bool = False,
    ) -> dict[str, Any]:
        ctrl = await self._resolve_controller_or_gateway(
            controller_id, organization_id, is_superuser=is_superuser
        )
        client = await self._get_client(ctrl)
        items = await client.get_firewall_filter_rules()
        return {
            "controller_id": controller_id,
            "items": [redact_secrets(i) for i in items],
            "fetched_at": datetime.now(UTC),
        }

    async def list_nat_rules(
        self,
        controller_id: UUID,
        organization_id: UUID,
        *,
        is_superuser: bool = False,
    ) -> dict[str, Any]:
        ctrl = await self._resolve_controller_or_gateway(
            controller_id, organization_id, is_superuser=is_superuser
        )
        client = await self._get_client(ctrl)
        items = await client.get_firewall_nat_rules()
        return {
            "controller_id": controller_id,
            "items": [redact_secrets(i) for i in items],
            "fetched_at": datetime.now(UTC),
        }

    async def list_mangle_rules(
        self,
        controller_id: UUID,
        organization_id: UUID,
        *,
        is_superuser: bool = False,
    ) -> dict[str, Any]:
        ctrl = await self._resolve_controller_or_gateway(
            controller_id, organization_id, is_superuser=is_superuser
        )
        client = await self._get_client(ctrl)
        items = await client.get_firewall_mangle_rules()
        return {
            "controller_id": controller_id,
            "items": [redact_secrets(i) for i in items],
            "fetched_at": datetime.now(UTC),
        }

    async def list_address_lists(
        self,
        controller_id: UUID,
        organization_id: UUID,
        *,
        is_superuser: bool = False,
    ) -> dict[str, Any]:
        ctrl = await self._resolve_controller_or_gateway(
            controller_id, organization_id, is_superuser=is_superuser
        )
        client = await self._get_client(ctrl)
        items = await client.get_firewall_address_lists()
        return {
            "controller_id": controller_id,
            "items": [redact_secrets(i) for i in items],
            "fetched_at": datetime.now(UTC),
        }

    # ── Apply path ───────────────────────────────────────────────────

    def build_applier(self, change: Any) -> Any:
        """Return an awaitable that pushes ``change`` to the controller.

        Every call passes ``force=True`` so the client-layer
        read-only gate lets the write through. The dispatcher
        (``gateway_vpn.apply_change``) opens the high-level gate via
        ``AdapterStagingService.apply_change``'s dual-gate check; this
        applier is what actually translates the staged record into
        adapter calls.
        """

        async def _apply(c: Any) -> Any:
            ctrl = await self._resolve_controller_or_gateway(c.controller_id, c.organization_id)
            client = await self._get_client(ctrl)
            payload = c.payload or {}
            # The rule the tab opened never reaches the router, whatever the feature (a
            # row staged before staging refused it elsewhere included).
            opened = payload.get(OPENED_FIELD)
            payload = {k: v for k, v in payload.items() if k != OPENED_FIELD}
            target_id = c.target_id

            # ``filter_reorder`` is the special case where one staged
            # change emits *many* adapter calls. RouterOS /move takes
            # ``numbers`` (rule id) + ``destination`` (rule id to land
            # before); we walk the operator-supplied ordered list and
            # land each rule before the next, then explicitly move
            # the last entry to the end of the chain (no destination).
            if c.feature == "mikrotik.firewall.filter_reorder":
                if c.operation != "update":
                    raise HTTPException(
                        400,
                        detail=(
                            f"{c.feature!r} only supports the 'update' "
                            f"operation (got {c.operation!r})"
                        ),
                    )
                order = payload.get("order")
                if not isinstance(order, list) or not order:
                    raise HTTPException(
                        400,
                        detail=(
                            f"{c.feature!r} payload requires a non-empty 'order' array of rule IDs"
                        ),
                    )
                if not all(isinstance(item, str) and item for item in order):
                    raise HTTPException(
                        400,
                        detail=(f"{c.feature!r} 'order' must contain only non-empty string IDs"),
                    )
                # Resolve the move method locally — the generic
                # ``method = getattr(client, ...)`` lookup below the
                # special-cased branches has not run yet at this
                # point in the dispatch.
                move = getattr(client, "move_firewall_filter_rule", None)
                if move is None:
                    raise HTTPException(
                        501,
                        detail=(
                            "MikroTik adapter has no method "
                            "'move_firewall_filter_rule'; missing "
                            "implementation"
                        ),
                    )
                # Issue the move calls sequentially. After each move
                # the chain renumbers; using the operator-supplied IDs
                # rather than positions sidesteps that. The last
                # entry has no ``destination`` → moves to end.
                # IDOR guard: every rid in ``order`` must live on this
                # controller before we issue any /move. One bad rid
                # would otherwise interpolate into a RouterOS URL on
                # the controller the operator selected — but ``order``
                # is FE-supplied and unvalidated until now.
                order = await _verify_complete_order(client, order)
                # Placed from the end: the last rule goes to the tail (no
                # ``destination``), then each one just before the rule already
                # placed after it. Front to back, a rule moved before one not
                # yet placed: from A, B, C the order B, C, A came out C, B, A,
                # so a pass could overtake the block meant to stop it.
                results: list[Any] = []
                for idx in range(len(order) - 1, -1, -1):
                    after = order[idx + 1] if idx < len(order) - 1 else None
                    results.append(await move(order[idx], after, force=True))
                return {"moved": len(results), "results": results}

            # ``filter_toggle`` is the one feature where the method
            # depends on the payload — pick enable vs disable up front
            # so the rest of the dispatcher can stay shape-uniform.
            if c.feature == "mikrotik.firewall.filter_toggle":
                if c.operation != "create":
                    raise HTTPException(
                        400,
                        detail=(
                            "filter_toggle only supports operation='create' "
                            "(payload {enabled: bool})"
                        ),
                    )
                if not target_id:
                    raise HTTPException(
                        400,
                        detail=(
                            "This change does not say which firewall rule to switch on or off. "
                            "Discard it, load the list again and make it anew"
                        ),
                    )
                enabled = _strict_enabled(payload.get("enabled"))
                method_name = (
                    "enable_firewall_filter_rule" if enabled else "disable_firewall_filter_rule"
                )
                method = getattr(client, method_name, None)
                if method is None:
                    raise HTTPException(
                        501,
                        detail=(
                            f"MikroTik adapter has no method {method_name!r}; "
                            "missing implementation"
                        ),
                    )
                # IDOR guard before we let target_id reach the URL bus.
                await _verify_target_owned(client, c.feature, target_id)
                return await method(target_id, force=True)

            method_name = _APPLY.get((c.feature, c.operation))
            if method_name is None:
                raise HTTPException(
                    400,
                    detail=(f"no applier for feature={c.feature!r} operation={c.operation!r}"),
                )
            method = getattr(client, method_name, None)
            if method is None:
                raise HTTPException(
                    501,
                    detail=(
                        f"MikroTik adapter has no method {method_name!r}; missing implementation"
                    ),
                )

            # Universal target_id guard — RouterOS PATCH/DELETE on a
            # missing id would interpolate ``None`` into the URL path.
            if c.operation in ("update", "delete") and not target_id:
                raise HTTPException(
                    400,
                    detail=(
                        f"This change does not say which {_ROWS[c.feature][0]} to {c.operation}. "
                        "Discard it, load the list again and make it anew"
                    ),
                )

            # Filter / NAT / mangle rules share the same CRUD shape:
            # create takes the rule dict, update takes (id, dict),
            # delete takes id.
            if c.feature in (
                "mikrotik.firewall.filter_rule",
                "mikrotik.firewall.nat_rule",
                "mikrotik.firewall.mangle_rule",
            ):
                marked = is_changed_fields_edit(payload)
                payload = {k: v for k, v in payload.items() if k != EDIT_FORMAT_FIELD}
                if c.operation == "create":
                    return await method(payload, force=True)
                if c.operation == "update" and not marked:
                    raise HTTPException(409, detail=STALE_EDIT_DETAIL)
                refuse_unsent_clears(c.feature, c.operation, payload)
                # IDOR guard for update/delete — verify the rule lives
                # on this controller before we interpolate the id into
                # a RouterOS REST URL.
                current = await _verify_target_owned(client, c.feature, target_id)
                if c.operation == "update" and opened is not None:
                    refuse_rule_changed_since_opened(opened, current)
                if c.operation == "update":
                    from app.adapters.mikrotik.rule_clears import (
                        apply_rule_edit,
                        edit_problem,
                        split_edit,
                    )

                    sets, clears = split_edit(payload)
                    if clears:
                        # An empty value clears no match: each is cleared by its name,
                        # after a check that RouterOS takes the rule that is left.
                        problem = edit_problem(current, sets, clears)
                        if problem:
                            raise HTTPException(400, detail=problem)
                        answer, note = await apply_rule_edit(
                            client,
                            _RULE_MENUS[c.feature],
                            target_id,
                            sets,
                            clears,
                            force=True,
                        )
                        # The change keeps the note with its answer.
                        return {"data": answer, "message": note} if note else answer
                    # The split's values: an emptied ``log`` is sent as "no".
                    return await method(target_id, sets, force=True)
                if c.operation == "delete":
                    return await method(target_id, force=True)
            # Address-list entries: create takes (list_name, address,
            # **kw); delete takes the entry id.
            if c.feature == "mikrotik.firewall.address_list":
                if c.operation == "create":
                    list_name = payload.get("list") or payload.get("list_name")
                    address = payload.get("address")
                    if not list_name or not address:
                        raise HTTPException(
                            400,
                            detail=("address_list create requires payload {list, address}"),
                        )
                    # Drop ``force`` from the spread — applier
                    # already passes force=True explicitly; a
                    # collision would raise TypeError.
                    extra = {
                        k: v
                        for k, v in payload.items()
                        if k not in {"list", "list_name", "address", "force"}
                    }
                    return await method(list_name, address, force=True, **extra)
                if c.operation == "delete":
                    # IDOR guard — RouterOS address_list /delete
                    # accepts any .id; verify it belongs to this box.
                    await _verify_target_owned(
                        client,
                        c.feature,
                        target_id,
                    )
                    return await method(target_id, force=True)
            raise HTTPException(400, detail=f"unhandled feature={c.feature!r}")

        async def _apply_or_say_why(c: Any) -> Any:
            """The router's own words when it refuses the change: a mistyped protocol is
            found only there. The change keeps those of an ``AdapterRefusedError``, and only
            the class name of any other device error."""
            try:
                return await _apply(c)
            except MikroTikAPIError as exc:
                code = exc.error_code or 0
                refused = 400 <= code < 500 and code not in (408, 429)
                if not refused or isinstance(exc, AdapterOutcomeUnknownError):
                    raise
                raise AdapterRefusedError(exception_text(exc), adapter_id="mikrotik") from exc

        return _apply_or_say_why
