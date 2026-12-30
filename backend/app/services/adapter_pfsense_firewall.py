# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — Gateway pfSense Firewall service
============================================

Read-and-stage for pfSense firewall rules and aliases. Mirrors the
shape of ``adapter_opnsense_firewall.py`` so the same Pending Changes
UX works for pfSense alongside OPNsense / Omada. The contract:

- Reads run live against the controller.
- Writes are STAGED in ``core.adapter_pending_changes`` (table is
  vendor-agnostic despite the historical name).
- Apply uses the existing dispatcher in ``gateway_vpn.apply_change``
  and the dual-gate (``ADAPTER_READ_ONLY=false`` AND ``force=true``).

Supported features::

    pfsense.firewall.rule       create | update | delete
    pfsense.firewall.alias      create | update | delete
    pfsense.firewall.apply      create  (commit staged config)

The applier passes ``force=True`` to the pfSense client so the write
actually reaches the firewall — every write outside the applier is
refused at the client layer by the ``ADAPTER_READ_ONLY`` gate.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from fastapi import HTTPException

from app.adapters.pfsense import refs
from app.core.adapter_result import raise_for_adapter_result
from app.services.adapter_pfsense_opened import PfsenseStagedService
from app.services.adapter_redaction import redact_secrets

# (feature, operation) → bound client method name. The applier
# uses this to dispatch — same pattern Omada / OPNsense services use.
_APPLY: dict[tuple[str, str], str] = {
    # pfSense low-level client uses ``add_*`` for create.
    ("pfsense.firewall.rule", "create"): "add_firewall_rule",
    ("pfsense.firewall.rule", "update"): "update_firewall_rule",
    ("pfsense.firewall.rule", "delete"): "delete_firewall_rule",
    ("pfsense.firewall.alias", "create"): "add_alias",
    ("pfsense.firewall.alias", "update"): "update_alias",
    ("pfsense.firewall.alias", "delete"): "delete_alias",
    # ``apply`` commits the staged pfSense config (filter+aliases) to
    # the running pf ruleset. Without this the rule/alias edits sit
    # unapplied on the controller. Exposed as a feature so the operator
    # decides when the active ruleset switches.
    ("pfsense.firewall.apply", "create"): "apply_firewall_changes",
}

# Fields of a pfSense firewall rule in the REST API package v2, as the lab box
# (pfSense CE 2.8.1, pfrest v2.11.1) answers them (cassette get_firewall_rules),
# plus the v1 names the client renames (``src``, ``dst``, ``srcport``, ``dstport``).
# ``id`` and ``tracker`` are the client's to handle; what the box fills in itself
# (created, updated, associated rule) is left out. A rule says pass, block or
# reject in ``type``: ``action`` is not a pfSense field. To be widened only from
# the box's model.
_PFSENSE_RULE_FIELDS = frozenset(
    {
        "type",
        "interface",
        "ipprotocol",
        "protocol",
        "icmptype",
        "source",
        "source_port",
        "destination",
        "destination_port",
        "descr",
        "disabled",
        "log",
        "tag",
        "statetype",
        "tcp_flags_any",
        "tcp_flags_out_of",
        "tcp_flags_set",
        "gateway",
        "dnpipe",
        "pdnpipe",
        "defaultqueue",
        "ackqueue",
        "sched",
        "dscp",
        "quick",
        "floating",
        "direction",
        "id",
        "tracker",
        "src",
        "dst",
        "srcport",
        "dstport",
    }
)


def refuse_unknown_rule_fields(payload: dict[str, Any], *, staged: bool) -> None:
    """A staged pfSense rule carries only fields pfrest v2's rule model has."""
    # ``confirmed`` is the staging layer's own flag, taken out before it is stored.
    unknown = sorted(set(payload) - _PFSENSE_RULE_FIELDS - {"confirmed"})
    if not unknown:
        return
    hint = ' (a rule says pass, block or reject in "type")' if "action" in unknown else ""
    outcome = "nothing was staged" if staged else "nothing was written"
    raise HTTPException(
        400,
        detail=f"pfSense firewall rules have no field {', '.join(unknown)}{hint}; {outcome}",
    )


def _alias_name(operation: str, target_id: Any) -> str:
    if not target_id:
        raise HTTPException(
            400,
            detail=f"{operation} on pfsense.firewall.alias requires target_id (alias name)",
        )
    return str(target_id)


def _rule_address(operation: str, target_id: Any) -> Any:
    """What an edit or a delete names its rule by.

    pfSense firewall rules are addressed by their ``tracker`` (an integer that stays with
    the rule; REST API v2 ids are list positions that shift, and the client resolves the
    current position from the tracker). The staging table carries ``target_id`` as a
    string; cast here so a malformed value (alpha, ``"1; DELETE"``, …) is caught at the
    FreeSDN edge with a clear 400, not at the controller. A rule sharing its tracker is
    addressed by the ``rule_ref`` the rules table gives it (tracker plus the rule's
    fields)."""
    if not target_id:
        raise HTTPException(
            400,
            detail=f"{operation} on pfsense.firewall.rule requires target_id (the rule's tracker)",
        )
    try:
        if refs.is_ref(target_id):
            return refs.decode(target_id, "firewall_rules")
        return int(target_id)
    except (TypeError, ValueError) as exc:
        raise HTTPException(
            400,
            detail=(
                "pfsense.firewall.rule target_id must be the rule's numeric "
                "tracker or the rules table's rule_ref"
            ),
        ) from exc


class GatewayPfsenseFirewallService(PfsenseStagedService):
    """Live reads + staged writes for pfSense firewall config."""

    SUPPORTED_CONTROLLER_TYPE = "pfsense"
    # A change the applier has no entry for is refused when staged, not left pending
    # for an apply that can only fail (lab sweep 2026-12-10).
    STAGED_WRITES = _APPLY

    # ── Live reads ───────────────────────────────────────────────────

    async def list_rules(self, controller_id: UUID, organization_id: UUID) -> dict[str, Any]:
        ctrl = await self._resolve_controller_or_gateway(controller_id, organization_id)
        client = await self._get_client(ctrl)
        rules = await client.get_firewall_rules()
        return {
            "controller_id": controller_id,
            "items": ([redact_secrets(r) for r in rules] if isinstance(rules, list) else rules),
            "fetched_at": datetime.now(UTC),
        }

    async def list_aliases(self, controller_id: UUID, organization_id: UUID) -> dict[str, Any]:
        ctrl = await self._resolve_controller_or_gateway(controller_id, organization_id)
        client = await self._get_client(ctrl)
        aliases = await client.get_aliases()
        return {
            "controller_id": controller_id,
            "items": (
                [redact_secrets(a) for a in aliases] if isinstance(aliases, list) else aliases
            ),
            "fetched_at": datetime.now(UTC),
        }

    # ── Stage path ───────────────────────────────────────────────────

    async def staged_object(
        self, client: Any, feature: str, operation: str, target_id: Any, payload: dict[str, Any]
    ) -> dict[str, Any]:
        if feature == "pfsense.firewall.alias":
            found = await client.get_alias(_alias_name(operation, target_id))
        else:
            found = await client.get_firewall_rule(_rule_address(operation, target_id))
        return dict(found)

    # ── Apply path ───────────────────────────────────────────────────

    def build_applier(self, change: Any) -> Any:
        """Return an awaitable that pushes ``change`` to the controller.

        Every call passes ``force=True`` to the pfSense client so it
        satisfies the client-layer read-only check — that gate
        is the bottom-of-stack safety; this applier is the top of the
        sanctioned write path. The dispatcher
        (``gateway_vpn.apply_change``) is what actually opens the
        gate via ``AdapterStagingService.apply_change``'s dual-gate
        check.
        """

        async def _apply(c: Any) -> Any:
            # Fast-fail on unknown feature/operation BEFORE building
            # the network client. A typo'd feature shouldn't open a
            # TCP session to the controller.
            method_name = _APPLY.get((c.feature, c.operation))
            if method_name is None:
                raise HTTPException(
                    400,
                    detail=(f"no applier for feature={c.feature!r} operation={c.operation!r}"),
                )

            # ``apply`` is a one-shot commit — gate operation here so
            # accidental ``update``/``delete`` on the apply feature
            # surfaces a 400 instead of dispatching as a no-op.
            if c.feature == "pfsense.firewall.apply" and c.operation != "create":
                raise HTTPException(
                    400,
                    detail=(
                        "pfsense.firewall.apply only supports operation=create (one-shot commit)"
                    ),
                )

            ctrl = await self._resolve_controller_or_gateway(c.controller_id, c.organization_id)
            client = await self._get_client(ctrl)
            payload = c.payload or {}
            target_id = c.target_id

            method = getattr(client, method_name, None)
            if method is None:
                raise HTTPException(
                    501,
                    detail=(
                        f"pfSense adapter has no method {method_name!r}; missing implementation"
                    ),
                )

            # Dispatch by feature/operation. Each call gets force=True
            # so the read-only gate lets the write through — the
            # operator already passed force=true at the apply
            # endpoint, which is the high-level dual-gate.
            if c.feature == "pfsense.firewall.rule":
                if c.operation == "create":
                    refuse_unknown_rule_fields(payload, staged=False)
                    result = await method(payload, force=True)
                    # Auto-apply: a created rule is invisible until the
                    # filter ruleset is committed. Operators expect a
                    # single staged change to take effect after apply,
                    # not require a second ``firewall.apply`` change.
                    # A failed write must NOT commit the ruleset or be marked
                    # "applied" by the staging framework (which only checks for a
                    # raised exception, not result.success) — raise on failure.
                    raise_for_adapter_result(result)
                    await client.apply_firewall_changes(force=True)
                    return result
                if c.operation in ("update", "delete"):
                    rule_id = _rule_address(c.operation, target_id)
                    if c.operation == "update":
                        refuse_unknown_rule_fields(payload, staged=False)
                        result = await method(rule_id, payload, force=True)
                    else:
                        result = await method(rule_id, force=True)
                    # A failed write must NOT commit the ruleset or be marked
                    # "applied" by the staging framework (which only checks for a
                    # raised exception, not result.success) — raise on failure.
                    raise_for_adapter_result(result)
                    await client.apply_firewall_changes(force=True)
                    return result
            if c.feature == "pfsense.firewall.alias":
                if c.operation == "create":
                    result = await method(payload, force=True)
                    # Apply: alias must commit before subsequent rule
                    # writes can reference it.
                    # A failed write must NOT commit the ruleset or be marked
                    # "applied" by the staging framework (which only checks for a
                    # raised exception, not result.success) — raise on failure.
                    raise_for_adapter_result(result)
                    await client.apply_firewall_changes(force=True)
                    return result
                if c.operation in ("update", "delete"):
                    name = _alias_name(c.operation, target_id)
                    if c.operation == "update":
                        result = await method(name, payload, force=True)
                    else:
                        result = await method(name, force=True)
                    # A failed write must NOT commit the ruleset or be marked
                    # "applied" by the staging framework (which only checks for a
                    # raised exception, not result.success) — raise on failure.
                    raise_for_adapter_result(result)
                    await client.apply_firewall_changes(force=True)
                    return result
            if c.feature == "pfsense.firewall.apply":
                # No payload, no target — just commit.
                return await method(force=True)
            raise HTTPException(400, detail=f"unhandled feature={c.feature!r}")

        return self.unless_changed(_apply)
