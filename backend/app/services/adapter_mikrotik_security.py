# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — Gateway MikroTik Security service
=============================================

Read-and-stage for the MikroTik security-control surfaces:

- Users (RouterOS console / API accounts)
- Certificates (PKI store, sign / import / revoke)
- SNMP (settings + communities)
- RADIUS (servers + incoming-CoA settings)

Supported features::

    mikrotik.security.user                 create | update | delete
                                           (one that cuts off the login FreeSDN
                                           itself uses is refused: 409)
    mikrotik.security.certificate          create | update | delete
    mikrotik.security.certificate_sign     create                   (target_id = cert id)
    mikrotik.security.certificate_import   create                   (payload = file/passphrase)
    mikrotik.security.certificate_revoke   create                   (target_id = cert id)
    mikrotik.security.snmp_settings        update                   (singleton)
    mikrotik.security.snmp_community       create | update | delete
    mikrotik.security.radius_server        create | update | delete
    mikrotik.security.radius_incoming      update                   (singleton)

Production safety: every write is staged. The applier passes
``force=True`` so the read-only gate at the client layer lets the
sanctioned write through.
"""

from __future__ import annotations

import asyncio
import ipaddress
from collections import OrderedDict
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from fastapi import HTTPException

from app.services.adapter_base import GatewayServiceBase
from app.services.adapter_mikrotik_interfaces import listed_row, own_session_addresses
from app.services.adapter_redaction import redact_secrets

# Per-(controller_id, "user", name) async lock cache (bounded LRU).
#
# The user-create idempotency check below is a read-then-write
# pattern: two concurrent applies of the same "add admin foo" change
# can both observe an absent user and both POST to /user. The lock
# below funnels concurrent applies through a single critical section
# so only the first wins and the second sees the row this side of
# the await on get_users().
#
# Bound (CORR-CRIT): the previous unbounded ``dict`` grew one entry
# per unique ``(controller_id, "user", name)`` ever observed and
# never evicted — slow leak on long-lived processes. An
# :class:`OrderedDict`-based LRU with a 512-entry cap drops the
# oldest key when the cap is reached. Eviction risk: if the same
# unique key is evicted mid-await, the next request would create a
# fresh lock and could race with the in-progress one. That requires
# 512+ in-flight concurrent user creates against *different* users
# on the same controller — not a realistic scenario; if it ever
# became one we'd promote to a Redis advisory lock and drop the
# in-process cache entirely.
#
# Note: this lock is **process-local**. Multi-worker / multi-pod
# deployments would still race on this code path — distributed dedup
# would need a Redis advisory lock keyed on
# ``(controller_id, "user", name)``. We don't ship that yet because
# all current deployments are single-process FastAPI workers; the
# lock here is enough to close the gap on a single uvicorn worker
# even with --workers > 1 collapsed onto one process.
_USER_CREATE_LOCKS_MAX = 512
_USER_CREATE_LOCKS: OrderedDict[tuple[str, str, str], asyncio.Lock] = OrderedDict()
_USER_CREATE_LOCK_LOCK = asyncio.Lock()


async def _get_user_create_lock(controller_id: UUID, name: str) -> asyncio.Lock:
    """Return the per-name asyncio.Lock for user-create idempotency.

    Case-insensitive: RouterOS treats ``Admin`` and
    ``admin`` as the same account, so the lock key must collapse case
    or two staged changes that differ only in case can race past each
    other.
    """
    key = (str(controller_id), "user", name.lower())
    async with _USER_CREATE_LOCK_LOCK:
        lock = _USER_CREATE_LOCKS.get(key)
        if lock is None:
            # Evict oldest if cap reached.
            while len(_USER_CREATE_LOCKS) >= _USER_CREATE_LOCKS_MAX:
                _USER_CREATE_LOCKS.popitem(last=False)
            lock = asyncio.Lock()
            _USER_CREATE_LOCKS[key] = lock
        else:
            # Mark as recently used by moving to the end.
            _USER_CREATE_LOCKS.move_to_end(key)
        return lock


# Allowlist of payload keys accepted by the
# ``mikrotik.security.certificate_sign`` feature. RouterOS' POST
# /certificate/sign accepts a small fixed set of fields; rejecting
# anything else closes a passthrough hole that would let an operator
# inject arbitrary RouterOS attributes via the staged-change UI.
_CERT_SIGN_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "name",
        "ca",
        "ca-crl-host",
        "days-valid",
        "key-passphrase",
    }
)


# RouterOS-specific keys are now covered by the central
# ``redact_secrets`` helper: the shared strip-list
# normalises hyphens and lists ``private_key_file``,
# ``shared_secret``, ``auth_secret``, ``auth_password``,
# ``encryption_password``, etc. Single-pass redaction here — the
# per-service ``_mask_routeros`` helper was deleted to remove the
# double-walk perf cost.


def _redact_items(items: list[Any]) -> list[Any]:
    """Single-pass redaction via the central strip-list."""
    return [redact_secrets(i) for i in items]


def _redact_item(item: Any) -> Any:
    return redact_secrets(item)


_APPLY: dict[tuple[str, str], str] = {
    # Users
    ("mikrotik.security.user", "create"): "add_user",
    ("mikrotik.security.user", "update"): "update_user",
    ("mikrotik.security.user", "delete"): "delete_user",
    # Certificates
    ("mikrotik.security.certificate", "create"): "add_certificate",
    ("mikrotik.security.certificate", "update"): "update_certificate",
    ("mikrotik.security.certificate", "delete"): "delete_certificate",
    # Certificate actions (sign / import / revoke). All three are
    # modeled as ``create`` because they each produce a side-effect
    # on the controller and there's no canonical "update" verb.
    ("mikrotik.security.certificate_sign", "create"): "sign_certificate",
    ("mikrotik.security.certificate_import", "create"): "import_certificate",
    ("mikrotik.security.certificate_revoke", "create"): "revoke_certificate",
    # SNMP — singleton settings + communities + v3 users
    ("mikrotik.security.snmp_settings", "update"): "update_snmp_settings",
    ("mikrotik.security.snmp.settings", "update"): "update_snmp_settings",
    ("mikrotik.security.snmp_community", "create"): "add_snmp_community",
    ("mikrotik.security.snmp_community", "update"): "update_snmp_community",
    ("mikrotik.security.snmp_community", "delete"): "delete_snmp_community",
    # SNMP trap targets: one comma list of hosts on ``/snmp``, so a target is added or
    # removed. An update is refused below: it only added the new host, and the old one
    # kept getting the traps (E277).
    ("mikrotik.security.snmp.trap_target", "create"): "add_snmp_trap_target",
    ("mikrotik.security.snmp.trap_target", "update"): "add_snmp_trap_target",
    ("mikrotik.security.snmp.trap_target", "delete"): "remove_snmp_trap_target",
    # SNMPv3 users.
    ("mikrotik.security.snmp.v3_user", "create"): "add_snmp_user",
    ("mikrotik.security.snmp.v3_user", "update"): "update_snmp_user",
    ("mikrotik.security.snmp.v3_user", "delete"): "delete_snmp_user",
    # RADIUS
    ("mikrotik.security.radius_server", "create"): "add_radius_server",
    ("mikrotik.security.radius_server", "update"): "update_radius_server",
    ("mikrotik.security.radius_server", "delete"): "delete_radius_server",
    ("mikrotik.security.radius_incoming", "update"): "update_radius_incoming_settings",
}

_SINGLETON_FEATURES: frozenset[str] = frozenset(
    {
        "mikrotik.security.snmp_settings",
        # alias — frontend uses dotted ``snmp.settings`` namespace.
        "mikrotik.security.snmp.settings",
        "mikrotik.security.radius_incoming",
    }
)

# Features that take ``payload`` directly and dispatch to a single
# client method via the _APPLY table regardless of operation. The
# canonical CRUD verbs (create / update / delete) still mean different
# wire ops to the client method, but the applier doesn't need a
# per-operation branch — the method itself knows what to do.
_SNMP_TRAP_TARGET_FEATURE = "mikrotik.security.snmp.trap_target"
_SNMP_V3_USER_FEATURE = "mikrotik.security.snmp.v3_user"


def _refuse_trap_target_edit(feature: str, operation: str, done: str) -> None:
    if feature == _SNMP_TRAP_TARGET_FEATURE and operation == "update":
        raise HTTPException(
            400,
            detail=(
                "RouterOS keeps SNMP trap targets as a list of hosts, which has no "
                f"edit: add the new target and delete the old one. Nothing was {done}"
            ),
        )


# A change to a router login that can end the session of whoever uses it.
_LOGIN_CHANGES: dict[str, str] = {
    "name": "renaming it",
    "group": "changing its group",
    "address": "changing where it may log in from",
}


_Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def _from_where(spec: Any) -> list[_Network] | None:
    """The networks a login may come from; None: anywhere (RouterOS: empty)."""
    parts = [part.strip() for part in str(spec or "").split(",") if part.strip()]
    return [ipaddress.ip_network(part, strict=False) for part in parts] or None


def _within(inner: _Network, outer: _Network) -> bool:
    """Whether a network lies in another. One of the other IP version never does, and
    ``subnet_of`` raises for it."""
    if isinstance(inner, ipaddress.IPv4Network):
        return isinstance(outer, ipaddress.IPv4Network) and inner.subnet_of(outer)
    return isinstance(outer, ipaddress.IPv6Network) and inner.subnet_of(outer)


async def _shuts_out(client: Any, before: Any, after: Any) -> bool:
    """Whether FreeSDN's login may no longer come from where FreeSDN is. A list that
    still takes in every network it had does not shut it out, nor does one with the
    address the router sees it come from."""
    try:
        old, new = _from_where(before), _from_where(after)
        if new is None:
            return False
        if old and all(any(_within(o, n) for n in new) for o in old):
            return False
        seen = [ipaddress.ip_address(a) for a in await own_session_addresses(client)]
    except ValueError:
        return True  # nothing FreeSDN can read as networks or an address
    return not seen or not all(any(address in network for network in new) for address in seen)


async def _lowers_rights(client: Any, before: Any, after: Any) -> bool:
    """Whether a login's new group may do less than its old one (``full`` may do all)."""
    if after == "full":
        return False
    policies = {
        row.get("name"): {
            p for p in str(row.get("policy") or "").split(",") if p and not p.startswith("!")
        }
        for row in await client.get_user_groups()
        if isinstance(row, dict)
    }
    if before not in policies or after not in policies:
        return True
    return not policies[before] <= policies[after]


async def refuse_own_login_lockout(
    client: Any,
    login: str | None,
    target_id: str,
    *,
    operation: str,
    payload: dict[str, Any],
) -> None:
    """Refuse to delete, switch off or fence in the router login FreeSDN itself uses.

    FreeSDN is cut off the moment it is gone, and only another login can undo it. A
    change that resends the current value (or the password FreeSDN has) passes, so does
    one that leaves FreeSDN its way in and its rights (a wider address, a group that may
    do as much), and so does every other login. RouterOS login names are case-blind.
    """
    if not login:
        return
    row = listed_row(await client.get_users(), target_id, "user")
    if str(row.get("name", "")).lower() != login.lower():
        return
    change = None
    if operation == "delete":
        change = "deleting it"
    elif str(payload.get("disabled", "")).strip().lower() in ("true", "yes"):
        change = "disabling it"
    elif "password" in payload and payload["password"] != getattr(client, "password", None):
        # An empty one too: the router takes it for a login without a password (E1570).
        change = "changing its password"
    else:
        for key, what in _LOGIN_CHANGES.items():
            new, old = str(payload.get(key) or ""), str(row.get(key, ""))
            if key not in payload or new == old:
                continue
            if (
                (key == "name" and new.lower() != old.lower())
                or (key == "group" and await _lowers_rights(client, old, new))
                or (key == "address" and await _shuts_out(client, old, new))
            ):
                change = what
                break
    if change:
        raise HTTPException(
            409,
            detail=(
                f"FreeSDN logs in to this router as {row.get('name')}: {change} would cut "
                "FreeSDN off from the router. Nothing was changed; give FreeSDN another "
                "login first, or make this change on the router itself"
            ),
        )


_ROW_SCOPED_FEATURES: frozenset[str] = frozenset(
    {
        "mikrotik.security.user",
        "mikrotik.security.certificate",
        "mikrotik.security.snmp_community",
        "mikrotik.security.radius_server",
    }
)


_SNMP_COMMUNITY_FEATURE = "mikrotik.security.snmp_community"


def _community_by_its_name(row: Any) -> Any:
    """``row`` with an SNMP community under ``community``, the name that is hidden and
    stored encrypted. RouterOS calls it ``name``, as it calls every row's: a waiting change
    showed it to everybody who may read the network (E1368)."""
    if not isinstance(row, dict) or "name" not in row:
        return row
    return {("community" if key == "name" else key): value for key, value in row.items()}


class GatewayMikrotikSecurityService(GatewayServiceBase):
    """Live reads + staged writes for MikroTik security surfaces."""

    SUPPORTED_CONTROLLER_TYPE = "mikrotik"
    STAGED_WRITES = _APPLY
    NO_TARGET = frozenset(
        {
            "mikrotik.security.radius_incoming",
            "mikrotik.security.snmp.settings",
            "mikrotik.security.snmp_settings",
            _SNMP_TRAP_TARGET_FEATURE,  # the payload names the host
        }
    )
    ACTS_ON_TARGET = frozenset(
        {
            "mikrotik.security.certificate_revoke",
            "mikrotik.security.certificate_sign",
        }
    )

    def prepare_staged_change(
        self,
        *,
        feature: str,
        operation: str,
        payload: dict[str, Any],
        target_id: str | None,
    ) -> tuple[dict[str, Any], str | None]:
        """Refuse an edit of a trap target when it is staged: it was taken, and refused
        only once somebody applied it (E277)."""
        payload, target_id = super().prepare_staged_change(
            feature=feature, operation=operation, payload=payload, target_id=target_id
        )
        _refuse_trap_target_edit(feature, operation, "staged")
        if feature == _SNMP_COMMUNITY_FEATURE:
            payload = _community_by_its_name(payload)
        return payload, target_id

    # ── Live reads ───────────────────────────────────────────────────

    async def list_users(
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
        return {
            "controller_id": controller_id,
            "items": _redact_items(await client.get_users()),
            "fetched_at": datetime.now(UTC),
        }

    async def list_certificates(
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
        return {
            "controller_id": controller_id,
            "items": _redact_items(await client.get_certificates()),
            "fetched_at": datetime.now(UTC),
        }

    async def get_snmp_settings(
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
        return {
            "controller_id": controller_id,
            "item": _redact_item(await client.get_snmp_settings()),
            "fetched_at": datetime.now(UTC),
        }

    async def list_snmp_communities(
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
        # Community strings are themselves secrets — RouterOS surfaces
        # them in the ``name`` field. Strip the value entirely so the
        # UI can't display credential-equivalent material. We DO need
        # a stable identifier for the UI to render rows distinctly,
        # so we expose ``display_name`` derived from the addresses
        # field (which is non-secret routing info). Falls back to
        # ``"<community>@<addresses>"`` with the name truncated when
        # addresses are absent.
        items = await client.get_snmp_communities()
        masked = []
        for item in items:
            if isinstance(item, dict):
                row = dict(item)
                original_name = row.get("name", "")
                addresses = row.get("addresses", "") or row.get("address", "")
                # Prefer the first comma-separated address as the
                # human-readable identifier — typical RouterOS
                # ``addresses`` values are "0.0.0.0/0" or a list.
                display: str
                if addresses:
                    first_addr = addresses.split(",")[0].strip()
                    display = first_addr or addresses
                elif original_name:
                    # Truncate the original name to prevent leaking
                    # the full community string via display_name;
                    # show first 2 chars plus a marker.
                    truncated = original_name[:2] + "***" if len(original_name) > 2 else "***"
                    display = f"{truncated}@unscoped"
                else:
                    display = "<unnamed>"
                row["display_name"] = display
                if "name" in row:
                    row["name"] = "***"
                masked.append(redact_secrets(row))
            else:
                masked.append(item)
        return {
            "controller_id": controller_id,
            "items": masked,
            "fetched_at": datetime.now(UTC),
        }

    async def list_radius_servers(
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
        return {
            "controller_id": controller_id,
            "items": _redact_items(await client.get_radius_servers()),
            "fetched_at": datetime.now(UTC),
        }

    async def get_radius_incoming(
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
        return {
            "controller_id": controller_id,
            "item": _redact_item(await client.get_radius_incoming_settings()),
            "fetched_at": datetime.now(UTC),
        }

    async def list_snmp_trap_targets(
        self,
        controller_id: UUID,
        organization_id: UUID,
        *,
        is_superuser: bool = False,
    ) -> list[str]:
        """Return the SNMP ``trap-target`` comma-list as a typed list.

        backend wiring: consumes the client method
        ``get_snmp_trap_targets``. The hosts are non-secret routing
        info; no redaction is needed.
        """
        ctrl = await self._resolve_controller_or_gateway(
            controller_id, organization_id, is_superuser=is_superuser
        )
        client = await self._get_client(ctrl)
        # A router error is raised, not shown as "no trap targets" (before 27.01 any
        # failure read as an empty list).
        return list(await client.get_snmp_trap_targets())

    async def list_snmp_v3_users(
        self,
        controller_id: UUID,
        organization_id: UUID,
        *,
        is_superuser: bool = False,
    ) -> list[dict[str, Any]]:
        """Return the SNMPv3 users (RouterOS keeps them as communities with
        ``security`` authorized or private) without passwords, still run through
        the central :func:`redact_secrets` strip-list. A router error is raised:
        before 27.01 any failure, including the missing ``/snmp/users`` menu every
        read hit, showed as an empty table."""
        ctrl = await self._resolve_controller_or_gateway(
            controller_id, organization_id, is_superuser=is_superuser
        )
        client = await self._get_client(ctrl)
        rows = await client.get_snmp_users()
        return _redact_items(rows or [])

    # ── Apply path ───────────────────────────────────────────────────

    def _own_login(self, client: Any) -> str | None:
        return getattr(client, "username", None)

    def build_applier(self, change: Any) -> Any:
        async def _apply(c: Any) -> Any:
            ctrl = await self._resolve_controller_or_gateway(c.controller_id, c.organization_id)
            client = await self._get_client(ctrl)
            payload = c.payload or {}
            target_id = c.target_id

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

            # Singleton config: PATCH the whole thing.
            if c.feature in _SINGLETON_FEATURES:
                if c.operation != "update":
                    raise HTTPException(
                        400,
                        detail=(
                            f"{c.feature!r} only supports the 'update' "
                            f"operation (got {c.operation!r})"
                        ),
                    )
                return await method(payload, force=True)

            # SNMP trap target — operation-routed:
            # ``create`` → add (idempotent on the router),
            # ``delete`` → remove. The FE model
            # (``MikroTikSnmpTrapTarget``) sends an entity-shaped
            # payload ``{address, port, version, community}`` because
            # that matches what most other vendors model. RouterOS
            # stores trap targets as a single comma-list field on
            # /snmp — we only need the host address out of it.
            # Accept either shape: legacy ``{host: ...}`` or the
            # FE-3 entity shape ``{address: ...}``.
            if c.feature == _SNMP_TRAP_TARGET_FEATURE:
                # One staged before the check there.
                _refuse_trap_target_edit(c.feature, c.operation, "changed")
                p = payload or {}
                host = p.get("host") or p.get("address")
                if not isinstance(host, str) or not host.strip():
                    raise HTTPException(
                        400,
                        detail=(
                            f"{c.feature!r} requires payload {{host: str}} or {{address: str}}"
                        ),
                    )
                return await method(host, force=True)

            # SNMPv3 user — payload-shaped CRUD; target_id required on
            # update / delete (RouterOS row id).
            if c.feature == _SNMP_V3_USER_FEATURE:
                if c.operation == "create":
                    p = payload or {}
                    name = p.get("name")
                    secret = p.get("authentication-password") or p.get("auth-password")
                    if not isinstance(name, str) or not name.strip() or not secret:
                        raise HTTPException(
                            400,
                            detail=(
                                f"create on {c.feature!r} requires a name and an "
                                "authentication password"
                            ),
                        )
                    return await method(payload, force=True)
                if c.operation in ("update", "delete") and not target_id:
                    raise HTTPException(
                        400,
                        detail=(
                            f"{c.operation!r} on {c.feature!r} requires target_id (snmp user id)"
                        ),
                    )
                if c.operation == "update":
                    return await method(target_id, payload, force=True)
                if c.operation == "delete":
                    return await method(target_id, force=True)

            # Certificate sign — POST { number=target_id, ... }. The
            # client method signature is sign_certificate(cid, data?).
            if c.feature == "mikrotik.security.certificate_sign":
                if not target_id:
                    raise HTTPException(
                        400,
                        detail=(f"{c.feature!r} requires target_id (the certificate to sign)"),
                    )
                # Allowlist sign payload keys — RouterOS' /certificate/sign
                # accepts a tightly bounded set; rejecting anything else
                # closes a passthrough hole. NEVER log key-passphrase.
                bad_keys = [k for k in payload if k not in _CERT_SIGN_ALLOWED_KEYS]
                if bad_keys:
                    raise HTTPException(
                        400,
                        detail=(
                            f"certificate_sign payload has disallowed "
                            f"keys: {sorted(bad_keys)!r}; allowed = "
                            f"{sorted(_CERT_SIGN_ALLOWED_KEYS)!r}"
                        ),
                    )
                return await method(target_id, payload, force=True)

            # Certificate import — POST { file, passphrase, ... }. No id.
            if c.feature == "mikrotik.security.certificate_import":
                return await method(payload, force=True)

            # Certificate revoke — POST { number=target_id }. The client
            # method signature is revoke_certificate(cid).
            if c.feature == "mikrotik.security.certificate_revoke":
                if not target_id:
                    raise HTTPException(
                        400,
                        detail=(f"{c.feature!r} requires target_id (the certificate to revoke)"),
                    )
                return await method(target_id, force=True)

            if c.feature == _SNMP_COMMUNITY_FEATURE and c.operation in ("create", "update"):
                body = {("name" if k == "community" else k): v for k, v in payload.items()}
                if c.operation == "create":
                    return _community_by_its_name(await method(body, force=True))
                if target_id:
                    return _community_by_its_name(await method(target_id, body, force=True))

            # Row-scoped CRUD: create(payload), update(id, payload),
            # delete(id).
            if c.feature in _ROW_SCOPED_FEATURES:
                if c.operation == "create":
                    # Idempotency guard for user creation — without
                    # this, two concurrent applies of an "add admin"
                    # change can create duplicate accounts and leave
                    # the operator unable to know which one is theirs.
                    #
                    # The TOCTOU window between get_users() and the
                    # subsequent POST is closed by a per-
                    # (controller_id, "user", name) asyncio.Lock so
                    # the read-then-write happens under serialised
                    # access. The lock cache lives in this module's
                    # process; a multi-process deployment would still
                    # need a distributed advisory lock (Redis
                    # SETNX-style) for full safety.
                    if c.feature == "mikrotik.security.user":
                        new_name = (payload or {}).get("name")
                        if new_name and isinstance(new_name, str):
                            # case-insensitive dedup
                            # check. RouterOS treats ``Admin`` /
                            # ``admin`` / ``ADMIN`` as the same
                            # account name. Comparing raw strings
                            # would let two staged changes with
                            # different cases slip past the lock.
                            normalised = new_name.lower()
                            lock = await _get_user_create_lock(c.controller_id, new_name)
                            async with lock:
                                existing = await client.get_users()
                                for row in existing or []:
                                    if (
                                        isinstance(row, dict)
                                        and isinstance(row.get("name"), str)
                                        and row["name"].lower() == normalised
                                    ):
                                        raise HTTPException(
                                            409,
                                            detail=(
                                                f"user {new_name!r} already "
                                                "exists on the controller — "
                                                "refusing to create a "
                                                "duplicate"
                                            ),
                                        )
                                return await method(payload, force=True)
                    return await method(payload, force=True)
                if c.operation == "update":
                    if not target_id:
                        raise HTTPException(
                            400,
                            detail=(f"update on {c.feature!r} requires target_id"),
                        )
                    if c.feature == "mikrotik.security.user":
                        await refuse_own_login_lockout(
                            client,
                            self._own_login(client),
                            target_id,
                            operation=c.operation,
                            payload=payload,
                        )
                    return await method(target_id, payload, force=True)
                if c.operation == "delete":
                    if not target_id:
                        raise HTTPException(
                            400,
                            detail=(f"delete on {c.feature!r} requires target_id"),
                        )
                    if c.feature == "mikrotik.security.user":
                        await refuse_own_login_lockout(
                            client,
                            self._own_login(client),
                            target_id,
                            operation=c.operation,
                            payload={},
                        )
                    return await method(target_id, force=True)

            raise HTTPException(400, detail=f"unhandled feature={c.feature!r}")

        return _apply
