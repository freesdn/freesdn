# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — Shared dependencies for the UniFi REST surface.

Centralises the tenant-scoped controller lookup + adapter
construction so each of the seven ``unifi_*`` endpoint files
imports a single helper instead of repeating the boilerplate.

Per the reference contract: every endpoint that touches a
UniFi controller goes through :func:`_get_controller` which joins
``Controller → Site`` and filters by ``current_user.organization_id``.
A user from organization A passing a controller_id owned by
organization B gets back a 404 (and crucially **not** a 403, so the
existence of the controller is not leaked).
"""

from __future__ import annotations

import contextlib
import logging
from collections.abc import AsyncIterator, Callable
from typing import Annotated, Any, ClassVar
from uuid import UUID

from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.adapters.apply_context import count_device_read
from app.adapters.exceptions import AdapterConnectionError, AdapterError
from app.adapters.unifi import UniFiAdapter
from app.api.v1.deps import CurrentUser, get_current_user, get_session
from app.core.crypto import decrypt_credential, is_encrypted
from app.core.dependencies import is_unscoped_superuser
from app.core.device_address import reached_address
from app.models import Controller

logger = logging.getLogger(__name__)


def _decrypt_if_needed(value: str | None) -> str:
    """Return plaintext for encrypted controller secrets."""
    if not value:
        return ""
    if not is_encrypted(value):
        return value
    try:
        return decrypt_credential(value)
    except ValueError:
        raise ValueError("Stored controller credential could not be decrypted") from None


async def _get_controller(
    controller_id: UUID,
    session: AsyncSession,
    current_user: CurrentUser,
) -> Controller:
    """Load a UniFi controller scoped to the caller's organization.

    Refuses any row that:
      * doesn't exist (or is soft-deleted)
      * is not owned by the caller's organization (404 — not 403, so
        we don't leak existence)
      * has a non-UniFi ``type``
    """
    stmt = (
        select(Controller)
        .options(selectinload(Controller.site))
        .where(
            Controller.id == controller_id,
            Controller.deleted_at.is_(None),
        )
    )
    result = await session.execute(stmt)
    controller = result.scalar_one_or_none()
    if controller is None:
        raise HTTPException(status_code=404, detail="UniFi controller not found")

    # a SCOPED super_admin key must stay org-confined here too.
    if not is_unscoped_superuser(current_user):
        site = controller.site
        if (
            site is None
            or site.organization_id != current_user.organization_id
            or not current_user.can_access_site(controller.site_id)
        ):
            # 404 (not 403) — avoid existence leak across tenants.
            raise HTTPException(
                status_code=404,
                detail="UniFi controller not found",
            )
        from app.core.site_access import assert_can_access_site

        # A grant that only reads changes nothing through the controller (S3).
        assert_can_access_site(
            current_user, controller.site_id, detail="UniFi controller not found"
        )

    ctype = (controller.type or "").lower()
    if ctype not in ("unifi", "ubiquiti"):
        raise HTTPException(
            status_code=400,
            detail=f"controller {controller_id} is not a UniFi controller "
            f"(type={controller.type!r})",
        )
    return controller


def _build_adapter(controller: Controller) -> UniFiAdapter:
    """Instantiate a NEW UniFiAdapter from a Controller row.

    This is the **fallback** path — prefer ``get_adapter_for_controller``
    which routes through the shared adapter pool. Used only when the
    pool fails (e.g. import-time, tests).
    """
    cfg: dict[str, Any] = controller.config or {}
    address = reached_address("unifi", controller.host, controller.port or 8443, None)
    kwargs: dict[str, Any] = {
        "port": address.port,
        "use_ssl": bool(controller.use_ssl),
        "verify_ssl": bool(controller.verify_ssl),
        "site": cfg.get("site", "default"),
    }
    if "is_unifi_os" in cfg:
        kwargs["is_unifi_os"] = bool(cfg["is_unifi_os"])
    return UniFiAdapter(
        host=address.host,
        username=(controller.username or ""),
        password=_decrypt_if_needed(controller.password),
        **kwargs,
    )


async def get_adapter_for_controller(
    controller_id: UUID,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(get_current_user)],
) -> UniFiAdapter:
    """FastAPI dependency: returns a **pooled** connected UniFiAdapter.

    Pool path: shared adapter keyed on ``(controller_id, "unifi")``.
    The first caller logs in and seeds the TOKEN cookie; subsequent
    callers reuse the same session for the lifetime of the cookie
    (~2h on UniFi OS v10.x). Without this, every request built a
    fresh ``UniFiAdapter`` and POSTed ``/api/auth/login`` — which
    exhausts the UniFi OS
    Identity rate-limit (~10-15 attempts/min) and cascades into
    confusing "credentials rejected" errors across all read paths.

    Falls back to a fresh adapter if the pool errors so a pool bug
    cannot 502 every UniFi request.
    """
    controller = await _get_controller(controller_id, session, current_user)
    # Per-user FreeSDN site grant for the requested upstream slug. This OLDER
    # unifi_* REST surface takes ``{site}`` straight from the path and only checked
    # the CONTROLLER's own site — so a site-limited operator on a multi-site
    # controller could name a sibling upstream slug the shared credential sees. The
    # newer adapter_unifi_* services enforce this via ``enforce_unifi_site_grant``;
    # mirror it here at the shared chokepoint so every {site}-scoped route on this
    # surface is covered (no-op for controller-level routes with no {site} param).
    site_slug = request.path_params.get("site")
    if site_slug:
        from app.services.adapter_unifi_common import enforce_unifi_site_grant

        enforce_unifi_site_grant(controller, site_slug)
    # A page's live read waits briefly for the controller's turn, or is answered
    # with its last response (app/services/device_live_read.py).
    from app.core.device_slot import controller_slot_key
    from app.services.device_live_read import take_device_turn

    await take_device_turn(controller_slot_key(controller))
    return await shared_unifi_adapter(controller)


async def shared_unifi_adapter(controller: Controller) -> UniFiAdapter:
    """The controller's one shared, connected UniFi session, from the adapter pool.

    The only way to the pool for UniFi: the pages here and the gateway services
    (``GatewayServiceBase``) alike, so every session is built with the controller's
    site and mode and bound to the settings it logged in with (an address, account,
    site or mode change gives a new one; a request that read older settings is
    refused). The client pins the address itself (resolved and checked once, the
    name kept for the Host header and TLS): the helper passes the name as saved.

    Every route that talks to a UniFi controller takes its adapter here: the
    controller pages' own routes (``controllers.py``) built one per request and
    logged in each time, and the lab console answered 401 to every login after a
    page's eight routes had logged in within three seconds (2026-12-12).

    Falls back to a fresh adapter if the pool itself fails, so a pool bug cannot 502
    every UniFi request; an answer from the console (a refused login, an unreachable
    host) is not retried with a second login.
    """
    from app.adapters.pool import adapter_pool

    # The name, not an address resolved here: the client resolves and checks it once
    # and keeps the name for the Host header and TLS; an address in its place sent a
    # console behind a name-routed proxy the wrong host.
    host = (controller.host or "").strip()
    cfg: dict[str, Any] = controller.config or {}
    common_kwargs = _unifi_kwargs(controller.port, controller.use_ssl, controller.verify_ssl, cfg)
    key = _settings_key_of(controller.host, cfg, common_kwargs)
    # A request that read the controller before a save, through this API worker or
    # another, takes no session and logs nothing in.
    await _refuse_older_settings(controller, key)

    try:
        adapter = await adapter_pool.get_or_create_shared(
            adapter_id="unifi",
            controller_id=str(controller.id),
            host=host,
            username=(controller.username or ""),
            password=_decrypt_if_needed(controller.password),
            settings_key=key,
            **common_kwargs,
        )
        # The pool logs a new session in (and refuses one that did not take); a
        # reused one that has since lost its session logs in again here.
        if not getattr(adapter, "_connected", False):
            try:
                await adapter.connect()
            except AdapterError:
                # This session only: another request may have put a newer one in the
                # pool meanwhile.
                adapter_pool.retire(str(controller.id), adapter)
                raise
        if not getattr(adapter, "_connected", False):
            # A login that did not take is never handed out, nor kept for the next
            # request.
            adapter_pool.retire(str(controller.id), adapter)
            raise AdapterConnectionError("The UniFi console did not accept the login.")
    except AdapterError:
        # The console answered: another adapter would only log in once more against
        # its login limit.
        raise
    except Exception:
        logger.exception("UniFi adapter pool failed for %s — falling back", controller.id)
        adapter = _build_adapter(controller)
        if not getattr(adapter, "_connected", False):
            await adapter.connect()
        if not getattr(adapter, "_connected", False):
            raise AdapterConnectionError("The UniFi console did not accept the login.")
        # The pool closes it later, as the gateway's own fallback did; never left open
        # with the console.
        with contextlib.suppress(Exception):
            await adapter_pool.adopt(adapter, "unifi", str(controller.id), host)
    # A save made while this request logged in (or found the session): the session
    # holds the settings before it, in this API worker or another.
    await _refuse_older_settings(controller, key, adapter)
    _bind_relogin_guard(adapter, controller.id, key)
    return adapter  # type: ignore[no-any-return]


class UniFiSessionAtTurn:
    """A UniFi console's shared session, taken when a write's exclusive turn begins.

    ``within`` enters it inside the turn; only then is the session taken from the
    pool (``shared_unifi_adapter``), logging in if none is pooled. A write route that
    took it when it loaded the controller logged in before its turn: a cold login
    reached a console busy with another write, even for a write then refused (tracked
    Medium, UniFi piece).

    Until it is entered it has none of the adapter's methods. What a route asks before
    that, whether the vendor has a write at all, is answered by ``adapter_class``
    (``device_writes.adapter_kind``).
    """

    adapter_class: ClassVar[type[UniFiAdapter]] = UniFiAdapter

    def __init__(self, controller: Controller) -> None:
        self._controller = controller
        self._adapter: Any = None

    async def __aenter__(self) -> Any:
        # Asked of the pool each time: a change to several controllers enters it for its
        # check and again for its write, and a save in between retires the session.
        # A login is no write: one that fails before the apply sent any leaves nothing
        # of the change unknown (``count_device_read``). A login that timed out made it
        # one left for reconciliation (12-17 evening logic review, Medium).
        self._adapter = await count_device_read(shared_unifi_adapter(self._controller))
        return await count_device_read(self._adapter.__aenter__())

    async def __aexit__(self, *exc: Any) -> Any:
        return await self._adapter.__aexit__(*exc)

    async def disconnect(self) -> None:
        """For a caller that closes what it could not enter: then there is nothing."""
        if self._adapter is not None:
            await self._adapter.disconnect()

    def __getattr__(self, name: str) -> Any:
        adapter = self.__dict__.get("_adapter")
        if adapter is None or name.startswith("__"):
            raise AttributeError(name)
        return getattr(adapter, name)


def session_at_turn(controller: Any) -> UniFiSessionAtTurn | None:
    """The shared session of a UniFi controller for a page's read or write, not logged in
    yet; None for any other vendor, whose adapter the caller builds.

    The device and network pages built an adapter per request, and each logged in: a few
    changes in a row ran into the console's login limit (E1535). For request handlers
    only: the pool belongs to an API worker, a Celery task builds its own adapter
    (``build_adapter_for_controller``)."""
    if str(getattr(controller, "controller_type", "") or "").lower() not in ("unifi", "ubiquiti"):
        return None
    # Refused here, as building an adapter does, and not once the write has its turn.
    _decrypt_if_needed(controller.password)
    return UniFiSessionAtTurn(controller)


def _unifi_kwargs(port: Any, use_ssl: Any, verify_ssl: Any, cfg: dict[str, Any]) -> dict[str, Any]:
    """The connection settings a UniFi session is built with, from a controller's."""
    common: dict[str, Any] = {
        "port": port or 8443,
        "use_ssl": bool(use_ssl),
        "verify_ssl": bool(verify_ssl),
        "site": cfg.get("site", "default"),
    }
    if "is_unifi_os" in cfg:
        common["is_unifi_os"] = bool(cfg["is_unifi_os"])
    return common


def _settings_key_of(host: Any, cfg: dict[str, Any], common_kwargs: dict[str, Any]) -> str:
    """What a pooled UniFi session logged in with: the address as saved, the account
    (its secret as stored, encrypted; never the plaintext), the mode and the site, as a
    digest."""
    import hashlib
    import json

    parts = {
        "host": host,
        "username": cfg.get("username") or "",
        "secret": cfg.get("password") or "",
        **{key: common_kwargs[key] for key in sorted(common_kwargs)},
    }
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode()).hexdigest()


def _settings_key(controller: Controller, common_kwargs: dict[str, Any]) -> str:
    """The settings key of the controller as this request read it."""
    return _settings_key_of(controller.host, controller.config or {}, common_kwargs)


async def _saved_settings_key(controller: Controller) -> str | None:
    """The settings key of the controller as saved in the database now (None if it is
    gone): its columns read afresh, not the row this request loaded, which a save made
    since (by another request, in this API worker or another) leaves older."""
    from sqlalchemy.ext.asyncio import async_object_session

    return await _saved_settings_key_of(controller.id, async_object_session(controller))


async def _saved_settings_key_of(controller_id: Any, session: Any = None) -> str | None:
    """The saved settings key of controller ``controller_id``, read in ``session`` or,
    with none, in a session of its own."""
    stmt = select(
        Controller.host,
        Controller.port,
        Controller.use_ssl,
        Controller.verify_ssl,
        Controller.config,
    ).where(Controller.id == controller_id, Controller.deleted_at.is_(None))
    if session is not None:
        row = (await session.execute(stmt)).one_or_none()
    else:
        from app.db.session import AsyncSessionLocal

        async with AsyncSessionLocal() as fresh:
            row = (await fresh.execute(stmt)).one_or_none()
    if row is None:
        return None
    cfg = row.config or {}
    return _settings_key_of(
        row.host, cfg, _unifi_kwargs(row.port, row.use_ssl, row.verify_ssl, cfg)
    )


def _relogin_guard(
    controller_id: Any, key: str
) -> Callable[[], contextlib.AbstractAsyncContextManager[None]]:
    """What a pooled session enters around a 401 re-login (US-4): the session is bound
    to the settings it logged in with (``key``), and a save made after the request's
    own checks would otherwise have the old account sent to the old address again.
    The controller's lock is held shared first, as a write's is: a save being made is
    waited for, and one made after waits until the login is over. A save between the
    check and the login had the old account sent all the same. It
    reads in a session of its own: the client outlives the request that set it, and a
    request's session is never shared with another request's coroutine."""

    @contextlib.asynccontextmanager
    async def guard() -> AsyncIterator[None]:
        from app.adapters.pool import SettingsChangedError
        from app.core.controller_reach import hold_for_write

        hold = await hold_for_write(controller_id, switch=False)
        try:
            if await _saved_settings_key_of(controller_id) != key:
                raise SettingsChangedError(
                    "The controller's settings changed since this session logged in; it "
                    "does not log in again with the old ones. Try again.",
                    adapter_id="unifi",
                )
            yield
        finally:
            if hold is not None:
                await hold.release()

    return guard


def _bind_relogin_guard(adapter: Any, controller_id: Any, key: str) -> None:
    """Set the session's re-login guard once: a pooled session has one settings key."""
    client = getattr(adapter, "_api", None)
    if client is not None and hasattr(client, "relogin_guard") and client.relogin_guard is None:
        client.relogin_guard = _relogin_guard(controller_id, key)


async def _refuse_older_settings(controller: Controller, key: str, adapter: Any = None) -> None:
    """Refuse a request whose settings (``key``) are not the saved ones, and retire the
    session it holds (``adapter``). Equal or not, never older or newer: a save's time
    does not order saves that overlap."""
    from app.adapters.pool import SettingsChangedError, adapter_pool

    if await _saved_settings_key(controller) == key:
        return
    if adapter is not None and not adapter_pool.retire(str(controller.id), adapter):
        with contextlib.suppress(Exception):
            await adapter.disconnect()
    raise SettingsChangedError(
        "The controller's settings changed while this request ran; try again.",
        adapter_id="unifi",
    )


__all__ = [
    "_get_controller",
    "_build_adapter",
    "get_adapter_for_controller",
    "shared_unifi_adapter",
    "session_at_turn",
    "UniFiSessionAtTurn",
]
