# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Adapter Factory
=============================

Factory for creating controller adapters based on type.

Two surfaces, single source of truth:

* :func:`get_adapter` here returns a **disconnected** adapter. It is
  kept synchronous because ~25 task / service call sites already call
  it that way, and turning them async would be a cross-cutting
  rewrite that has no perf benefit (the call itself is just
  ``Class(...)``; connect lives in ``async with adapter:`` at the
  use site).
* :func:`app.adapters.get_adapter` returns a **connected** adapter
  (async). That is the one ``GatewayServiceBase._get_client`` uses
  via the pool path.

Both surfaces dispatch through the same ``adapter_registry`` /
class map so adding a new vendor is a one-place change.
"""

from collections.abc import Collection
from functools import partial
from typing import TYPE_CHECKING, Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.exceptions import AdapterPartialListError
from app.core.device_address import address_for_adapter

if TYPE_CHECKING:
    from app.adapters.base import BaseAdapter


class AdapterNotFoundError(Exception):
    """Raised when no adapter is found for a controller type."""

    pass


def get_adapter_class(controller_type: str):
    """
    Get the adapter class for a controller type.

    Args:
        controller_type: The type of controller (e.g., 'omada', 'unifi', 'hikvision')

    Returns:
        The adapter class

    Raises:
        AdapterNotFoundError: If no adapter exists for the given type
    """
    # Import here to avoid circular imports
    from app.adapters.freepbx import FreePBXAdapter
    from app.adapters.grandstream import GrandstreamAdapter
    from app.adapters.hikvision import HikvisionAdapter
    from app.adapters.mikrotik import MikroTikAdapter
    from app.adapters.omada import OmadaAdapter
    from app.adapters.onvif import ONVIFAdapter
    from app.adapters.openwrt import OpenWRTAdapter
    from app.adapters.opnsense import OPNsenseAdapter
    from app.adapters.pfsense import PfSenseAdapter
    from app.adapters.proxmox import ProxmoxAdapter
    from app.adapters.truenas import TrueNASAdapter
    from app.adapters.unifi import UniFiAdapter
    from app.adapters.unifi_protect import UniFiProtectAdapter

    # Keep this in step with ``adapter_registry.auto_discover()``. It used to
    # list only nine of the thirteen shipped adapters, so TrueNAS, OpenWRT,
    # FreePBX, Grandstream, UniFi Protect and ONVIF could not be added as
    # controllers AT ALL -- the row just sat `unreachable` with
    # "No adapter found for controller type: ...", while the device was
    # perfectly reachable. Every adapter below takes the same
    # ``(host, username, password, **kwargs)`` constructor this factory calls.
    adapters = {
        "omada": OmadaAdapter,
        "tplink_omada": OmadaAdapter,
        "hikvision": HikvisionAdapter,
        "opnsense": OPNsenseAdapter,
        "pfsense": PfSenseAdapter,
        "mikrotik": MikroTikAdapter,
        "proxmox": ProxmoxAdapter,
        "unifi": UniFiAdapter,
        "ubiquiti": UniFiAdapter,
        "unifi_protect": UniFiProtectAdapter,
        "openwrt": OpenWRTAdapter,
        "freepbx": FreePBXAdapter,
        "grandstream": GrandstreamAdapter,
        "truenas": TrueNASAdapter,
        "onvif": ONVIFAdapter,
    }

    adapter_class = adapters.get(controller_type.lower())

    if not adapter_class:
        raise AdapterNotFoundError(
            f"No adapter found for controller type: {controller_type}. "
            f"Available types: {list(adapters.keys())}"
        )

    return adapter_class


def get_adapter(
    controller_type: str, host: str, username: str, password: str, **kwargs
) -> "BaseAdapter":
    """
    Create an adapter instance for a controller. Disconnected — the
    caller is expected to ``async with adapter: ...`` or call
    ``await adapter.connect()`` explicitly.

    Args:
        controller_type: The type of controller
        host: Controller hostname or IP
        username: Authentication username
        password: Authentication password
        **kwargs: Additional adapter-specific arguments

    Returns:
        Configured adapter instance (not yet connected)
    """
    adapter_class = get_adapter_class(controller_type)
    # A host stored with its scheme or port ("https://10.0.0.5") is taken apart.
    host, kwargs = address_for_adapter(controller_type, host, kwargs)
    return adapter_class(host=host, username=username, password=password, **kwargs)


def unifi_settings(controller: Any) -> dict[str, Any]:
    """The site and login kind a UniFi controller is configured for (its ``config``),
    as the UniFi routes build their sessions (``unifi_deps``). Built without them, an
    adapter wrote to the site ``default`` of a controller configured for another
    (12-17 evening logic review, High). Empty for every other controller."""
    kind = str(getattr(controller, "controller_type", "") or "").lower()
    config = getattr(controller, "config", None)
    if kind not in ("unifi", "ubiquiti") or not isinstance(config, dict):
        return {}
    settings: dict[str, Any] = {"site": config.get("site", "default")}
    if "is_unifi_os" in config:
        settings["is_unifi_os"] = bool(config["is_unifi_os"])
    return settings


#: The port each adapter connects to when it is given none. Every registered adapter
#: must be listed (tests/api/test_setup_choices_are_kept.py enforces it).
DEFAULT_PORT: dict[str, int] = {
    "omada": 8043,
    "unifi": 8443,
    "unifi_protect": 443,
    "opnsense": 443,
    "pfsense": 443,
    "mikrotik": 443,
    "openwrt": 443,
    "proxmox": 8006,
    "truenas": 443,
    "freepbx": 443,
    "grandstream": 443,
    "hikvision": 80,
    "onvif": 80,
}


def default_port(adapter_id: str) -> int:
    """The port to store for a controller saved without one (HTTPS for an unknown type)."""
    return DEFAULT_PORT.get(adapter_id.lower(), 443)


def build_adapter_for_controller(controller: Any, device: Any = None) -> "BaseAdapter":
    """
    Build a configured adapter from a ``Controller`` ROW.

    With ``device``, an adapter whose controller has several sites (Omada) works in
    that device's own site. Without one it takes the controller's first site, so a read
    or a write for a device in another site was made in the wrong one.

    ``get_adapter`` above takes four separate positional arguments
    (controller_type, host, username, password) and is SYNCHRONOUS. That shape
    is easy to get wrong from a service that only has the ORM row, and it was:
    ``reconciliation_service._push_vlan_to_controller`` called
    ``await get_adapter(ctrl, self.db)``, which raises TypeError before a single
    packet reaches the device. Every VLAN push to a controller limb therefore
    failed 100% of the time, and since a UniFi/Omada device can ONLY appear in a
    role map as a controller assignment, that was the whole cross-vendor
    distribution case.

    This helper is the safe form: hand it the row, get a ready adapter. It also
    carries the two details a caller reliably forgets -- decrypting the stored
    secrets, and passing the cloud-mode OAuth2 fields for a cloud-connected
    Omada controller.
    """
    adapter = get_adapter(
        controller_type=controller.controller_type,
        host=controller.host,
        username=getattr(controller, "username", "") or "",
        password=_decrypt_secret(getattr(controller, "password", None)),
        **controller_adapter_settings(controller),
    )
    if device is not None:
        enter_device_site(adapter, controller, device)
    return adapter


def enter_device_site(adapter: Any, controller: Any, device: Any) -> None:
    """Have ``adapter`` work in ``device``'s own site, and check and keep the one that the
    device is found in (:func:`_keep_site`). A batch says it again for each device."""
    if not hasattr(adapter, "on_site_found"):
        return
    own_site = (getattr(device, "device_metadata", None) or {}).get("_omada_site_id")
    if own_site or adapter.get_active_site_id():
        adapter.set_active_site(own_site)
    adapter.on_site_found = partial(_keep_site, adapter, controller, device)


def controller_adapter_settings(controller: Any) -> dict[str, Any]:
    """Everything but the address and the login that a ``Controller``'s adapter is built
    with. The setup wizard's test takes them here as well: it passed none, so it tested
    another port, mode and login kind than the controller it saved would use."""
    cloud_kwargs: dict[str, Any] = {}
    if getattr(controller, "connection_mode", None) == "cloud":
        cloud_kwargs = {
            "client_id": getattr(controller, "client_id", "") or "",
            "client_secret": _decrypt_secret(getattr(controller, "client_secret", None)),
            "omada_id": getattr(controller, "omada_id", "") or "",
            "cloud_region": getattr(controller, "cloud_region", None) or "us",
        }

    # TrueNAS takes an API key or a login password, and the stored secret is one of
    # them. The adapter tells which: paths that decided it by themselves had the
    # connection test succeed next to a sync that TrueNAS refused.

    # Match controller onboarding: API tokens take precedence over ticket login.
    if controller.controller_type.lower() == "proxmox":
        config = getattr(controller, "config", None) or {}
        token_id = config.get("token_id", "")
        if token_id:
            cloud_kwargs["token_id"] = token_id
            cloud_kwargs["token_secret"] = _decrypt_secret(config.get("token_secret"))
        cloud_kwargs["realm"] = config.get("realm", "pam")

    return {
        "port": getattr(controller, "port", None),
        "use_ssl": getattr(controller, "use_ssl", True),
        "verify_ssl": getattr(controller, "verify_ssl", False),
        "mode": getattr(controller, "connection_mode", None) or "local",
        **cloud_kwargs,
        **unifi_settings(controller),
    }


async def upstream_sites(adapter: Any, controller: Any) -> list[tuple[str, UUID]]:
    """The controller's own sites to read one by one, each with the FreeSDN site its
    devices are in: the mapped ones, and the first one when it is not mapped (its devices
    are in the controller's site), which is the site an adapter reads by itself. Empty
    without a mapping, or for an adapter that has no sites. ``adapter`` is connected."""
    mappings = getattr(controller, "site_mappings", None)
    if not mappings or not hasattr(adapter, "set_active_site"):
        return []
    sites: list[tuple[str, UUID]] = []
    for position, listed in enumerate(await adapter.get_sites()):
        site_id = listed.get("id")
        if not site_id:
            continue
        if site_id in mappings:
            try:
                sites.append((site_id, UUID(str(mappings[site_id]))))
            except ValueError:
                continue
        elif position == 0:
            sites.append((site_id, controller.site_id))
    return sites


async def sites_of_records(session: AsyncSession, controller: Any) -> set[str]:
    """An Omada controller's own sites that its VLAN records were read from: one, as a rule,
    when it has no mapping, for then the sync reads one site. Empty before the first sync.
    Read it before a write begins, which holds no database connection."""
    from app.modules.network.models import Network

    if str(controller.controller_type).lower() != "omada":
        return set()
    named = Network.network_metadata["_omada_site_id"].astext
    found = await session.scalars(
        select(named)
        .where(
            Network.controller_id == controller.id,
            Network.deleted_at.is_(None),
            Network.external_id.is_not(None),
            named.is_not(None),
        )
        .distinct()
    )
    return set(found)


async def enter_record_site(
    adapter: Any,
    controller: Any,
    site_id: Any,
    *,
    meta: dict[str, Any] | None = None,
    device: Any = None,
    read_from: Collection[str] = (),
    lists: str | None = None,
    ref: str | None = None,
) -> None:
    """Make a connected ``adapter`` work in the controller's own site that a record of the
    FreeSDN site ``site_id`` is in. Every write of a VLAN, an SSID or a client goes through
    here first. What has no record: :func:`choose_site`.

    Left alone, an Omada adapter works in the first site the controller lists: a VLAN of the
    second one was looked for there, "not found" was answered as deleted, and a new one was
    made in a site nobody had named.

    ``meta``, the metadata of the record, or that of its ``device`` names the site it was
    read from. Mapped to another FreeSDN site since, that one is not the record's any more:
    nothing is sent until a sync has read it again (409, E1572). Nor is it when its mapping
    was taken away and the controller is another site's: it needs the mapping again (409).
    A ``device`` that a zero-touch rule keeps in its site is asked where it is.
    Otherwise it is the one that is mapped to ``site_id``. What is not mapped belongs to the
    controller's own site here: of several, the one its records come from (``read_from``,
    :func:`sites_of_records`). When several are left it is the one whose ``lists``
    (``get_vlans``, ``get_ssids``) holds the record's own id, ``ref``. When that cannot be
    told, nothing is sent (409).
    """
    if not hasattr(adapter, "set_active_site"):
        return
    from fastapi import HTTPException

    mappings = getattr(controller, "site_mappings", None) or {}
    if device is not None:
        meta = device.device_metadata
    if own_site := (meta or {}).get("_omada_site_id"):
        now = None if stays_in_its_site(device) else _site_here(controller, own_site)
        if site_id and now and now != UUID(str(site_id)):
            if str(mappings.get(own_site, "")).lower() != str(now):
                raise _not_mapped(controller)
            raise HTTPException(
                409,
                detail=(
                    "FreeSDN read this from a site of the controller that is mapped to "
                    "another site in FreeSDN now; nothing was sent. Run a sync of the "
                    "controller and try again"
                ),
            )
        adapter.set_active_site(own_site)
        return
    home = str(controller.site_id)
    wanted = str(site_id or home)
    listed = [str(site["id"]) for site in await adapter.get_sites() if site.get("id")]
    mapped = [up for up in listed if str(mappings.get(up)) == wanted]
    own = list(mapped)
    if wanted == home and (ref or not mapped):
        rest = [up for up in listed if up not in mappings]
        own += [up for up in rest if up in read_from] or (rest if ref else [])
    if not own and wanted == home and len(listed) == 1 and listed[0] not in mappings:
        # A controller with one site needs no mapping for its own site here: every record
        # is from there.
        own = listed
    if len(own) > 1:
        own = [up for up in own if lists and ref and await _lists_id(adapter, lists, up, ref)]
    if len(own) == 1:
        adapter.set_active_site(own[0])
        return

    if len(mapped) > 1:
        raise HTTPException(
            409,
            detail=(
                "Several sites of this controller are mapped to this site, so FreeSDN cannot "
                "tell which of them to use; nothing was sent. Make the change on the "
                "controller, in the site you want, or keep only that one in the controller's "
                f"site mapping (PUT /api/v1/controllers/{controller.id}/site-mappings) and "
                "try again"
            ),
        )
    raise _not_mapped(controller)


def _not_mapped(controller: Any) -> Exception:
    from fastapi import HTTPException

    return HTTPException(
        409,
        detail=(
            "This site is not mapped to a site of this controller, so FreeSDN cannot tell "
            "which of the controller's sites to use; nothing was sent. Add it to the "
            f"controller's site mapping (PUT /api/v1/controllers/{controller.id}/site-mappings) "
            "and try again"
        ),
    )


async def _lists_id(adapter: Any, read: str, upstream: str, ref: str) -> bool:
    """Whether the controller's site ``upstream`` lists the id ``ref``. A list that could
    not be read holds nothing: the site is then not told by it. Of one read in part, the
    part that was read tells."""
    try:
        rows = await getattr(adapter, read)(upstream)
    except AdapterPartialListError as exc:
        rows = exc.rows
    except Exception:  # noqa: BLE001 - another site may hold it; none at all is refused
        return False
    rows = getattr(rows, "data", rows)
    return any(str(row.get("id")) == ref for row in rows or [] if isinstance(row, dict))


def stays_in_its_site(device: Any) -> bool:
    """Whether a zero-touch rule has put ``device`` into its site: no sync moves it (E413)."""
    from app.services.ztp import SITE_ASSIGNED

    return bool((getattr(device, "discovery_data", None) or {}).get(SITE_ASSIGNED))


def _is_mapped_elsewhere(controller: Any, device: Any) -> bool:
    """Whether the controller's site ``device`` was read from belongs to another FreeSDN
    site than the device's by now. The next sync moves the device there, or finds it in
    another, but for one that stays (``stays_in_its_site``)."""
    read_from = (device.device_metadata or {}).get("_omada_site_id")
    if not read_from or stays_in_its_site(device):
        return False
    now = _site_here(controller, read_from)
    return bool(now and device.site_id) and now != UUID(str(device.site_id))


def _site_here(controller: Any, upstream: str) -> UUID | None:
    """The FreeSDN site that the controller's own site ``upstream`` belongs to, as the
    discovery puts its devices: the one it is mapped to, else the controller's. So it is
    another one once its mapping was taken away (review of 2026-12-29)."""
    mappings = getattr(controller, "site_mappings", None) or {}
    for named in (mappings.get(upstream), controller.site_id):
        try:
            return UUID(str(named))
        except ValueError:  # none, or it names no site: the discovery passes it over too
            continue
    return None


def _mapped_to(controller: Any, site_id: Any) -> list[str]:
    """The controller's own sites that are ``site_id`` here."""
    mappings = getattr(controller, "site_mappings", None) or {}
    return [up for up, here in mappings.items() if str(here) == str(site_id)]


async def choose_site(
    session: AsyncSession, adapter: Any, controller: Any, site_id: Any = None
) -> None:
    """Name the controller's own site for something that no record names one for: a setting
    of a whole site. It is the one that is mapped to ``site_id`` (the
    controller's own site here if it is None) or, when that one is not mapped, the one the
    controller's records come from.

    An adapter that has a site keeps it. One that gets none here refuses a change when its
    controller has several sites."""
    if not hasattr(adapter, "set_active_site") or adapter.get_active_site_id():
        return
    wanted = site_id or controller.site_id
    known = set(_mapped_to(controller, wanted))
    if not known and str(wanted) == str(controller.site_id):
        mappings = getattr(controller, "site_mappings", None) or {}
        known = await sites_of_records(session, controller) - set(mappings)
    if len(known) == 1:
        adapter.set_active_site(known.pop())


def choose_site_to_adopt(adapter: Any, controller: Any, device: Any, said: UUID | None) -> None:
    """Name the controller's own site that ``device``, which waits for its adoption, is
    adopted into: the one that is mapped to ``said``, the FreeSDN site that a person saw it
    in or that its rule names. None: nobody said any, and the discovery put the device in the
    site of the first of the controller's that listed it.

    Only a mapping names one. Neither the site that is stored with the device does, for
    several can list one that waits, nor the controller's records: without a mapping the sync
    reads one of the sites, and that one was guessed. The adapter asks the sites which of
    them list the device, and is told here which of them are its own
    (``OmadaAdapter._site_to_adopt``)."""
    if not hasattr(adapter, "set_active_site"):
        return
    mappings = getattr(controller, "site_mappings", None) or {}
    mapped = _mapped_to(controller, said) if said else []
    adapter.set_active_site(mapped[0] if len(mapped) == 1 else None)
    here = str(said or device.site_id)
    adapter.is_site_of_device = lambda upstream: (
        not mappings or str(mappings.get(upstream, controller.site_id)) == here
    )
    adapter.sites_nobody_chose = None if said else frozenset(mappings)


async def _keep_site(adapter: Any, controller: Any, device: Any, mac: str, site_id: str) -> None:
    """Keep the site of an Omada controller the device was found in: it was read before
    that was stored, or was moved since. The next request goes there first.

    Refused where that site is another FreeSDN site's (``site_mappings``, by the rule the
    discovery puts a device in its site by): who may use the device's site has no right
    there. Of another device of a batch only the site it was looked for in is known. So is
    one in the site it was read from, when that was mapped to another site since (E1618). An
    adoption has a site of its own, which :func:`choose_site_to_adopt` took from the mapping.

    Stored at once, in a transaction of its own: a change that is refused because of the new
    site takes the request's own back. And only this key is set, in what is stored now: a
    sync can have written since the request read the device."""
    from sqlalchemy import select, update
    from sqlalchemy.ext.asyncio import async_object_session
    from sqlalchemy.orm.attributes import set_committed_value

    from app.adapters.omada.exceptions import OmadaRefusedError
    from app.adapters.omada.utils import normalize_mac
    from app.models.devices import Device
    from app.services.device_writes import ledger_session

    metadata = device.device_metadata or {}
    is_its_own = mac == normalize_mac(device.mac_address)
    if is_its_own and metadata.get("_omada_site_id") == site_id:
        if adapter.is_site_of_device is None and _is_mapped_elsewhere(controller, device):
            raise OmadaRefusedError(
                "FreeSDN read this device from a site of the controller that belongs to "
                "another site in FreeSDN now. Nothing was sent. Run a sync and try again."
            )
        return
    if mappings := getattr(controller, "site_mappings", None):
        active = mappings.get(adapter.get_active_site_id(), controller.site_id)
        home = device.site_id if is_its_own else active
        if str(mappings.get(site_id, controller.site_id)) != str(home):
            raise OmadaRefusedError(
                "This device is in a site of the controller that belongs to another site in "
                "FreeSDN. Nothing was sent. Run a sync and try again."
            )
    if not is_its_own:
        return
    adapter.set_active_site(site_id)
    session = async_object_session(device)
    if session is None:
        device.device_metadata = {**metadata, "_omada_site_id": site_id}
        return
    async with ledger_session(session) as own:
        stored = await own.scalar(
            select(Device.device_metadata)
            .where(Device.id == device.id, Device.deleted_at.is_(None))
            # Who holds the row now is a sync, or this request: not waited for.
            .with_for_update(key_share=True, skip_locked=True)
        )
        if stored is None:
            return
        stored = {**stored, "_omada_site_id": site_id}
        await own.execute(
            update(Device)
            .where(Device.id == device.id)
            .values(device_metadata=stored)
            .execution_options(synchronize_session=False)
        )
        await own.commit()
    set_committed_value(device, "device_metadata", stored)


#: What each adapter's per-device ``device_id`` means. Every registered adapter
#: must be listed (tests/services/test_adapter_device_id.py enforces it), so a
#: new adapter cannot ship without someone deciding how its devices are named.
#:   "mac"       -- a MAC address (Omada also matches the serial number)
#:   "node_name" -- a Proxmox node name (/nodes/{node}/status)
#:   "ignored"   -- the adapter fronts one appliance and ignores the id
DEVICE_ID_KIND: dict[str, str] = {
    "omada": "mac",
    "unifi": "mac",
    "grandstream": "mac",
    "unifi_protect": "mac",
    "freepbx": "mac",
    "proxmox": "node_name",
    "truenas": "ignored",
    "opnsense": "ignored",
    "pfsense": "ignored",
    "mikrotik": "ignored",
    "openwrt": "ignored",
    "hikvision": "ignored",
    "onvif": "ignored",
}


def adapter_device_id(device: Any, controller_type: str | None) -> str | None:
    """The identifier ``device``'s own adapter expects in per-device reads.

    ``get_device_status`` / ``get_device_config`` / ``get_device_metrics`` take a
    ``device_id`` whose meaning belongs to the adapter: a MAC for Omada, UniFi
    and Grandstream (Omada also matches the serial), a node NAME for Proxmox
    (``/nodes/{node}/status``), and nothing at all for the single-appliance
    adapters, which ignore it. ``tasks/sync.py`` passed ``device.mac_address``
    for every device, so each status cycle asked Proxmox for
    ``/nodes/None/status`` (HTTP 500): a hypervisor node's Device row, written
    by the hypervisor module, has no MAC. ``external_id`` is never the answer
    either: device_sync stamps it ``"<prefix>:<source row id>"``, which no
    adapter understands.

    Returns None when the device carries nothing its adapter could resolve, so
    the caller can skip it instead of sending a request for "None".
    """
    kind = DEVICE_ID_KIND.get(str(controller_type or "").lower(), "mac")
    if kind == "node_name":
        # The node's own name, as the module import last had it: the device's name is
        # the operator's to change (B28), and Proxmox knows the node only by its own.
        source_name = (getattr(device, "discovery_data", None) or {}).get("source_name")
        return source_name or getattr(device, "name", None) or None
    ident = getattr(device, "mac_address", None) or getattr(device, "serial_number", None)
    if ident:
        return str(ident)
    return "" if kind == "ignored" else None


def device_id_for(adapter: Any, device: Any) -> str:
    """:func:`adapter_device_id` for the adapter at hand, whose manifest says what it is;
    "" when the device has nothing to be known by, which no controller lists."""
    kind = getattr(getattr(adapter, "manifest", None), "id", None)
    return adapter_device_id(device, kind) or ""


def _decrypt_secret(value: str | None) -> str:
    """Plaintext for a stored controller secret, tolerating already-plain values."""
    if not value:
        return ""
    from app.core.crypto import decrypt_credential, is_encrypted

    if not is_encrypted(value):
        return value
    try:
        return decrypt_credential(value)
    except ValueError:
        raise ValueError("Stored controller credential could not be decrypted") from None


def get_available_adapter_types() -> list[str]:
    """Get list of available adapter types."""
    return [
        "omada",
        "tplink_omada",
        "hikvision",
        "opnsense",
        "pfsense",
        "mikrotik",
        "proxmox",
        "unifi",
        "ubiquiti",
    ]
