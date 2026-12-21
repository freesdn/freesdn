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

from typing import TYPE_CHECKING, Any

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


def build_adapter_for_controller(controller: Any) -> "BaseAdapter":
    """
    Build a configured adapter from a ``Controller`` ROW.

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
    cloud_kwargs: dict[str, Any] = {}
    if getattr(controller, "connection_mode", None) == "cloud":
        cloud_kwargs = {
            "client_id": getattr(controller, "client_id", "") or "",
            "client_secret": _decrypt_secret(getattr(controller, "client_secret", None)),
            "omada_id": getattr(controller, "omada_id", "") or "",
            "cloud_region": getattr(controller, "cloud_region", None) or "us",
        }

    # TrueNAS authenticates with an API KEY, and the stored secret IS that key.
    # /controllers/{id}/test already passes it as `api_key`; this path did not,
    # so the adapter fell back to username/password and TrueNAS refused it.
    # That split produced a controller page reading "Connection Successful"
    # next to "Controller operation failed" with Last Sync "Never" -- the test
    # endpoint and every sync path disagreeing because they built the adapter
    # differently. Keep the two in step.
    if controller.controller_type.lower() == "truenas":
        secret = _decrypt_secret(getattr(controller, "password", None))
        if secret:
            cloud_kwargs["api_key"] = secret

    # Match controller onboarding: API tokens take precedence over ticket login.
    if controller.controller_type.lower() == "proxmox":
        config = getattr(controller, "config", None) or {}
        token_id = config.get("token_id", "")
        if token_id:
            cloud_kwargs["token_id"] = token_id
            cloud_kwargs["token_secret"] = _decrypt_secret(config.get("token_secret"))
        cloud_kwargs["realm"] = config.get("realm", "pam")

    return get_adapter(
        controller_type=controller.controller_type,
        host=controller.host,
        username=getattr(controller, "username", "") or "",
        password=_decrypt_secret(getattr(controller, "password", None)),
        port=getattr(controller, "port", None),
        use_ssl=getattr(controller, "use_ssl", True),
        verify_ssl=getattr(controller, "verify_ssl", False),
        mode=getattr(controller, "connection_mode", None) or "local",
        **cloud_kwargs,
        **unifi_settings(controller),
    )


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
