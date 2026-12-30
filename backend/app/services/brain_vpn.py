# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — Brain VPN Service
================================

Connects FreeSDN to a site's brain (OPNsense, pfSense, MikroTik, OpenWrt)
via the brain's built-in VPN server. The brain already knows all site subnets
and already has VPN capabilities — this service leverages that.

Supported flows:
  1. Discover VPN servers running on a brain controller
  2. Import VPN config from a brain into SiteVPNConfiguration
  3. Sync subnets from brain's routing table → Site.subnets
  4. Import arbitrary OpenVPN .ovpn config (manual flow)
"""

import contextlib
import ipaddress
import logging
import re
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters import get_adapter
from app.core.crypto import decrypt_credential, encrypt_credential, is_encrypted
from app.models.core import Controller, Site
from app.models.vpn import SiteVPNConfiguration, VPNSource, VPNStatus, VPNType
from app.schemas.vpn import _assert_openvpn_config_safe
from app.services.device_writes import adapter_has
from app.services.vpn_preflight import forget_old_test

logger = logging.getLogger(__name__)

# Controller types that can act as brain VPN gateways
BRAIN_CAPABLE_TYPES = {"opnsense", "pfsense", "mikrotik", "openwrt"}

# Maximum subnets per site (prevents unbounded JSONB growth)
MAX_SITE_SUBNETS = 500

# Allowlist for fields that can be set during brain import (prevents mass-assignment).
# Never ``health_check_ip``: an import knows only the server's own address, which answers
# whether the tunnel is up or not, and a user's address inside the tunnel is not replaced.
_BRAIN_IMPORT_FIELDS = {
    "openvpn_protocol",
    "openvpn_mode",
    "vpn_endpoint",
    "vpn_port",
    "remote_subnets",
    "wireguard_interface",
    "wireguard_endpoint",
    "wireguard_peer_public_key",
}

# Regex for VPN server ID from brain adapter — alphanumeric + hyphens/underscores
_VPN_SERVER_ID_RE = re.compile(r"^[\w\-]{1,128}$")


def _wg_server_id(row: dict[str, Any]) -> str:
    """One WireGuard server's id in every brain's gateway view (``get_wireguard_servers``):
    OPNsense's uuid, the tunnel device on pfSense (``tun_wg0``), the interface or UCI
    section name on MikroTik and OpenWrt."""
    return str(row.get("uuid") or row.get("device") or row.get("name") or "")


def _transport(proto: str) -> str:
    """``tcp`` or ``udp`` of an OpenVPN ``proto``: the column holds 10 characters, and
    ``tcp4-client`` has 11."""
    return "tcp" if proto.lower().startswith("tcp") else "udp"


def _wg_public_key(row: dict[str, Any]) -> str:
    """The server's public key; "" when the brain does not give one (a masked ``***``)."""
    key = str(row.get("public_key") or row.get("pubkey") or "").strip()
    return "" if not key.strip("*") else key


def _wg_port(row: dict[str, Any]) -> int | None:
    try:
        port = int(str(row.get("listen_port") or row.get("port") or "").strip())
    except ValueError:
        return None
    return port if 0 < port < 65536 else None


# A Linux interface name: wg-quick brings the import up under it (vpn_reconnect).
_LOCAL_WG_NAME_RE = re.compile(r"^[a-zA-Z0-9][\w\-]{0,14}$")


def _local_wg_name(row: dict[str, Any]) -> str:
    """The name FreeSDN's own WireGuard client gives the imported tunnel: the brain's
    name for it when that is a usable interface name (pfSense's is free text: then its
    tunnel device), else ``wg0``."""
    for value in (row.get("name"), row.get("device")):
        if isinstance(value, str) and _LOCAL_WG_NAME_RE.match(value):
            return value
    return "wg0"


def _decrypt(val: str | None) -> str:
    if not val:
        return ""
    return decrypt_credential(val) if is_encrypted(val) else val


def _request_can_access_site(site_id: UUID | None) -> bool:
    """Whether the request caller may access ``site_id``.

    Reads the request-scoped current user (published by the auth dependency) and
    returns ``True`` (allow) for super_admin / org_admin / grant-less users, in
    background context (no request user), or for a ``None`` site. Used by
    ``get_brain_controller`` to gate the brain VPN flows at a single chokepoint.
    """
    from app.core.site_access import can_reach_site, current_user_var

    user = current_user_var.get()
    if user is None or site_id is None:
        return True
    # Held to what the request needs: a grant that only reads provisions nothing (S3).
    return can_reach_site(user, site_id)


async def _get_adapter_for_controller(ctrl: Controller) -> Any:
    """Create and connect an adapter for the given controller."""
    cloud_kwargs: dict[str, Any] = {}
    if ctrl.connection_mode == "cloud":
        cloud_kwargs = {
            "client_id": ctrl.client_id or "",
            "client_secret": _decrypt(ctrl.client_secret),
            "omada_id": ctrl.omada_id or "",
            "cloud_region": ctrl.cloud_region or "us",
        }
    return await get_adapter(
        adapter_type=ctrl.controller_type,
        host=ctrl.host,
        username=ctrl.username or "",
        password=_decrypt(ctrl.password),
        port=ctrl.port,
        use_ssl=ctrl.use_ssl,
        verify_ssl=ctrl.verify_ssl,
        mode=ctrl.connection_mode or "local",
        **cloud_kwargs,
    )


async def _close_quietly(adapter: Any) -> None:
    """Close the connection to the brain. The three flows below asked the adapter for
    ``close``, which no adapter has, so every discovery, import and subnet sync left its
    connection open (E717). A close that fails is logged by its type only and never takes
    the place of what the brain answered."""
    try:
        await adapter.disconnect()
    except Exception as exc:
        logger.warning("Closing the brain's connection failed (%s)", type(exc).__name__)


# Interface kinds (OpenWrt ``proto``, RouterOS ``type``, OPNsense ``link_type``) and
# device names that are tunnels or provider links: their networks lead to other sites
# or to the provider, not to this site's LAN.
_TUNNEL_KINDS = frozenset(
    {
        "wireguard",
        "wg",
        "openvpn",
        "ovpn-in",
        "ovpn-out",
        "ppp",
        "pppoe",
        "pppoe-in",
        "pppoe-out",
        "l2tp",
        "l2tp-in",
        "l2tp-out",
        "pptp",
        "pptp-in",
        "pptp-out",
        "sstp-in",
        "sstp-out",
        "gre",
        "gre-tunnel",
        "ipip",
        "ipip-tunnel",
        "eoip-tunnel",
        "6to4-tunnel",
        "vti",
        "6in4",
        "gif",
    }
)
_TUNNEL_DEVICE = re.compile(r"^(tun_wg|wg|tun|ovpns|ovpnc|ipsec|gre|gif|ppp|l2tp|pptp)\d")


def _as_rows(value: Any) -> list[dict[str, Any]]:
    return [r for r in value if isinstance(r, dict)] if isinstance(value, list) else []


def _row_network(row: dict[str, Any]) -> Any:
    """The IPv4 network a brain's interface row (or RouterOS address row) is on.

    OpenWrt and OPNsense give ``ipv4_address`` and a prefix length in ``ipv4_subnet``,
    pfSense ``ipaddr`` and ``subnet`` (a length or a dotted mask), RouterOS ``address``
    as a CIDR."""
    for addr_key, length_key in (("ipv4_address", "ipv4_subnet"), ("ipaddr", "subnet")):
        addr, length = row.get(addr_key), row.get(length_key)
        if isinstance(addr, str) and addr:
            text = addr if "/" in addr else f"{addr}/{length}"
            with contextlib.suppress(ValueError, TypeError):
                return ipaddress.ip_interface(text).network
    addr = row.get("address")
    if isinstance(addr, str) and "/" in addr:
        with contextlib.suppress(ValueError):
            return ipaddress.ip_interface(addr).network
    return None


def _is_disabled(row: dict[str, Any]) -> bool:
    return (
        row.get("enabled") is False
        or row.get("enable") is False
        or str(row.get("disabled", "")).lower() in ("true", "yes")
    )


def _is_uplink(row: dict[str, Any]) -> bool:
    """A row that carries the brain's way out: a gateway on it (OpenWrt's default
    route, OPNsense's and pfSense's interface gateway), OPNsense's WAN flag, or a
    RouterOS address a DHCP client got (``dynamic``)."""
    gateway = row.get("ipv4_gateway") or row.get("gateway")
    return (
        (isinstance(gateway, str) and bool(gateway.strip()))
        or row.get("is_wan") is True
        or str(row.get("dynamic", "")).lower() == "true"
    )


def _default_gateways(routes: Any) -> set[Any]:
    """The next hops of a brain's default routes (RouterOS ``/ip/route``)."""
    hops: set[Any] = set()
    for route in _as_rows(routes):
        dst = str(
            route.get("dst-address") or route.get("network") or route.get("destination") or ""
        )
        if dst not in ("0.0.0.0/0", "default"):
            continue
        for hop in str(route.get("gateway") or "").replace(",", " ").split():
            with contextlib.suppress(ValueError):
                hops.add(ipaddress.ip_address(hop.split("%", 1)[0]))
    return hops


def brain_site_networks(interfaces: Any, routes: Any = None) -> tuple[list[str], bool]:
    """The site networks on a brain's interfaces, and whether its uplink was found.

    ``Site.subnets`` is a trust boundary (VoIP provisioning hands configs to any address
    in it, and a site-to-site tunnel routes it), so the uplink's network, tunnels,
    loopback and anything :func:`is_safe_site_cidr` refuses stay out."""
    from app.schemas.core import is_safe_site_cidr

    if isinstance(interfaces, dict) and isinstance(interfaces.get("addresses"), list):
        # RouterOS: addresses carry the networks, interfaces their kinds.
        rows = _as_rows(interfaces["addresses"])
        kinds = {
            str(i.get("name")): str(i.get("type") or "").lower()
            for i in _as_rows(interfaces.get("interfaces"))
        }
    else:
        rows = _as_rows(
            interfaces.get("interfaces") if isinstance(interfaces, dict) else interfaces
        )
        kinds = {}
    hops = _default_gateways(routes)
    networks: set[Any] = set()
    uplinks: set[Any] = set()
    for row in rows:
        network = _row_network(row)
        if network is None or _is_disabled(row):
            continue
        kind = str(
            row.get("proto")
            or row.get("type")
            or row.get("link_type")
            or kinds.get(str(row.get("interface")))
            or ""
        ).lower()
        device = str(row.get("device") or row.get("if") or row.get("interface") or "").lower()
        if _is_uplink(row) or any(hop in network for hop in hops):
            uplinks.add(network)
        elif kind not in _TUNNEL_KINDS and not _TUNNEL_DEVICE.match(device):
            networks.add(network)
    found = [
        str(n)
        for n in sorted(networks - uplinks, key=lambda n: (n.version, n))
        if not (n.is_loopback or n.is_link_local or n.prefixlen == n.max_prefixlen)
        and is_safe_site_cidr(n)
    ]
    return found, bool(uplinks)


class BrainNotFoundError(ValueError):
    """There is no such controller, or it is not the caller's to see: a 404 (E1711)."""


class BrainVPNService:
    """
    Service for discovering and importing VPN configs from brain controllers.
    """

    def __init__(self, session: AsyncSession):
        self.session = session

    # ── Controller helpers ──────────────────────────────────────

    async def get_controller(self, controller_id: UUID, org_id: UUID) -> Controller:
        """Fetch a controller with org-scoping and the caller's site grant."""
        ctrl = (
            await self.session.execute(
                select(Controller)
                .join(Site, Controller.site_id == Site.id)
                .where(
                    Controller.id == controller_id,
                    Controller.deleted_at.is_(None),
                    Site.organization_id == org_id,
                    Site.deleted_at.is_(None),
                )
            )
        ).scalar_one_or_none()

        if not ctrl:
            raise BrainNotFoundError("Controller not found")

        # Site-grant chokepoint: a brain controller
        # belongs to exactly one site, so enforce the request caller's per-user
        # site grant here — the single resolver shared by discover_vpn_servers,
        # import_from_brain and sync_subnets_from_brain. This arms the gate for
        # the discover/sync endpoints (which never thread current_user) without
        # editing them. Reads the request-scoped contextvar; no-op for
        # super_admin / org_admin / grant-less callers and in background context.
        # Raise the SAME "Controller not found" error used for a missing /
        # unowned controller (→ identical 404 at the endpoint) so a site-limited
        # caller gets no existence oracle for a sibling-site controller.
        if not _request_can_access_site(ctrl.site_id):
            raise BrainNotFoundError("Controller not found")
        return ctrl

    async def get_brain_controller(
        self,
        controller_id: UUID,
        org_id: UUID,
    ) -> Controller:
        """Fetch a brain-capable controller with org-scoping."""
        ctrl = await self.get_controller(controller_id, org_id)
        if ctrl.controller_type not in BRAIN_CAPABLE_TYPES:
            raise ValueError("Controller does not support VPN gateway capability")
        return ctrl

    # ── VPN Discovery ───────────────────────────────────────────

    async def discover_vpn_servers(
        self,
        controller_id: UUID,
        org_id: UUID,
    ) -> dict[str, Any]:
        """
        Query a brain controller for its available VPN servers.

        Returns a normalized dict with keys:
          openvpn: list of OpenVPN server instances
          wireguard: list of WireGuard server interfaces
          ipsec: list of IPsec tunnels
        """
        ctrl = await self.get_brain_controller(controller_id, org_id)
        adapter = await _get_adapter_for_controller(ctrl)

        try:
            result = await adapter.get_vpn_status()
            if not result.success:
                raise ValueError(f"Failed to query VPN: {result.message}")

            data = result.data or {}
            servers: dict[str, Any] = {
                "controller_id": str(ctrl.id),
                "controller_name": ctrl.name,
                "controller_type": ctrl.controller_type,
                "site_id": str(ctrl.site_id),
                "openvpn": [],
                "wireguard": [],
                "ipsec": [],
            }

            # Normalize OpenVPN instances (filter to servers). Listed only where the
            # import can fetch one (OPNsense's get_openvpn_instance): a pfSense server
            # was listed and its import failed on a missing method.
            ovpn_data = (
                data.get("openvpn", {}) if adapter_has(adapter, "get_openvpn_instance") else []
            )
            instances = ovpn_data if isinstance(ovpn_data, list) else ovpn_data.get("instances", [])
            for inst in instances if isinstance(instances, list) else []:
                if isinstance(inst, dict):
                    role = inst.get("role", inst.get("mode", ""))
                    # Include servers (and dual-mode/any, but not pure clients)
                    if role in ("server", "", "p2p") or "server" in str(role).lower():
                        servers["openvpn"].append(
                            {
                                "id": inst.get("uuid", inst.get("id", "")),
                                "description": inst.get(
                                    "description", inst.get("name", "OpenVPN Server")
                                ),
                                "protocol": inst.get("proto", inst.get("protocol", "udp")),
                                "port": inst.get("port", inst.get("local_port", "1194")),
                                "mode": role or "server",
                                "status": inst.get("status_text", inst.get("status", "unknown")),
                                "dev_type": inst.get("dev_type", "tun"),
                            }
                        )

            # WireGuard servers from the gateway page's view, which every brain has
            # (OPNsense, pfSense, MikroTik, OpenWrt). The VPN status's WireGuard
            # section is OPNsense's shape only: the other three listed none.
            servers["wireguard"] = await self._discover_wireguard(adapter)

            # Normalize IPsec tunnels
            ipsec_data = data.get("ipsec", {})
            # Various formats: list of tunnels, or dict with phase1/sad/spd
            ipsec_tunnels = (
                ipsec_data
                if isinstance(ipsec_data, list)
                else ipsec_data.get("phase1", ipsec_data.get("sad", []))
            )
            for tun in ipsec_tunnels if isinstance(ipsec_tunnels, list) else []:
                if isinstance(tun, dict):
                    servers["ipsec"].append(
                        {
                            "id": tun.get("uuid", tun.get("id", "")),
                            "description": tun.get("description", tun.get("descr", "IPsec Tunnel")),
                            "remote_gateway": tun.get(
                                "remote_gateway", tun.get("remote-addrs", "")
                            ),
                            "status": tun.get("status_text", tun.get("status", "unknown")),
                        }
                    )

            return servers
        finally:
            await _close_quietly(adapter)

    async def _discover_wireguard(self, adapter: Any) -> list[dict[str, Any]]:
        result = await adapter.get_wireguard_servers()
        if not result.success:
            logger.warning("Brain WireGuard servers unavailable: %s", result.error)
            return []
        data = result.data if isinstance(result.data, dict) else {}
        found = []
        for srv in data.get("servers", []) if isinstance(data.get("servers"), list) else []:
            server_id = _wg_server_id(srv) if isinstance(srv, dict) else ""
            if not _VPN_SERVER_ID_RE.match(server_id):
                continue
            found.append(
                {
                    "id": server_id,
                    "name": srv.get("name") or server_id,
                    "listen_port": _wg_port(srv),
                    "public_key": _wg_public_key(srv),
                    "peers": srv.get("peers", []),
                    "address": ", ".join(self._extract_wg_allowed_ips(srv)),
                }
            )
        return found

    # ── VPN Import ──────────────────────────────────────────────

    async def import_from_brain(
        self,
        controller_id: UUID,
        org_id: UUID,
        vpn_type: str,
        vpn_server_id: str,
        site_id: UUID | None = None,
    ) -> SiteVPNConfiguration:
        """
        Import a VPN config from a brain controller into SiteVPNConfiguration.

        Args:
            controller_id: The brain controller UUID
            org_id: Caller's organization ID
            vpn_type: 'openvpn', 'wireguard', or 'ipsec'
            vpn_server_id: ID of the VPN server on the brain
            site_id: Override site (defaults to controller's site)
        """
        ctrl = await self.get_brain_controller(controller_id, org_id)
        target_site_id = site_id or ctrl.site_id

        # Validate vpn_server_id format (prevent path traversal on adapter API)
        if not _VPN_SERVER_ID_RE.match(vpn_server_id):
            raise ValueError("Invalid VPN server ID format")

        await self._site(target_site_id, org_id)
        adapter = await _get_adapter_for_controller(ctrl)
        try:
            config_data = await self._fetch_vpn_server_config(
                adapter, vpn_type, vpn_server_id, ctrl
            )
        finally:
            await _close_quietly(adapter)
        site = await self._site(target_site_id, org_id, hold=True)

        # The parent site lock also serializes first imports, when no profile
        # exists to lock. A different provider/server must not replace this one.
        vpn_config = await self._import_profile(
            target_site_id,
            org_id,
            SiteVPNConfiguration.vpn_type == vpn_type,
            SiteVPNConfiguration.vpn_source == VPNSource.BRAIN_IMPORT,
            SiteVPNConfiguration.controller_id == controller_id,
            SiteVPNConfiguration.brain_vpn_server_id == vpn_server_id,
        )

        if not vpn_config:
            # organization_id is required by every org-scoped read of this
            # table (endpoints/vpn.py, vpn_cert_lifecycle.py); a row created
            # without it is invisible to all of them.
            vpn_config = SiteVPNConfiguration(
                site_id=target_site_id,
                organization_id=site.organization_id,
                vpn_type=vpn_type,
                enabled=True,
                vpn_source=VPNSource.BRAIN_IMPORT,
                controller_id=controller_id,
                brain_vpn_server_id=vpn_server_id,
                status=VPNStatus.DISCONNECTED,
                last_config_sync=datetime.now(UTC),
            )
            self.session.add(vpn_config)
        else:
            vpn_config.vpn_type = vpn_type
            vpn_config.vpn_source = VPNSource.BRAIN_IMPORT
            vpn_config.controller_id = controller_id
            vpn_config.brain_vpn_server_id = vpn_server_id
            vpn_config.last_config_sync = datetime.now(UTC)

        # Apply provider-specific fields (allowlist prevents mass-assignment)
        for key, value in config_data.items():
            if key in _BRAIN_IMPORT_FIELDS:
                setattr(vpn_config, key, value)
        forget_old_test(vpn_config)

        await self.session.flush()
        await self.session.refresh(vpn_config)
        return vpn_config

    async def _site(self, site_id: UUID, org_id: UUID, *, hold: bool = False) -> Site:
        """The site, if it is this organization's and not deleted. ``hold`` it, as it is now,
        for what is written: only after the brain has answered, as who changes the site
        meanwhile waits for that. No stronger than two imports need: rows can still be added
        to it."""
        found = select(Site).where(
            Site.id == site_id, Site.organization_id == org_id, Site.deleted_at.is_(None)
        )
        if hold:
            found = found.with_for_update(key_share=True).execution_options(populate_existing=True)
        site = (await self.session.execute(found)).scalar_one_or_none()
        if not site:
            raise ValueError("Site not found")
        return site

    async def _import_profile(
        self,
        site_id: UUID,
        org_id: UUID,
        *conditions: Any,
    ) -> SiteVPNConfiguration | None:
        """Refuse ambiguous legacy duplicates instead of selecting a secret to overwrite."""
        result = await self.session.execute(
            select(SiteVPNConfiguration)
            .where(
                SiteVPNConfiguration.site_id == site_id,
                SiteVPNConfiguration.organization_id == org_id,
                *conditions,
            )
            .order_by(SiteVPNConfiguration.id)
            .limit(2)
            .with_for_update()
        )
        rows = result.scalars().all()
        if len(rows) > 1:
            raise ValueError(
                "Multiple matching VPN profiles; select a profile or resolve the duplicate import"
            )
        return rows[0] if rows else None

    async def _fetch_vpn_server_config(
        self,
        adapter: Any,
        vpn_type: str,
        server_id: str,
        ctrl: Controller,
    ) -> dict[str, Any]:
        """Fetch config for a specific VPN server from the brain adapter."""
        if vpn_type == VPNType.OPENVPN:
            if not adapter_has(adapter, "get_openvpn_instance"):
                raise ValueError(
                    f"OpenVPN import from a {ctrl.controller_type} brain is not supported yet"
                )
            result = await adapter.get_openvpn_instance(server_id)
            if not result.success:
                raise ValueError(
                    f"Failed to fetch OpenVPN instance: {result.error or result.message}"
                )
            inst = result.data if isinstance(result.data, dict) else {}
            if str(inst.get("role") or "").lower() == "client":
                # A client instance on the brain has nothing for a site to connect to.
                raise ValueError(
                    "That OpenVPN instance is a client on the brain, not a server; "
                    "choose a server instance"
                )
            return {
                "openvpn_protocol": inst.get("proto", inst.get("protocol", "udp")),
                "openvpn_mode": "client",
                "vpn_endpoint": ctrl.host,
                "vpn_port": int(str(inst.get("port") or inst.get("local_port") or 1194)),
                "remote_subnets": self._extract_subnets(inst),
            }

        elif vpn_type == VPNType.WIREGUARD:
            # The server's row in the gateway page's view, on every brain. This read
            # OPNsense's getServer before, whose answer nests under "server" (checked
            # on 26.7): the import stored wg0, port 51820 and no public key whatever
            # the server was, and the other brains have no such read.
            result = await adapter.get_wireguard_servers()
            if not result.success:
                raise ValueError(f"Failed to read the brain's WireGuard servers: {result.error}")
            data = result.data if isinstance(result.data, dict) else {}
            listed = data.get("servers")
            rows: list[Any] = listed if isinstance(listed, list) else []
            srv = next(
                (r for r in rows if isinstance(r, dict) and _wg_server_id(r) == server_id),
                None,
            )
            if srv is None:
                raise ValueError("WireGuard server not found on the brain")
            public_key, port = _wg_public_key(srv), _wg_port(srv)
            if not public_key or port is None:
                raise ValueError(
                    "The brain does not give this WireGuard server's public key or listen "
                    "port, so FreeSDN cannot connect to it"
                )
            return {
                "wireguard_interface": _local_wg_name(srv),
                "wireguard_endpoint": f"{ctrl.host}:{port}",
                "wireguard_peer_public_key": public_key,
                "vpn_endpoint": ctrl.host,
                "vpn_port": port,
                "remote_subnets": self._extract_wg_allowed_ips(srv),
            }

        elif vpn_type == VPNType.IPSEC:
            # IPsec import is informational — actual config is complex
            return {
                "vpn_endpoint": ctrl.host,
            }

        else:
            raise ValueError(f"Unsupported VPN type for brain import: {vpn_type}")

    @staticmethod
    def _extract_subnets(ovpn_inst: dict[str, Any]) -> list[str]:
        """Extract remote subnets from an OpenVPN instance config."""
        subnets: list[str] = []
        # OPNsense: the networks a server pushes to its clients. 26.x instances call
        # the field push_route ("Local Network" in the GUI); local_network is the
        # older servers' name for it.
        for field in ("push_route", "local_network", "server_push", "push_routes"):
            val = ovpn_inst.get(field, "")
            if isinstance(val, str) and val:
                for part in val.replace(",", " ").split():
                    part = part.strip()
                    if part:
                        try:
                            ipaddress.ip_network(part, strict=False)
                            subnets.append(part)
                        except ValueError:
                            pass
            elif isinstance(val, list):
                for item in val:
                    try:
                        ipaddress.ip_network(str(item).strip(), strict=False)
                        subnets.append(str(item).strip())
                    except ValueError:
                        pass
        return subnets

    @staticmethod
    def _extract_wg_allowed_ips(wg_server: dict[str, Any]) -> list[str]:
        """The tunnel networks of a WireGuard server, from its tunnel address / allowed
        IPs (a comma-separated string, or OpenWrt's ``addresses`` list).

        A server's tunnel address is its own address with the prefix
        (``198.18.44.1/24``); the site's remote subnet is the network
        (``198.18.44.0/24``): it was stored in host form (lab, 2026-12-10). The
        brain's LANs are left out on purpose: where FreeSDN sits on that LAN, routing it
        into the tunnel would cut FreeSDN's own path to it; the admin adds them."""
        subnets: list[str] = []
        for field in ("tunnel_address", "tunneladdress", "addresses", "address", "allowed_ips"):
            val = wg_server.get(field, "")
            if isinstance(val, list):
                val = ",".join(str(v) for v in val)
            if isinstance(val, str) and val:
                for part in val.replace(",", " ").split():
                    try:
                        network = str(ipaddress.ip_network(part.strip(), strict=False))
                    except ValueError:
                        continue
                    if network not in subnets:
                        subnets.append(network)
        return subnets

    # ── Subnet Sync ─────────────────────────────────────────────

    async def sync_subnets_from_brain(
        self,
        controller_id: UUID,
        org_id: UUID,
        current_user: Any = None,
    ) -> dict[str, Any]:
        """
                Pull interface subnets from brain's routing table → merge into Site.subnets.

                This is more reliable than agent-based discovery because the brain IS the router
                and knows every subnet it routes to.

                ``current_user`` (optional) is used to enforce the per-user site grant
        : a site-limited caller must not mutate ``Site.subnets``
                for a sibling site they lack a grant for.
        """
        ctrl = await self.get_brain_controller(controller_id, org_id)

        # site-grant gate before any mutation of the site's
        # subnet list. No-op for super_admin / org_admin / grant-less callers.
        if current_user is not None:
            from app.core.site_access import assert_can_access_site

            assert_can_access_site(current_user, ctrl.site_id, detail="Controller not found")

        await self._site(ctrl.site_id, org_id)
        adapter = await _get_adapter_for_controller(ctrl)
        try:
            discovered = await self._discover_subnets_from_adapter(adapter, ctrl.controller_type)
        finally:
            await _close_quietly(adapter)

        # Merge into site.subnets as they are now
        site = await self._site(ctrl.site_id, org_id, hold=True)
        existing_cidrs = {s.get("cidr") for s in (site.subnets or []) if isinstance(s, dict)}
        merged = list(site.subnets or [])
        added = 0
        for cidr in discovered:
            if cidr not in existing_cidrs:
                merged.append(
                    {
                        "cidr": cidr,
                        "name": f"Brain ({ctrl.name})",
                        "vlan_id": None,
                        "description": f"Discovered on the {ctrl.controller_type} brain's interfaces",
                    }
                )
                existing_cidrs.add(cidr)
                added += 1

        if len(merged) > MAX_SITE_SUBNETS:
            raise ValueError(f"Too many subnets ({len(merged)}); maximum is {MAX_SITE_SUBNETS}")

        if added > 0:
            site.subnets = merged
            await self.session.flush()

        return {
            "discovered": discovered,
            "added": added,
            "total": len(merged),
            "controller": ctrl.name,
        }

    async def _discover_subnets_from_adapter(
        self,
        adapter: Any,
        controller_type: str,
    ) -> list[str]:
        """The brain's site networks, from its interfaces (see ``brain_site_networks``).

        This parsed fields no brain gives (a CIDR in ``address`` or ``subnet`` on a list
        or dict of interfaces) and found nothing on any of the four (the lab OpenWrt,
        2026-12-10); it also took every network, the uplink's included, and the VPN
        status's peer networks, which are other sites'. A brain whose uplink cannot be
        told apart is refused, so the provider's network never lands in the site."""
        if not adapter_has(adapter, "get_interfaces"):
            raise ValueError(f"A {controller_type} brain does not list its interfaces")
        result = await adapter.get_interfaces()
        if not result.success:
            raise ValueError(f"Failed to read the brain's interfaces: {result.error}")
        routes: Any = None
        routes_read = False
        if adapter_has(adapter, "get_static_routes"):
            try:
                got = await adapter.get_static_routes()
            except Exception as exc:
                logger.warning("Brain routes unavailable for the subnet sync: %s", exc)
            else:
                routes_read = bool(got.success)
                routes = got.data if got.success else None
        found, uplink_known = brain_site_networks(result.data, routes)
        if found and not uplink_known and not routes_read:
            raise ValueError(
                "FreeSDN cannot tell which of the brain's networks is its uplink (its "
                "routes could not be read), so it added none. Nothing was changed"
            )
        return found

    # ── OpenVPN Config Import ───────────────────────────────────

    @staticmethod
    def validate_openvpn_config(content: str) -> dict[str, Any]:
        """
        Parse and validate an OpenVPN .ovpn config file content.

        Returns extracted metadata (protocol, port, remote, etc.).
        Raises ValueError if the config is invalid or dangerous.
        """
        if not content or not content.strip():
            raise ValueError("Empty OpenVPN config")

        # Safety: reject excessively large configs (100KB max — generous for .ovpn with embedded certs)
        if len(content) > 102400:
            raise ValueError("OpenVPN config too large (max 100KB)")

        lines = content.strip().splitlines()
        meta: dict[str, Any] = {
            "protocol": "udp",
            "port": 1194,
            "remote": None,
            "dev_type": "tun",
            "has_ca": False,
            "has_cert": False,
            "has_key": False,
            "has_tls_auth": False,
        }

        # Safety first, through the single allowlist shared with the connection
        # schema and the materializer, so the ingest paths cannot drift. The loop
        # below only extracts metadata from a config that already passed it.
        try:
            _assert_openvpn_config_safe(content)
        except ValueError as exc:
            raise ValueError(f"OpenVPN config refused: {exc}") from exc

        in_inline = False
        for line in lines:
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith(";"):
                continue

            # Track inline blocks (<ca>, <cert>, <key>, <tls-auth>)
            if stripped.startswith("<"):
                tag = stripped.strip("<>/ ")
                if stripped.startswith("</"):
                    in_inline = False
                else:
                    in_inline = True
                    if tag == "ca":
                        meta["has_ca"] = True
                    elif tag == "cert":
                        meta["has_cert"] = True
                    elif tag in ("key", "secret"):
                        meta["has_key"] = True
                    elif tag == "tls-auth":
                        meta["has_tls_auth"] = True
                continue

            if in_inline:
                continue

            parts = stripped.split(None, 1)
            directive = parts[0].removeprefix("--")

            if directive == "remote" and len(parts) > 1:
                remote_parts = parts[1].split()
                meta["remote"] = remote_parts[0]
                if len(remote_parts) > 1:
                    with contextlib.suppress(ValueError):
                        meta["port"] = int(remote_parts[1])
                if len(remote_parts) > 2:
                    meta["protocol"] = remote_parts[2]

            elif directive == "proto" and len(parts) > 1:
                meta["protocol"] = parts[1].strip().lower()

            elif directive == "port" and len(parts) > 1:
                with contextlib.suppress(ValueError):
                    meta["port"] = int(parts[1].strip())

            elif directive == "dev" and len(parts) > 1:
                meta["dev_type"] = parts[1].strip()

        return meta

    async def import_openvpn_config(
        self,
        site_id: UUID,
        org_id: UUID,
        config_content: str,
        *,
        config_id: UUID | None = None,
    ) -> SiteVPNConfiguration:
        """
        Import an OpenVPN .ovpn config for a site.
        Validates the config, stores it, and creates/updates SiteVPNConfiguration.
        """
        # Validate
        meta = self.validate_openvpn_config(config_content)

        # Verify site access
        site = (
            await self.session.execute(
                select(Site)
                .where(
                    Site.id == site_id,
                    Site.organization_id == org_id,
                    Site.deleted_at.is_(None),
                )
                .with_for_update(key_share=True)
            )
        ).scalar_one_or_none()
        if not site:
            raise ValueError("Site not found")

        conditions = [
            SiteVPNConfiguration.vpn_type == VPNType.OPENVPN,
            SiteVPNConfiguration.vpn_source == VPNSource.MANUAL,
        ]
        if config_id is not None:
            conditions.append(SiteVPNConfiguration.id == config_id)
        vpn_config = await self._import_profile(site_id, org_id, *conditions)
        if config_id is not None and vpn_config is None:
            raise ValueError("VPN profile not found")

        if not vpn_config:
            # See the note on the sibling construction above: without
            # organization_id this row is invisible to every org-scoped read.
            vpn_config = SiteVPNConfiguration(
                site_id=site_id,
                organization_id=site.organization_id,
                vpn_type=VPNType.OPENVPN,
                enabled=True,
                vpn_source=VPNSource.MANUAL,
                # Encrypted at rest, like every other write of this column.
                #
                # ``POST /vpn/connections`` stores it as
                # ``encrypt_credential(data.openvpn_config_content)``; this
                # site-import path stored the raw text. An .ovpn file is not
                # config, it is a CREDENTIAL: it carries the CA cert, the client
                # cert and, inline, the client private key. So importing a
                # site's OpenVPN profile wrote a complete VPN identity into the
                # database in plaintext, on a column the backup module already
                # lists as per-field encrypted.
                #
                # It also split the two readers: adapter_overlay_vpn does
                # ``_safe_decrypt(rec.openvpn_config_content)``, which quietly
                # returned None for these rows, so "connect this site's OpenVPN
                # overlay" handed the manager no config at all.
                openvpn_config_content=encrypt_credential(config_content),
                openvpn_protocol=_transport(meta["protocol"]),
                openvpn_mode="client",
                vpn_endpoint=meta["remote"],
                vpn_port=meta["port"],
                status=VPNStatus.DISCONNECTED,
            )
            self.session.add(vpn_config)
        else:
            vpn_config.vpn_type = VPNType.OPENVPN
            vpn_config.openvpn_config_content = encrypt_credential(config_content)
            vpn_config.openvpn_protocol = _transport(meta["protocol"])
            vpn_config.openvpn_mode = "client"
            vpn_config.vpn_endpoint = meta["remote"]
            vpn_config.vpn_port = meta["port"]
            forget_old_test(vpn_config)

        await self.session.flush()
        await self.session.refresh(vpn_config)
        return vpn_config
