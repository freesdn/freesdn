# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - VPN Key Exchange Service
=============================================

Automated WireGuard key exchange for site-to-site tunnels.

Handles zero-touch S2S WireGuard tunnel setup between two sites:
1. Generate WireGuard keypair for each side
2. Build WireGuard config for both gateways
3. Store configs in the tunnel's config_a / config_b JSONB fields
4. Optionally push configs to gateway devices via adapters (if available)
"""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.adapters.base import AdapterResult
from app.adapters.exceptions import AdapterError, leaves_outcome_unknown, outcome_unknown_cause
from app.core.changed_values import bad_host, refuse_bad_values
from app.core.crypto import decrypt_credential, encrypt_credential, is_encrypted
from app.core.url_host import url_host
from app.core.url_secrets import reply_text
from app.models.core import Site
from app.models.devices import Device
from app.models.vpn import SiteToSiteTunnel, VPNTunnelTemplate

logger = logging.getLogger(__name__)

#: A push whose outcome is unknown, when the error's own text is not shown.
_MAYBE_PUSHED = (
    "The gateway's answer was lost, so the config may have been pushed: check the "
    "device before trying again"
)


def _maybe_pushed(exc: BaseException) -> str:
    """What a push whose outcome is unknown answers: the adapter's own warning (a
    push partly made), the staging's reason, or the fixed text; never the text of an
    error under them, which can hold the gateway's address with a login."""
    if outcome_unknown_cause(exc) is exc:
        if isinstance(exc, AdapterError) and str(exc):
            return str(exc)
        if isinstance(exc, HTTPException) and exc.detail:
            return str(exc.detail)
    return _MAYBE_PUSHED


#: Why a side is not pushed to hardware the tunnel's other side may have a write on.
OTHER_SIDE_LEFT_HERE = (
    "The tunnel's other side was pushed to this gateway's hardware, or has a write "
    "there that is not settled (both carry the tunnel's name: this push would replace "
    "it); remove it there or settle that change in the change ledger first"
)


def _safe_decrypt(val: str | None) -> str:
    """Decrypt a credential value if encrypted, otherwise return as-is."""
    if not val:
        return ""
    return decrypt_credential(val) if is_encrypted(val) else val


class VPNKeyExchangeService:
    """
    Automates WireGuard keypair generation and config provisioning
    for site-to-site tunnels.
    """

    def __init__(self, db: AsyncSession) -> None:
        self.db = db

    # ─────────────────────────────────────────────────────────────
    # Public API
    # ─────────────────────────────────────────────────────────────

    async def generate_s2s_wireguard_config(
        self,
        tunnel_id: UUID,
        org_id: UUID,
        site_a_endpoint: str | None = None,
        site_b_endpoint: str | None = None,
        site_a_port: int = 51820,
        site_b_port: int = 51821,
        site_a_subnets: list[str] | None = None,
        site_b_subnets: list[str] | None = None,
        mtu: int | None = None,
    ) -> dict:
        """
        Generate WireGuard keypairs and configs for both sides of a S2S tunnel.

        Steps:
            1. Load SiteToSiteTunnel by id + org_id
            2. Generate keypair A (private_key_a, public_key_a)
            3. Generate keypair B (private_key_b, public_key_b)
            4. Build config_a dict with private_key, peer info, listen_port, etc.
            5. Build config_b dict (swapped keys)
            6. Encrypt private keys via encrypt_credential() before storing
            7. Update tunnel.config_a, tunnel.config_b, tunnel.status = 'provisioning'
            8. Return summary dict

        Returns:
            Summary dict with public keys, endpoints, and status.

        Raises:
            ValueError: If the tunnel is not found or not owned by the org.
        """
        # 1. Load tunnel, held until the caller's transaction ends (a teardown or a
        # push of the same tunnel waits for the new keys, and they for it).
        tunnel = await self._load_tunnel(tunnel_id, org_id, for_update=True)
        # Each is written on the other side's gateway, where a wrong one only fails to
        # connect (E1703).
        refuse_bad_values(
            {"site_a_endpoint": bad_host, "site_b_endpoint": bad_host},
            {"site_a_endpoint": site_a_endpoint, "site_b_endpoint": site_b_endpoint},
        )

        template_id = getattr(tunnel, "template_id", None)
        if template_id is not None:
            template = (
                await self.db.execute(
                    select(VPNTunnelTemplate).where(
                        VPNTunnelTemplate.id == template_id,
                        VPNTunnelTemplate.deleted_at.is_(None),
                    )
                )
            ).scalar_one_or_none()
            if template is not None and str(template.vpn_type).lower() != "wireguard":
                # The keys would replace its config, and the next push would make a
                # WireGuard tunnel of it.
                raise HTTPException(
                    422,
                    detail=(
                        f"This tunnel's template is {template.vpn_type}, and only a WireGuard "
                        "tunnel has keys to generate. Nothing was changed"
                    ),
                )
            if template is not None and mtu is None:
                mtu = template.mtu

        # The networks behind each side: the site's subnets unless given. A side
        # with none is refused before anything changes. It used to get 0.0.0.0/0,
        # which a gateway that routes a peer's allowed IPs (OPNsense) turns into a
        # default route into the tunnel.
        if site_a_subnets is None:
            site_a_subnets = await self._resolve_site_subnets(tunnel.site_a_id)
        if site_b_subnets is None:
            site_b_subnets = await self._resolve_site_subnets(tunnel.site_b_id)
        bare = [side for side, nets in (("A", site_a_subnets), ("B", site_b_subnets)) if not nets]
        if bare:
            raise HTTPException(
                422,
                detail=(
                    f"Site {' and site '.join(bare)} of the tunnel lists no subnets, so the "
                    "other side would not know which networks to send through it: add the "
                    "site's networks on its page, then generate the keys again. Nothing was "
                    "changed"
                ),
            )

        # 2–3. Generate keypairs for both sides
        private_key_a, public_key_a = await self._generate_keypair()
        private_key_b, public_key_b = await self._generate_keypair()

        # 4. Build config for side A
        config_a = self._build_wg_config(
            private_key=encrypt_credential(private_key_a),
            listen_port=site_a_port,
            peer_public_key=public_key_b,
            peer_endpoint=site_b_endpoint,
            peer_port=site_b_port,
            allowed_ips=site_b_subnets,
            mtu=mtu,
        )

        # 5. Build config for side B (swapped)
        config_b = self._build_wg_config(
            private_key=encrypt_credential(private_key_b),
            listen_port=site_b_port,
            peer_public_key=public_key_a,
            peer_endpoint=site_a_endpoint,
            peer_port=site_a_port,
            allowed_ips=site_a_subnets,
            mtu=mtu,
        )

        # 6–7. Store configs and update status. Where a side was pushed before stays
        # recorded: new keys do not take the old tunnel off that hardware.
        from app.services.vpn_orchestration import PUSHED_TO, pushed_identities

        for old, new in ((tunnel.config_a, config_a), (tunnel.config_b, config_b)):
            if pushed_identities(old):
                new[PUSHED_TO] = pushed_identities(old)
        tunnel.config_a = config_a
        tunnel.config_b = config_b
        tunnel.status = "provisioning"
        tunnel.error_message = None
        # The gateways still run the old keys. Without this, enable found the tunnel on
        # its gateways and pushed nothing, and the new keys stayed in FreeSDN.
        tunnel.provisioned_at = None

        await self.db.flush()

        logger.info(
            "Generated WireGuard config for tunnel %s (org %s): side_a_port=%d, side_b_port=%d",
            tunnel_id,
            org_id,
            site_a_port,
            site_b_port,
        )

        # 8. Return summary (never expose private keys)
        return {
            "tunnel_id": str(tunnel_id),
            "status": "provisioning",
            "site_a": {
                "public_key": public_key_a,
                "endpoint": site_a_endpoint,
                "listen_port": site_a_port,
                "allowed_ips": config_a["allowed_ips"],
            },
            "site_b": {
                "public_key": public_key_b,
                "endpoint": site_b_endpoint,
                "listen_port": site_b_port,
                "allowed_ips": config_b["allowed_ips"],
            },
            "mtu": mtu,
        }

    async def push_config_to_gateway(
        self,
        tunnel_id: UUID,
        org_id: UUID,
        side: str,
        *,
        confirmed: bool = False,
    ) -> dict:
        """
        Push WireGuard config to the gateway device for one side of the tunnel.

        Args:
            tunnel_id: The S2S tunnel UUID.
            org_id: Organization UUID for tenant scoping.
            side: Which side to push — ``"a"`` or ``"b"``.
            confirmed: The operator accepts that the push may cut FreeSDN off from a
                router it reaches through the tunnel (asked with a 409 otherwise).

        Returns:
            Dict with ``success``, ``message``, and ``device_id``.
        """
        if side not in ("a", "b"):
            raise ValueError(f"Invalid side '{side}': must be 'a' or 'b'")

        # Held until the caller's transaction ends: a teardown of this tunnel runs
        # wholly before or wholly after this push, never between its two removals
        # (it removed A, this put A back, it removed B and deleted the record).
        tunnel = await self._load_tunnel(tunnel_id, org_id, for_update=True)

        # Resolve device ID and config for the requested side
        device_id: UUID | None = (
            tunnel.gateway_a_device_id if side == "a" else tunnel.gateway_b_device_id
        )
        config: dict = tunnel.config_a if side == "a" else tunnel.config_b

        if not device_id:
            return {
                "success": False,
                "message": f"No gateway device assigned for side {side}",
                "device_id": None,
            }

        if not config:
            return {
                "success": False,
                "message": f"No WireGuard config generated for side {side}",
                "device_id": str(device_id),
            }

        # This route pushes WireGuard only. A tunnel of another type, or a side whose
        # stored config names another type, was pushed as that type: the stored
        # ``vpn_type`` came after the route's own and an OpenVPN instance was created
        # and applied.
        from app.adapters.wireguard_link import pushed_vpn_type

        kinds = {pushed_vpn_type(config)}
        template_id = getattr(tunnel, "template_id", None)
        if template_id is not None:
            template_type = (
                await self.db.execute(
                    select(VPNTunnelTemplate.vpn_type).where(VPNTunnelTemplate.id == template_id)
                )
            ).scalar_one_or_none()
            if template_type:
                kinds.add(str(template_type).lower())
        if kinds != {"wireguard"}:
            other = sorted(kinds - {"wireguard"})
            return {
                "success": False,
                "message": (
                    f"This tunnel's side {side} is {', '.join(other)}, and this route "
                    "pushes WireGuard only; nothing was pushed"
                ),
                "device_id": str(device_id),
            }

        # Load the device and its controller (a deleted gateway is never written to)
        device = (
            await self.db.execute(
                select(Device)
                .options(selectinload(Device.controller))
                .where(Device.id == device_id, Device.deleted_at.is_(None))
            )
        ).scalar_one_or_none()

        if not device:
            return {
                "success": False,
                "message": f"Gateway device {device_id} not found",
                "device_id": str(device_id),
            }

        # The same gateway and push the tunnel routes use (vpn_orchestration): this
        # route used to call ``configure_wireguard``, which no adapter has, and
        # answered "does not support" for every gateway.
        from app.services.vpn_orchestration import (
            VPNOrchestrationService,
            _implements,
            push_payload,
            side_identity,
        )

        orchestration = VPNOrchestrationService(self.db)
        # A gateway's own device has no controller: it goes through the one paired
        # with its gateway (side_controller).
        ctrl = await orchestration.side_controller(device, tunnel.organization_id)
        if ctrl is None:
            return {
                "success": False,
                "message": f"Device {device_id} has no associated controller",
                "device_id": str(device_id),
            }
        from app.services.vpn_orchestration import MOVED_FROM_ITS_SITE, at_its_site

        if not at_its_site(tunnel, side, device):
            return {
                "success": False,
                "message": f"{MOVED_FROM_ITS_SITE[0].upper()}{MOVED_FROM_ITS_SITE[1:]}; "
                "nothing was pushed",
                "device_id": str(device_id),
            }
        try:
            adapter = orchestration._gateway_adapter(device, ctrl)
        except Exception:
            logger.exception(
                "Failed to create adapter for device %s (controller %s)",
                device_id,
                device.controller_id or ctrl.id,
            )
            return {
                "success": False,
                "message": "Failed to connect to gateway controller",
                "device_id": str(device_id),
            }
        if not _implements(adapter, "push_vpn_config"):
            return {
                "success": False,
                "message": (
                    f"A {ctrl.controller_type} gateway cannot receive a site-to-site "
                    "tunnel from FreeSDN"
                ),
                "device_id": str(device_id),
            }

        from app.services.device_writes import (
            request_actor_id,
            write_through_staging,
            yes_answers,
        )

        identity = side_identity(ctrl)
        # Both gateway records on one box: both sides carry the tunnel's name, so this
        # push would replace the other side and both would answer success.
        if identity is not None and identity == await orchestration.other_side_identity(
            tunnel, side
        ):
            return {
                "success": False,
                "message": (
                    "Both sides of the tunnel resolve to the same gateway hardware "
                    "(one would replace the other), so nothing was pushed"
                ),
                "device_id": str(device_id),
            }

        # The other side pushed to this hardware before its gateway was pointed
        # elsewhere, or with a write here not settled: both carry the tunnel's name, so
        # this push would replace what it left, or apply it.
        if await orchestration.other_side_left_on(tunnel, side, identity):
            return {
                "success": False,
                "message": f"{OTHER_SIDE_LEFT_HERE}; nothing was pushed",
                "device_id": str(device_id),
            }

        # An earlier write to this side whose outcome is not settled may still be made
        # after this push (VPNOrchestrationService.unsettled_sides).
        unsettled = await orchestration.unsettled_sides(tunnel)
        if side in unsettled or None in unsettled:
            from app.services.vpn_orchestration import unsettled_write_reason

            return {
                "success": False,
                "message": f"{unsettled_write_reason(side)}; nothing was pushed",
                "device_id": str(device_id),
            }
        from app.services.vpn_orchestration import HELD_BY_ANOTHER_TUNNEL, gateway_key

        if await orchestration.gateways_held_by_others(
            tunnel, [(gateway_key(device, ctrl), identity)]
        ):
            return {
                "success": False,
                "message": f"{HELD_BY_ANOTHER_TUNNEL}; nothing was pushed",
                "device_id": str(device_id),
            }

        from app.services.adapter_preflight_common import ConfirmationRequiredError
        from app.services.vpn_orchestration import side_sites

        try:
            await orchestration.ask_before_cutting_off(
                tunnel, confirmed=confirmed, push=True, only=side
            )
        except ConfirmationRequiredError:
            raise
        except HTTPException as exc:
            return {
                "success": False,
                "message": reply_text(exc.detail),
                "device_id": str(device_id),
            }

        sites = side_sites(device, ctrl)

        async def _push() -> object:
            # Still this gateway, on this hardware, at this site, right before it is
            # written.
            moved = await orchestration._side_moved(
                device.id, tunnel.organization_id, identity, sites
            )
            if moved:
                return AdapterResult.fail(moved)
            if await orchestration.other_side_left_on(tunnel, side, identity):
                return AdapterResult.fail(f"{OTHER_SIDE_LEFT_HERE}; nothing was pushed")
            cut = await orchestration.cut_off_by(
                adapter, ctrl, str(tunnel_id), confirmed=confirmed, pushed=config
            )
            if cut:
                return AdapterResult.fail(cut)
            # Under the device's turn: another tunnel's write there, unsettled since
            # the check above, would go live with this push.
            held = await orchestration.held_when_written(tunnel, device, ctrl, identity, adapter)
            if held:
                return AdapterResult.fail(f"{held}; nothing was pushed")
            async with adapter:
                answer = await adapter.push_vpn_config(
                    device.mac_address,
                    {**push_payload(config, str(tunnel_id)), "vpn_type": "wireguard"},
                )
                return await orchestration.once_looked_after(device, ctrl, adapter, answer)

        try:
            # Recorded in the staging ledger; the ledger keeps the config with
            # its private key masked.
            result = await write_through_staging(
                self.db,
                organization_id=tunnel.organization_id,
                controller_id=device.controller_id or ctrl.id,
                site_id=device.site_id,
                feature="vpn.s2s.wireguard",
                operation="update",
                target_id=str(tunnel_id),
                # ``destination``: committed before the device is contacted (a
                # teardown reads it).
                payload={
                    "tunnel_id": str(tunnel_id),
                    "side": side,
                    "config": dict(config),
                    "destination": identity,
                },
                perform=_push,
                # This route has never taken a force flag; unchanged.
                force=True,
                actor_id=request_actor_id(),
                return_failed_result=True,
                answers=yes_answers(confirmed=confirmed),
            )
        except HTTPException as exc:
            if leaves_outcome_unknown(exc):
                # Sent, and its answer lost (an applier's error over it): it may be on
                # the box (12-18).
                self._mark_pushed(tunnel, side, identity)
                return {
                    "success": False,
                    "message": reply_text(_maybe_pushed(exc)),
                    "device_id": str(device_id),
                }
            # Read-only mode: refused before the gateway was contacted.
            return {
                "success": False,
                "message": reply_text(str(exc.detail)),
                "device_id": str(device_id),
            }
        except Exception as exc:
            from app.adapters.apply_context import write_refused

            logger.exception("Error pushing WireGuard config to device %s", device_id)
            if not write_refused(exc):
                # It may be on the box; a refusal (nothing made) is not recorded.
                self._mark_pushed(tunnel, side, identity)
            if leaves_outcome_unknown(exc):
                # A push the gateway said was partly made is raised to this caller now:
                # its own warning is the answer, not a plain failure (12-18).
                return {
                    "success": False,
                    "message": reply_text(_maybe_pushed(exc)),
                    "device_id": str(device_id),
                }
            return {
                "success": False,
                "message": "Error pushing config to gateway device",
                "device_id": str(device_id),
            }

        # The hardware the side is now on (a teardown checks it is still there). A
        # result that failed is the gateway's answer: nothing was made.
        if getattr(result, "success", False):
            self._mark_pushed(tunnel, side, identity)
            logger.info(
                "Pushed WireGuard config to device %s (side %s) for tunnel %s",
                device_id,
                side,
                tunnel_id,
            )
            return {
                "success": True,
                "message": getattr(result, "message", None)
                or f"WireGuard config pushed to device {device.name}",
                "device_id": str(device_id),
            }
        return {
            "success": False,
            "message": getattr(result, "error", None)
            or getattr(result, "message", None)
            or "Unknown adapter error",
            "device_id": str(device_id),
        }

    # ─────────────────────────────────────────────────────────────
    # Internal helpers
    # ─────────────────────────────────────────────────────────────

    @staticmethod
    def _mark_pushed(tunnel: SiteToSiteTunnel, side: str, identity: str | None) -> None:
        """Record the hardware this side may now be on (a teardown checks it)."""
        from app.services.vpn_orchestration import mark_pushed

        if side == "a":
            tunnel.config_a = mark_pushed(tunnel.config_a, identity)
        else:
            tunnel.config_b = mark_pushed(tunnel.config_b, identity)

    async def _load_tunnel(
        self, tunnel_id: UUID, org_id: UUID, *, for_update: bool = False
    ) -> SiteToSiteTunnel:
        """Load a SiteToSiteTunnel by ID, scoped to the organization.

        After the org fetch, enforce the request caller's per-user site grant on
        *both* tunnel endpoints. A site-to-site tunnel
        spans two sites, so a site-limited operator may only act on a tunnel when
        they hold a grant for both ``site_a_id`` and ``site_b_id``. Enforced at
        this single chokepoint via the request-scoped contextvar so every caller
        — including ``vpn.py``'s ``generate-keys`` / ``push-config`` endpoints,
        which do not thread ``current_user`` — is covered. No-op for
        super_admin / org_admin / grant-less users and in background context.
        """
        stmt = select(SiteToSiteTunnel).where(
            SiteToSiteTunnel.id == tunnel_id,
            SiteToSiteTunnel.organization_id == org_id,
        )
        if for_update:
            stmt = stmt.with_for_update().execution_options(populate_existing=True)
        tunnel = (await self.db.execute(stmt)).scalar_one_or_none()

        if not tunnel:
            # A 404 like every other tunnel route: the ValueError reached the client as a
            # 500 (generate-keys on a deleted tunnel, lab 2026-12-10).
            raise HTTPException(status_code=404, detail="Tunnel not found")

        from app.core.site_access import assert_site_access_for_request

        assert_site_access_for_request(tunnel.site_a_id, detail="Tunnel not found")
        assert_site_access_for_request(tunnel.site_b_id, detail="Tunnel not found")
        return tunnel

    async def _resolve_site_subnets(self, site_id: UUID) -> list[str]:
        """The CIDRs in the site's ``subnets``, empty when it lists none.

        A site holds its subnets as ``{"cidr": ..., "name": ...}`` (``SiteSubnet``);
        the whole entries used to be handed on as the tunnel's allowed IPs, which no
        gateway takes (the push refused them as not valid networks). An older row may
        hold plain strings. Entries that are not a usable site network are left out.
        """
        import ipaddress

        from app.schemas.core import is_safe_site_cidr

        site = (await self.db.execute(select(Site).where(Site.id == site_id))).scalar_one_or_none()
        cidrs: list[str] = []
        for entry in (site.subnets if site is not None else None) or []:
            raw = entry.get("cidr") if isinstance(entry, dict) else entry
            try:
                network = ipaddress.ip_network(str(raw or "").strip(), strict=False)
            except ValueError:
                continue
            if is_safe_site_cidr(network) and str(network) not in cidrs:
                cidrs.append(str(network))
        return cidrs

    async def _generate_keypair(self) -> tuple[str, str]:
        """
        Generate a WireGuard keypair.

        Tries the ``wg`` CLI tool first (``wg genkey`` / ``wg pubkey``).
        Falls back to the ``cryptography`` library's X25519 if the ``wg``
        command is not available.

        Returns:
            Tuple of (private_key, public_key) as base64-encoded strings.
        """
        try:
            # Try wg command first
            proc = await asyncio.create_subprocess_exec(
                "wg",
                "genkey",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
            private_key = stdout.decode().strip()

            proc2 = await asyncio.create_subprocess_exec(
                "wg",
                "pubkey",
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
            )
            stdout2, _ = await asyncio.wait_for(
                proc2.communicate(input=private_key.encode()),
                timeout=10,
            )
            public_key = stdout2.decode().strip()
            return private_key, public_key
        except Exception:
            # Fallback: use cryptography X25519
            import base64

            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric.x25519 import (
                X25519PrivateKey,
            )

            key = X25519PrivateKey.generate()
            priv = base64.b64encode(
                key.private_bytes(
                    serialization.Encoding.Raw,
                    serialization.PrivateFormat.Raw,
                    serialization.NoEncryption(),
                )
            ).decode()
            pub = base64.b64encode(
                key.public_key().public_bytes(
                    serialization.Encoding.Raw,
                    serialization.PublicFormat.Raw,
                )
            ).decode()
            return priv, pub

    def _build_wg_config(
        self,
        private_key: str,
        listen_port: int,
        peer_public_key: str,
        peer_endpoint: str | None,
        peer_port: int,
        allowed_ips: list[str],
        mtu: int | None = None,
    ) -> dict:
        """
        Build a WireGuard config dict for one side of the tunnel.

        The ``private_key`` should already be encrypted via
        ``encrypt_credential()`` before being passed here.

        Returns:
            Dict with interface and peer configuration.
        """
        config: dict = {
            "private_key": private_key,
            "listen_port": listen_port,
            "peer_public_key": peer_public_key,
            "allowed_ips": allowed_ips,
            "persistent_keepalive": 25,
        }

        if peer_endpoint:
            # Without brackets 2001:db8::7 and its port read as one other address (E884).
            config["peer_endpoint"] = f"{url_host(peer_endpoint)}:{peer_port}"
        else:
            config["peer_endpoint"] = None

        if mtu is not None:
            config["mtu"] = mtu

        config["generated_at"] = datetime.now(UTC).isoformat()

        return config
