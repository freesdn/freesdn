# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""pfSense VPN, certificate and outbound NAT reads, replayed from a real box.

The read cassettes (``test_pfsense_cassette.py``) come from the bare lab box, where
these tables are empty. This one records them populated: it makes the objects on the
lab pfSense CE 2.8.1 (pfREST 2.11.1) through its REST API, reads them through the
adapter, checks each row against what was made, and removes all of it again:

* a CA and a server certificate it signed, made here with ``cryptography`` and
  imported (pfREST 2.11.1 cannot generate a CA on pfSense 2.8.1:
  ``CERTIFICATE_AUTHORITY_GENERATE_FAILED`` whatever is sent);
* an OpenVPN server on WAN UDP 11940 without a TLS key (no rule lets anything reach it);
* a DISABLED IPsec phase 1 to a TEST-NET peer, and its phase 2;
* a WireGuard tunnel (key generated here) and a peer to a TEST-NET endpoint with a
  pre-shared key (the ``pfSense-pkg-WireGuard`` package, installed on the lab box
  2026-12-06), with WireGuard's global switch on so the live status lists fill (put
  back off);
* an outbound NAT mapping for a TEST-NET source, in hybrid mode (put back to automatic).

Record like the write cassettes: only against a disposable lab box, with
``FREESDN_RECORD_WRITES`` set to the same host as ``FREESDN_RECORD_HOST``. Request
bodies are compared on replay, except the certificates and WireGuard keys (new ones each
run); the private keys and the pre-shared key are stored redacted. Absent the cassette,
this skips.
"""

from __future__ import annotations

import asyncio
import base64
import datetime
import json
import secrets
from typing import Any

from app.adapters.apply_context import apply_window
from app.adapters.pfsense import refs
from tests.adapters._cassette_adapter import cassette_adapter, require_lab_write_target
from tests.fixtures_harness import recording_enabled, use_cassette

TAG = "fsdn-cassette"
PORT = "11940"
TUNNEL = "198.18.0.0/24"  # benchmarking range: no real network
PEER = "198.51.100.1"  # TEST-NET-2
NAT_SOURCE = "192.0.2.0/24"  # TEST-NET-1
WG_PORT = "51821"
WG_ADDRESS = "198.18.1.1"  # benchmarking range: no real network
WG_PEER_IP = "198.18.1.2"


def _wg_keys() -> tuple[str, str]:
    """A throwaway WireGuard key pair: base64 private key, base64 public key."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    key = X25519PrivateKey.generate()
    raw = key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode(), base64.b64encode(pub).decode()


def _pki() -> tuple[str, str, str, str]:
    """A throwaway CA and a server certificate it signed: PEM certificate and key each."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = datetime.datetime.now(datetime.UTC)

    def key_pem(key: Any) -> str:
        return key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode()

    def build(subject: str, issuer: Any, key: Any, signer: Any, *, ca: bool) -> Any:
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)])
        builder = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(issuer or name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        )
        if not ca:
            builder = builder.add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
            ).add_extension(x509.SubjectAlternativeName([x509.DNSName(subject)]), critical=False)
        return builder.sign(signer, hashes.SHA256())

    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca = build(f"{TAG}-ca", None, ca_key, ca_key, ca=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = build(f"{TAG}-server", ca.subject, key, ca_key, ca=False)
    pem = serialization.Encoding.PEM
    return (
        ca.public_bytes(pem).decode(),
        key_pem(ca_key),
        cert.public_bytes(pem).decode(),
        key_pem(key),
    )


async def _ours(client: Any, path: str, field: str = "descr") -> list[dict[str, Any]]:
    return [r for r in await client._list(path) if TAG in str(r.get(field) or "")]


async def _remove(client: Any) -> None:
    """Everything this test makes, in dependency order; NAT mode back to automatic."""
    for path, item in (
        ("/vpn/wireguard/peers", "/vpn/wireguard/peer"),
        ("/vpn/wireguard/tunnels", "/vpn/wireguard/tunnel"),
    ):
        for row in await _ours(client, path):
            await client.delete(item, params={"id": row["id"]}, force=True)
    await client.patch("/vpn/wireguard/settings", data={"enable": False}, force=True)
    await client.post("/vpn/wireguard/apply", data={}, force=True)
    for path, item, field in (
        ("/vpn/openvpn/servers", "/vpn/openvpn/server", "description"),
        ("/vpn/ipsec/phase2s", "/vpn/ipsec/phase2", "descr"),
        ("/vpn/ipsec/phase1s", "/vpn/ipsec/phase1", "descr"),
    ):
        for row in await _ours(client, path, field):
            await client.delete(item, params={"id": row["id"]}, force=True)
    await client.post("/vpn/ipsec/apply", data={}, force=True)
    for path, item in (
        ("/system/certificates", "/system/certificate"),
        ("/system/certificate_authorities", "/system/certificate_authority"),
        ("/firewall/nat/outbound/mappings", "/firewall/nat/outbound/mapping"),
    ):
        for row in await _ours(client, path):
            await client.delete(item, params={"id": row["id"]}, force=True)
    await client.patch("/firewall/nat/outbound/mode", data={"mode": "automatic"}, force=True)
    await client.post("/firewall/apply", data={}, force=True)


async def _make(client: Any, psk: str, wg_key: str, wg_psk: str) -> dict[str, Any]:
    ca_pem, ca_key, cert_pem, cert_key = _pki()
    ca = await client.post(
        "/system/certificate_authority",
        data={
            "descr": f"{TAG} CA",
            "trust": False,
            "randomserial": True,
            "crt": ca_pem,
            "prv": ca_key,
        },
        force=True,
    )
    cert = await client.post(
        "/system/certificate",
        data={
            "descr": f"{TAG} server",
            "caref": ca["refid"],
            "type": "server",
            "crt": cert_pem,
            "prv": cert_key,
        },
        force=True,
    )
    server = await client.post(
        "/vpn/openvpn/server",
        data={
            "description": f"{TAG} server",
            "mode": "server_tls",
            "dev_mode": "tun",
            "protocol": "UDP4",
            "interface": "wan",
            "local_port": PORT,
            "use_tls": False,
            "caref": ca["refid"],
            "certref": cert["refid"],
            "dh_length": "2048",
            "ecdh_curve": "none",
            "data_ciphers": ["AES-256-GCM"],
            "data_ciphers_fallback": "AES-256-CBC",
            "digest": "SHA256",
            "tunnel_network": TUNNEL,
        },
        force=True,
    )
    phase1 = await client.post(
        "/vpn/ipsec/phase1",
        data={
            "descr": f"{TAG} phase 1",
            "disabled": True,
            "iketype": "ikev2",
            "protocol": "inet",
            "interface": "wan",
            "remote_gateway": PEER,
            "authentication_method": "pre_shared_key",
            "myid_type": "myaddress",
            "peerid_type": "peeraddress",
            "pre_shared_key": psk,
            "lifetime": 28800,
            "encryption": [
                {
                    "encryption_algorithm_name": "aes",
                    "encryption_algorithm_keylen": 256,
                    "hash_algorithm": "sha256",
                    "dhgroup": 14,
                }
            ],
        },
        force=True,
    )
    await client.post(
        "/vpn/ipsec/phase2",
        data={
            "descr": f"{TAG} phase 2",
            "ikeid": phase1["ikeid"],
            "mode": "tunnel",
            "localid_type": "lan",
            "remoteid_type": "network",
            "remoteid_address": PEER.rsplit(".", 1)[0] + ".0",
            "remoteid_netbits": 24,
            "protocol": "esp",
            "encryption_algorithm_option": [{"name": "aes", "keylen": 256}],
            "hash_algorithm_option": ["hmac_sha256"],
            "pfsgroup": 14,
            "lifetime": 3600,
        },
        force=True,
    )
    await client.post("/vpn/ipsec/apply", data={}, force=True)
    await client.patch("/firewall/nat/outbound/mode", data={"mode": "hybrid"}, force=True)
    await client.post(
        "/firewall/nat/outbound/mapping",
        data={
            "interface": "wan",
            "protocol": None,
            "source": NAT_SOURCE,
            "destination": "any",
            "target": "wan:ip",
            "descr": f"{TAG} outbound NAT",
        },
        force=True,
    )
    await client.post("/firewall/apply", data={}, force=True)
    tunnel = await client.post(
        "/vpn/wireguard/tunnel",
        data={
            "descr": f"{TAG} tunnel",
            "enabled": True,
            "listenport": WG_PORT,
            "privatekey": wg_key,
            "addresses": [{"address": WG_ADDRESS, "mask": 24, "descr": ""}],
        },
        force=True,
    )
    peer = await client.post(
        "/vpn/wireguard/peer",
        data={
            "descr": f"{TAG} peer",
            "tun": tunnel["name"],
            "enabled": True,
            "endpoint": PEER,
            "port": "51820",
            "publickey": _wg_keys()[1],
            "presharedkey": wg_psk,
            "persistentkeepalive": 25,
            "allowedips": [{"address": WG_PEER_IP, "mask": 32, "descr": ""}],
        },
        force=True,
    )
    await client.patch("/vpn/wireguard/settings", data={"enable": True}, force=True)
    await client.post("/vpn/wireguard/apply", data={}, force=True)
    return {
        "ca": ca["refid"],
        "vpnid": server["vpnid"],
        "wg_tunnel": tunnel["name"],
        "wg_public": tunnel["publickey"],
        "wg_peer": peer["publickey"],  # the recorded one on replay
    }


async def _reads(adapter: Any) -> dict[str, Any]:
    out = {}
    for method in (
        "get_nat_rules",
        "get_openvpn_status",
        "get_vpn_status",
        "get_ipsec_tunnels",
        "get_ipsec_status",
        "get_certificate_authorities",
        "get_certificates",
        "get_wireguard_servers",
        "get_wireguard_peers",
        "get_wireguard_handshakes",
    ):
        result = await getattr(adapter, method)()
        assert result.success, (method, result.error_code, result.error)
        out[method] = result.data
    return out


async def test_populated_vpn_certificate_and_nat_reads_replay() -> None:
    require_lab_write_target()
    psk = secrets.token_hex(24)
    wg_key, _ = _wg_keys()
    wg_psk = base64.b64encode(secrets.token_bytes(32)).decode()
    with use_cassette(
        "pfsense/populated_reads",
        verify_ssl=False,
        ignore_body_keys=("crt", "privatekey", "publickey"),
    ):
        async with await cassette_adapter(
            "pfsense",
            host="pfsense.invalid",
            username="replay",
            password="replay",
            port=443,
            use_ssl=True,
            verify_ssl=False,
        ) as adapter:
            client = adapter._api
            with apply_window():
                await _remove(client)  # a leftover from an interrupted recording
                try:
                    made = await _make(client, psk, wg_key, wg_psk)
                    if recording_enabled():
                        await asyncio.sleep(5)  # OpenVPN starts in the background
                    reads = await _reads(adapter)
                finally:
                    await _remove(client)
                left = {
                    p: await _ours(client, p)
                    for p in (
                        "/vpn/wireguard/tunnels",
                        "/vpn/wireguard/peers",
                        "/vpn/ipsec/phase1s",
                        "/system/certificates",
                        "/system/certificate_authorities",
                        "/firewall/nat/outbound/mappings",
                    )
                }
                mode = await client.get("/firewall/nat/outbound/mode")
                wg_settings = await client.get("/vpn/wireguard/settings")

    [nat] = [r for r in reads["get_nat_rules"] if TAG in str(r.get("descr"))]
    assert (nat["interface"], nat["source"], nat["target"]) == ("wan", NAT_SOURCE, "wan:ip")

    [instance] = [i for i in reads["get_openvpn_status"]["instances"] if TAG in i["description"]]
    assert instance == {
        "id": f"ovpns{made['vpnid']}",
        "vpnid": made["vpnid"],
        "role": "server",
        "description": f"{TAG} server",
        "enabled": True,
        "mode": "server_tls",
        "dev_type": "tun",
        "proto": "UDP4",
        "interface": "wan",
        "tunnel_network": TUNNEL,
        "port": PORT,
    }
    [running] = [s for s in reads["get_vpn_status"]["openvpn"] if s["vpnid"] == made["vpnid"]]
    assert (running["role"], running["port"], running["conns"]) == ("server", PORT, [])

    [p1] = reads["get_ipsec_tunnels"]["phase1"]
    assert (p1["remote_gateway"], p1["ike_version"], p1["enabled"], p1["connected"]) == (
        PEER,
        "ikev2",
        False,
        False,
    )
    assert p1["authentication_method"] == "pre_shared_key"  # the method, never the key
    [p2] = reads["get_ipsec_tunnels"]["phase2"]
    assert (p2["local"], p2["remote"], p2["connected"]) == ("lan", "198.51.100.0/24", False)
    assert reads["get_ipsec_status"] == {"sad": [], "spd": []}  # disabled: no SAs

    wireguard = reads["get_vpn_status"]["wireguard"]
    [tunnel] = [t for t in wireguard["tunnels"] if TAG in str(t.get("descr"))]
    assert (tunnel["name"], tunnel["listenport"], tunnel["enabled"]) == (
        made["wg_tunnel"],
        WG_PORT,
        True,
    )
    assert [(a["address"], a["mask"]) for a in tunnel["addresses"]] == [(WG_ADDRESS, 24)]
    # The public key is the tunnel's name for its peers; pfREST never returns the
    # private key.
    assert tunnel["publickey"] == made["wg_public"] and "privatekey" not in tunnel
    [peer] = [p for p in wireguard["peers"] if TAG in str(p.get("descr"))]
    assert (peer["tun"], peer["endpoint"], peer["port"], peer["enabled"]) == (
        made["wg_tunnel"],
        PEER,
        "51820",
        True,
    )
    assert [(a["address"], a["mask"]) for a in peer["allowedips"]] == [(WG_PEER_IP, 32)]

    # The gateway page's WireGuard view (27.01; a 501 on pfSense before), with the
    # live state from the status lists. The TEST-NET peer never answers: no handshake.
    [server] = [s for s in reads["get_wireguard_servers"]["servers"] if TAG in s["name"]]
    assert server == {
        "id": made["wg_tunnel"],
        "name": f"{TAG} tunnel",
        "device": made["wg_tunnel"],
        "description": f"{TAG} tunnel",
        "enabled": True,
        "public_key": made["wg_public"],
        "listen_port": int(WG_PORT),
        "tunnel_address": f"{WG_ADDRESS}/24",
        "mtu": 1420,
        "peers": [made["wg_peer"]],
        "status": "up",
        "transfer_rx": server["transfer_rx"],
        "transfer_tx": server["transfer_tx"],
    }
    [wg_peer] = [p for p in reads["get_wireguard_peers"]["peers"] if TAG in p["name"]]
    assert {k: v for k, v in wg_peer.items() if not k.startswith("transfer_")} == {
        "id": refs.row_ref(
            "wireguard_peers", {"tun": made["wg_tunnel"], "publickey": made["wg_peer"]}
        ),
        "name": f"{TAG} peer",
        "enabled": True,
        "tunnel": made["wg_tunnel"],
        "public_key": made["wg_peer"],
        "endpoint_address": PEER,
        "endpoint_port": 51820,
        "tunnel_address": f"{WG_PEER_IP}/32",
        "keepalive": 25,
        "last_handshake": None,
        "connected": False,
    }
    [shake] = reads["get_wireguard_handshakes"]["handshakes"]
    assert (
        shake["peer"],
        shake["interface"],
        shake["endpoint"],
        shake["latest_handshake"],
        shake["status"],
    ) == (f"{TAG} peer", made["wg_tunnel"], f"{PEER}:51820", 0, "offline")

    [ca] = reads["get_certificate_authorities"]["certificate_authorities"]
    assert (ca["refid"], ca["dn_commonname"], ca["key_type"], ca["key_size"]) == (
        made["ca"],
        f"{TAG}-ca",
        "RSA",
        2048,
    )
    assert ca["valid_from"] < ca["valid_to"]
    [cert] = [c for c in reads["get_certificates"]["certificates"] if TAG in c["descr"]]
    assert (cert["caref"], cert["type"]) == (made["ca"], "server")
    assert 360 <= cert["days_remaining"] <= 365

    answers = json.dumps(reads)
    for secret in ("BEGIN", "PRIVATE", '"prv"', '"tls"', psk, wg_key, wg_psk):
        assert secret not in answers, secret
    assert not any(left.values()), left
    assert mode == {"mode": "automatic"}
    assert wg_settings["enable"] is False
