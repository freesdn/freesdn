# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Tests for the central :mod:`app.core.redaction` strip-list.

SNMPv3 + RouterOS-specific keys live in the central allowlist so the
per-service ``_mask_routeros`` walks can be deleted. These tests guard
against the per-service walks sneaking back without a corresponding
update to the central list.
"""

from __future__ import annotations

from app.core.redaction import redact_list, redact_secrets, secret_values

# ─── SNMPv3 password / encryption ────────────────────────────────────


def test_redacts_snmpv3_auth_password() -> None:
    row = {
        "name": "monitor",
        "auth-password": "supersecret",
        "auth-protocol": "SHA1",
    }
    out = redact_secrets(row)
    assert out["auth-password"] == "***"
    # Non-secret peers stay untouched.
    assert out["auth-protocol"] == "SHA1"
    assert out["name"] == "monitor"


def test_redacts_snmpv3_encryption_password() -> None:
    row = {
        "name": "monitor",
        "encryption-password": "anothersecret",
        "encryption-protocol": "AES",
    }
    out = redact_secrets(row)
    assert out["encryption-password"] == "***"
    assert out["encryption-protocol"] == "AES"


def test_redacts_mschapv2_password() -> None:
    row = {"mschapv2-password": "creds", "user": "alice"}
    out = redact_secrets(row)
    assert out["mschapv2-password"] == "***"
    assert out["user"] == "alice"


def test_redacts_ipsec_session_keys_from_opnsense_sad_rows() -> None:
    """OPNsense's /api/ipsec/sad/search row for an installed ESP SA, as the lab box
    sent it with a live tunnel (key words replaced): m_enc and m_auth are the SA's
    encryption and authentication keys."""
    row = {
        "src": "10.250.0.11",
        "dst": "10.250.0.12",
        "satype": "esp",
        "spi": "cc72651c",
        "alg_enc": "aes-cbc",
        "m_enc": ["00000001", "00000002", "00000003", "00000004"],
        "alg_auth": "hmac-sha2-256",
        "m_auth": ["00000005", "00000006", "00000007", "00000008"],
        "state": "mature",
    }
    out = redact_secrets({"rows": [row]})["rows"][0]
    assert out["m_enc"] == "***" and out["m_auth"] == "***"
    # What the page shows about the SA stays.
    assert {k: out[k] for k in ("src", "dst", "spi", "alg_enc", "alg_auth", "state")} == {
        k: row[k] for k in ("src", "dst", "spi", "alg_enc", "alg_auth", "state")
    }


def test_redacts_unifi_device_ssh_password_and_mesh_key() -> None:
    """UniFi /stat/device rows carry x_ssh_password (plaintext device SSH login
    -> shell) + x_vwirekey (mesh uplink PSK) inline. Neither normalizes to a
    base strip-list key, so they have explicit entries; a controller:read
    operator must never read them back through list_devices."""
    row = {
        "mac": "aa:bb:cc:dd:ee:ff",
        "x_authkey": "authkey",
        "x_ssh_password": "SSHPASS",
        "ssh_password": "SSHPASS2",
        "x_ssh_username": "root",  # username is not a secret — must stay
        "x_vwirekey": "MESHKEY",
        "name": "AP-Lobby",
    }
    out = redact_secrets(row)
    assert out["x_ssh_password"] == "***"
    assert out["ssh_password"] == "***"
    assert out["x_vwirekey"] == "***"
    assert out["x_authkey"] == "***"
    # Non-secret peers stay visible (the username is needed to render the row).
    assert out["x_ssh_username"] == "root"
    assert out["name"] == "AP-Lobby"
    assert out["mac"] == "aa:bb:cc:dd:ee:ff"


# ─── RouterOS-specific keys formerly redundantly masked ──────────────


def test_redacts_ipsec_shared_secret() -> None:
    row = {"name": "peer-a", "shared-secret": "preshared!"}
    out = redact_secrets(row)
    assert out["shared-secret"] == "***"


def test_redacts_ipsec_secret_underscore_form() -> None:
    row = {"ipsec_secret": "preshared!"}
    out = redact_secrets(row)
    assert out["ipsec_secret"] == "***"


def test_redacts_pfsense_wireguard_privatekey_spelling() -> None:
    # pfREST names a WireGuard tunnel's key ``privatekey`` (no underscore, no camel
    # case to split): pfREST 2.11.1 does not return it, but a future one might.
    out = redact_secrets({"tunnels": [{"name": "tun_wg0", "privatekey": "k", "publickey": "p"}]})
    assert out["tunnels"][0]["privatekey"] == "***"
    assert out["tunnels"][0]["publickey"] == "p"


def test_redacts_private_key_file() -> None:
    row = {"private-key-file": "/flash/secret.key"}
    out = redact_secrets(row)
    assert out["private-key-file"] == "***"


def test_redacts_routeros_auth_secret() -> None:
    row = {"auth-secret": "ospf-md5-key"}
    out = redact_secrets(row)
    assert out["auth-secret"] == "***"


def test_redacts_routeros_radius_secret() -> None:
    row = {"radius-secret": "shhh"}
    out = redact_secrets(row)
    assert out["radius-secret"] == "***"


def test_redacts_routeros_trap_community() -> None:
    """The SNMP settings read: the community list already masks the same string."""
    row = {"trap-community": "lab-community", "trap-version": "2", "enabled": "true"}
    out = redact_secrets(row)
    assert out["trap-community"] == "***"
    assert out["trap-version"] == "2" and out["enabled"] == "true"


def test_redacts_private_key_passphrase() -> None:
    row = {"private-key-passphrase": "key-pass"}
    out = redact_secrets(row)
    assert out["private-key-passphrase"] == "***"


# ─── Nested / list payloads — recursion still works ──────────────────


def test_recurses_into_lists_for_snmpv3() -> None:
    rows = [
        {"name": "alice", "auth-password": "a"},
        {"name": "bob", "encryption-password": "b"},
    ]
    out = redact_list(rows)
    assert out[0]["auth-password"] == "***"
    assert out[1]["encryption-password"] == "***"


def test_norm_key_collapses_hyphens_consistently() -> None:
    # Both hyphenated and underscored forms of the same secret are
    # redacted (normalisation lives in ``_norm_key``).
    row = {
        "auth-password": "a",
        "auth_password": "b",
        "ENCRYPTION-PASSWORD": "c",  # case-insensitive
    }
    out = redact_secrets(row)
    assert out["auth-password"] == "***"
    assert out["auth_password"] == "***"
    assert out["ENCRYPTION-PASSWORD"] == "***"


def test_non_sensitive_keys_pass_through() -> None:
    row = {"name": "foo", "address": "1.2.3.4", "comment": "hi"}
    out = redact_secrets(row)
    assert out == row


def test_secret_values_takes_what_was_sent_and_never_a_mask() -> None:
    """the values sent under a secret's
    name are masked wherever an answer quotes them. A value masked already ("***", a
    ledger copy) is none: as a short one it would take every text that says "***"."""
    from app.core.redaction import REDACTED_MARK, secret_values, without_values

    sent = secret_values(
        {"config": {"psk": "kZ1sharedKEYvalue", "name": "s2s", "peers": [{"privkey": "ab1"}]}}
    )
    assert sent == frozenset({"kZ1sharedKEYvalue", "ab1"})
    assert secret_values({"psk": "***", "password": " "}) == frozenset()

    answer = {"note": "saved kZ1sharedKEYvalue", "rows": [{"m": "key ab1 taken"}], "ok": "***"}
    masked = without_values(answer, sent)
    assert masked == {"note": f"saved {REDACTED_MARK}", "rows": [{"m": REDACTED_MARK}], "ok": "***"}


# ─── Omada 6.3 RADIUS secrets ────────────────────────────────────────


def test_redacts_omada_radius_shared_secrets() -> None:
    """6.3 reads a RADIUS profile's shared secrets back in clear under ``*Pwd`` names."""
    row = {
        "name": "corp",
        "authServer": [{"radiusServerIp": "10.0.0.1", "radiusPwd": "auth-s3cret"}],
        "acctServer": [{"accountingServerIp": "10.0.0.2", "accountingServerPwd": "acct-s3cret"}],
        "pwd": "bare-s3cret",
    }
    out = redact_secrets(row)
    assert out["authServer"][0]["radiusPwd"] == "***"
    assert out["acctServer"][0]["accountingServerPwd"] == "***"
    assert out["pwd"] == "***"
    assert out["authServer"][0]["radiusServerIp"] == "10.0.0.1"
    # The same names mask what a controller's answer quotes back.
    assert {"auth-s3cret", "acct-s3cret", "bare-s3cret"} <= secret_values(row)
