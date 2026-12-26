# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
Four defects around VPN secrets and who is allowed to reach what.

1. THE TEMPLATE ENDPOINT UNDID THE TUNNEL ENDPOINT'S REDACTION
   ``SiteToSiteTunnelResponse`` strips sensitive keys from ``config_a`` /
   ``config_b`` in ``model_post_init``. A tunnel's config is BUILT FROM a
   template, so the template holds the same pre-shared keys, certificates and
   credentials in their source form -- and ``VPNTunnelTemplateResponse``,
   declared thirty lines above, returned ``config_template`` untouched.

   So the careful redaction bought nothing: anyone who could read a tunnel
   could read the template it came from, secrets included, from
   ``GET /vpn-orchestration/templates``.

2. AN IMPORTED .ovpn WAS STORED IN PLAINTEXT
   ``POST /vpn/connections`` stores this column as
   ``encrypt_credential(...)``. The site-import path in ``brain_vpn`` stored
   the raw text. An .ovpn file is not config, it is a CREDENTIAL: it carries
   the CA cert, the client cert and, inline, the client private key.

   It also split the two readers of that column: ``adapter_overlay_vpn`` does
   ``_safe_decrypt(...)``, which quietly returned None for these rows -- so
   "connect this site's OpenVPN overlay" handed the manager no config at all --
   while ``vpn_cert_lifecycle`` read it raw and worked. Encrypting the write
   without fixing the raw reader would have swapped which one broke, and the
   one that breaks silently is certificate-expiry monitoring.

3. TAILSCALE DISCONNECT WAS A HARD-CODED SUCCESS
   The action endpoint returned ``{"success": True, "message": "Tailscale
   managed at system level"}`` for BOTH actions, and the block below then
   recorded ``status = "disconnected"``. So clicking Disconnect left the node
   up and routing on the tailnet while FreeSDN showed it as disconnected: the
   operator believed they had cut a link that was still carrying traffic.

   ``TailscaleSetupService`` has real ``disconnect()`` and ``reconnect()``, and
   the STAGED overlay path has called them all along. Only this direct endpoint
   was faking it.

4. THE AI BRIDGE DROPPED THE PER-USER SITE GRANT
   ``POST /fabric/invoke`` threads ``accessible_site_ids`` and cites
   for doing so. The AI tool bridge runs the SAME operations
   and left it None -- which the field documents as "unrestricted". A
   site-limited operator who could not reach a sibling site through the API
   could reach it by asking the AI assistant to do the same thing.

   Still open, and deliberately not half-fixed here: the negotiator and
   automation paths build the same context without a grant. Both are
   event-driven with no live request user, so threading it needs a loader that
   resolves a stored actor_id's grants -- which does not exist yet. Both do
   re-check the author's permission at run time, so this is a site-scope gap,
   not an unauthenticated one.
"""

from __future__ import annotations

import inspect
import uuid
from types import SimpleNamespace
from typing import Any

import pytest

from app.core.crypto import decrypt_credential, encrypt_credential, is_encrypted


def _code(obj) -> str:
    """Source with comments stripped -- the fixes quote the old code in comments."""
    src = inspect.getsource(obj)
    return "\n".join(line for line in src.splitlines() if not line.strip().startswith("#"))


# ── 1. template redaction ────────────────────────────────────────


SECRET_TEMPLATE = {
    "preshared_key": "psk-super-secret",
    "password": "hunter2",
    "token": "tok-abc",
    "secret": "s3cr3t",
    # assembled, not spelled out -- see the note above _pem()
    "private_key": f"{'-' * 5}BEGIN PRIVATE KEY{'-' * 5}",
    "peer": {"key": "inner-secret", "endpoint": "vpn.example.com"},
    "mtu": 1420,
    "cipher": "AES-256-GCM",
}


def _template_response(config: dict):
    from uuid import uuid4

    from app.api.v1.endpoints.vpn_orchestration import VPNTunnelTemplateResponse

    return VPNTunnelTemplateResponse(
        id=uuid4(),
        organization_id=uuid4(),
        name="site-to-site",
        vpn_type="wireguard",
        topology="hub-spoke",
        config_template=config,
    )


@pytest.mark.parametrize("key", ["preshared_key", "password", "token", "secret", "private_key"])
def test_a_template_secret_is_not_returned(key: str) -> None:
    """
    The regression. The tunnel response redacted these; the template response,
    holding the same values in their source form, did not.
    """
    resp = _template_response(dict(SECRET_TEMPLATE))
    assert resp.config_template[key] == "***", f"{key} still leaks from the template"


def test_nested_secrets_are_redacted_too() -> None:
    """A PSK one level down is the same secret."""
    resp = _template_response(dict(SECRET_TEMPLATE))
    assert resp.config_template["peer"]["key"] == "***"


def test_non_secret_settings_survive() -> None:
    """
    Redacting the whole blob would make the template list useless -- an
    operator needs to see the MTU and cipher they configured.
    """
    resp = _template_response(dict(SECRET_TEMPLATE))
    assert resp.config_template["mtu"] == 1420
    assert resp.config_template["cipher"] == "AES-256-GCM"
    assert resp.config_template["peer"]["endpoint"] == "vpn.example.com"


def test_both_responses_use_the_same_key_set() -> None:
    """
    Two redaction implementations is how they drift. Both must go through the
    one helper, so a key added to the set covers tunnels and templates alike.
    """
    from app.api.v1.endpoints import vpn_orchestration as vo

    assert "_redact_sensitive(self.config_template)" in _code(
        vo.VPNTunnelTemplateResponse.model_post_init
    )
    assert "_redact_sensitive(self.config_a)" in _code(vo.SiteToSiteTunnelResponse.model_post_init)


async def _save_template(stored: dict, sent: dict) -> dict:
    """What ``PUT /vpn-orchestration/templates/{id}`` stores for ``sent``."""
    from types import SimpleNamespace
    from unittest.mock import AsyncMock, MagicMock
    from uuid import uuid4

    from app.api.v1.endpoints import vpn_orchestration as vo

    template = SimpleNamespace(
        id=uuid4(), organization_id=uuid4(), name="t", vpn_type="wireguard",
        topology="point_to_point", config_template=stored, default_subnets=[],
        mtu=None, mss_clamp=None, created_at=None, updated_at=None,
    )  # fmt: skip
    found = MagicMock()
    found.scalar_one_or_none.return_value = template
    db = SimpleNamespace(
        execute=AsyncMock(return_value=found), commit=AsyncMock(), refresh=AsyncMock()
    )
    reply = await vo.update_template(
        template.id,
        vo.VPNTunnelTemplateUpdate(config_template=sent),
        db=db,
        user=SimpleNamespace(organization_id=template.organization_id),
    )
    assert "real-" not in str(reply.config_template)
    return template.config_template


async def test_a_template_saved_as_it_was_read_keeps_its_secrets() -> None:
    """E325: the reply shows "***" for each secret, and saving an edit stored that as the
    pre-shared key, which the next tunnel was then pushed with."""
    stored = {
        "server": {"port": 51820, "privkey": "real-key"},
        "peers": [
            {"name": "a", "psk": "real-a", "keepalive": 25},
            {"name": "b", "psk": "real-b", "keepalive": 25},
        ],
        "password": "real-pw",
    }
    shown = _template_response(stored).config_template
    assert "real-" not in str(shown)

    shown["server"]["port"] = 51999
    shown["peers"][1]["keepalive"] = 30
    shown["password"] = "real-new"
    saved = await _save_template(stored, shown)

    assert saved == {
        "server": {"port": 51999, "privkey": "real-key"},
        "peers": [
            {"name": "a", "psk": "real-a", "keepalive": 25},
            {"name": "b", "psk": "real-b", "keepalive": 30},
        ],
        "password": "real-new",
    }


@pytest.mark.parametrize("sent", [None, "***"], ids=["as-shown", "as-shown-before"])
async def test_a_template_with_an_empty_secret_can_be_saved(sent: str | None) -> None:
    """E325: a secret that is null was shown as "***" like a set one, and the template
    saved exactly as it was read was refused."""
    stored = {
        "server": {"port": 51820, "privkey": None, "password": "real-pw"},
        "peers": [{"name": "a", "preshared_key": None, "psk": "real-a", "keepalive": 25}],
        "note": None,
    }
    shown = _template_response(stored).config_template
    assert shown == {
        "server": {"port": 51820, "privkey": None, "password": "***"},
        "peers": [{"name": "a", "preshared_key": None, "psk": "***", "keepalive": 25}],
        "note": None,
    }

    shown["server"]["privkey"] = shown["peers"][0]["preshared_key"] = sent
    shown["peers"][0]["keepalive"] = 30
    saved = await _save_template(stored, shown)

    assert saved == {**stored, "peers": [{**stored["peers"][0], "keepalive": 30}]}


@pytest.mark.parametrize("server", [{}, {"mtu": None}], ids=["nothing-stored", "never-hidden"])
async def test_an_empty_secret_is_not_the_same_as_none(server: dict) -> None:
    """E325, the control."""
    field = "mtu" if server else "privkey"
    detail = await _refused({"server": server}, {"server": {field: "***"}})
    assert f"config_template.server.{field} " in detail


async def test_a_removed_list_entry_does_not_hand_its_secret_to_the_next() -> None:
    """E325: the first peer is taken out; the second keeps its own key."""
    stored = {"peers": [{"name": "a", "psk": "real-a"}, {"name": "b", "psk": "real-b"}]}
    shown = _template_response(stored).config_template

    saved = await _save_template(stored, {"peers": shown["peers"][1:]})

    assert saved == {"peers": [{"name": "b", "psk": "real-b"}]}


_PEERS = [
    {"name": "a", "endpoint": "192.0.2.1:51820", "psk": "real-a", "keepalive": 25},
    {"name": "b", "endpoint": "192.0.2.2:51820", "psk": "real-b", "keepalive": 25},
]


async def _refused(stored: dict, sent: dict) -> str:
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as refused:
        await _save_template(stored, sent)
    assert refused.value.status_code == 422
    assert "real-" not in refused.value.detail
    return refused.value.detail


@pytest.mark.parametrize(
    "others",
    [[], [{"name": "c", "psk": "real-c"}]],
    ids=["one-removed", "one-removed-one-added"],
)
@pytest.mark.parametrize(
    "edit",
    [{"keepalive": 30}, {"endpoint": "192.0.2.9:51820"}, {"name": "b2"}],
    ids=["settings", "endpoint", "name"],
)
async def test_an_edited_entry_keeps_its_own_secret(others: list, edit: dict) -> None:
    """E325: peer a is taken out and b edited. In a list as long as before b got a's key by
    its place; in a shorter one "***" was stored as its key."""
    shown = _template_response({"peers": _PEERS}).config_template["peers"]

    saved = await _save_template({"peers": _PEERS}, {"peers": [{**shown[1], **edit}, *others]})

    assert saved == {"peers": [{**_PEERS[1], **edit}, *others]}


async def test_entries_that_look_alike_keep_their_order() -> None:
    """E325: nothing tells the two apart but their order, and neither was touched."""
    stored = {"peers": [{"psk": "real-1"}, {"psk": "real-2"}], "server": {"port": 1}}
    shown = _template_response(stored).config_template

    saved = await _save_template(stored, {**shown, "server": {"port": 2}})

    assert saved == {**stored, "server": {"port": 2}}


@pytest.mark.parametrize(
    ("stored", "sent", "field"),
    [
        (
            [{"psk": "real-1", "keepalive": 1}, {"psk": "real-2", "keepalive": 1}],
            [{"psk": "***", "keepalive": 1}, {"psk": "***", "keepalive": 2}],
            "peers[0].psk",
        ),
        (_PEERS, [{"name": "c", "psk": "***"}], "peers[0].psk"),
        (
            _PEERS,
            [{**_PEERS[0], "psk": "***"}, {**_PEERS[0], "name": "copy", "psk": "***"}],
            "peers[1].psk",
        ),
        (_PEERS, [{**_PEERS[1], "name": "a", "psk": "***"}], "peers[0].psk"),
        ([], [{"name": "a", "psk": "***"}], "peers[0].psk"),
        ([{"name": "a", "psk": "***"}], [{"name": "a", "psk": "***"}], "peers[0].psk"),
        (_PEERS, [{**_PEERS[0], "psk": "real-new", "keepalive": "***"}], "peers[0].keepalive"),
    ],
    ids=[
        "alike-one-edited", "unknown", "copied", "two-names", "nothing-stored",
        "lost-already", "never-hidden",
    ],
)  # fmt: skip
async def test_a_hidden_value_of_no_certain_entry_is_refused(stored, sent, field) -> None:
    """E325: neither "***" nor another peer's key is stored; the reply names the field."""
    assert f"config_template.{field} " in await _refused({"peers": stored}, {"peers": sent})


async def test_a_hidden_value_moved_to_another_field_is_refused() -> None:
    """E325."""
    stored = {"server": {"privkey": "real-key"}}
    detail = await _refused(stored, {"server": {"privkey": "real-new"}, "peer": {"psk": "***"}})
    assert "config_template.peer.psk " in detail


async def test_a_new_template_with_hidden_values_is_refused() -> None:
    """E325: a copy of one that was read. Nothing is stored that "***" could stand for."""
    from types import SimpleNamespace
    from uuid import uuid4

    from fastapi import HTTPException

    from app.api.v1.endpoints import vpn_orchestration as vo

    with pytest.raises(HTTPException) as refused:
        await vo.create_template(
            vo.VPNTunnelTemplateCreate(
                name="copy", vpn_type="wireguard", config_template={"server": {"privkey": "***"}}
            ),
            db=SimpleNamespace(),
            user=SimpleNamespace(id=uuid4(), organization_id=uuid4()),
        )

    assert refused.value.status_code == 422
    assert "config_template.server.privkey " in refused.value.detail


def test_an_empty_template_does_not_blow_up() -> None:
    assert _template_response({}).config_template == {}


# ── 2. the plaintext .ovpn ───────────────────────────────────────


# The PEM markers are assembled at runtime instead of written as literals.
# release.py's scrub-check greps the flattened tree for a BEGIN/END PRIVATE KEY
# pair and fails the release on a hit. It cannot tell a four-character fixture
# from a real leak, and it is right not to try -- so this fixture must not spell
# the marker out, or it blocks every future release.
_DASHES = "-" * 5
PRIVATE_KEY_LABEL = "PRIVATE KEY"


def _pem(label: str, body: str) -> str:
    return f"{_DASHES}BEGIN {label}{_DASHES}\n{body}\n{_DASHES}END {label}{_DASHES}\n"


OVPN = (
    "client\nremote vpn.example.com 1194 udp\n"
    f"<ca>\n{_pem('CERTIFICATE', 'MIIC')}</ca>\n"
    f"<key>\n{_pem(PRIVATE_KEY_LABEL, 'MIIE')}</key>\n"
)


def test_the_site_import_encrypts_the_config() -> None:
    """
    The regression. The connection endpoint encrypted this column; the site
    import wrote the raw text of a file that contains a private key.
    """
    from app.services import brain_vpn

    src = _code(brain_vpn)
    assert "openvpn_config_content=encrypt_credential(config_content)" in src
    assert "vpn_config.openvpn_config_content = encrypt_credential(config_content)" in src
    assert "openvpn_config_content=config_content" not in src


def test_the_connection_endpoint_still_encrypts() -> None:
    """The path that was always right, pinned so the two stay consistent."""
    from app.api.v1.endpoints import vpn as vpn_api

    assert "encrypt_credential(data.openvpn_config_content)" in _code(vpn_api)


def test_the_cert_scanner_decrypts_before_parsing() -> None:
    """
    The reader that would have broken silently. Encrypting the write without
    this leaves certificate-expiry monitoring finding no PEMs and nobody
    warned before a site's VPN cert expires.
    """
    from app.services.vpn_cert_lifecycle import VPNCertLifecycleService

    code = _code(VPNCertLifecycleService._extract_certs_for_config)
    assert "_decrypted_config(cfg.openvpn_config_content)" in code


def test_the_cert_scanner_still_reads_a_legacy_plaintext_row() -> None:
    """
    Rows written before this fix are plaintext and no migration rewrites them.
    Failing them would turn a secrets bug into a monitoring outage.
    """
    from app.services.vpn_cert_lifecycle import VPNCertLifecycleService

    assert VPNCertLifecycleService._decrypted_config(OVPN) == OVPN


def test_the_cert_scanner_reads_an_encrypted_row() -> None:
    from app.services.vpn_cert_lifecycle import VPNCertLifecycleService

    sealed = encrypt_credential(OVPN)
    assert is_encrypted(sealed)
    assert VPNCertLifecycleService._decrypted_config(sealed) == OVPN


def test_the_scanner_still_finds_the_certificate_after_a_round_trip() -> None:
    """End to end: encrypt, decrypt, and the PEM extraction still works."""
    from app.services.vpn_cert_lifecycle import VPNCertLifecycleService

    svc = VPNCertLifecycleService.__new__(VPNCertLifecycleService)
    plain = VPNCertLifecycleService._decrypted_config(encrypt_credential(OVPN))
    assert plain is not None
    assert svc._extract_pem_from_ovpn(plain), "no PEM found after the round trip"


def test_an_undecryptable_row_is_skipped_not_crashed() -> None:
    from app.services.vpn_cert_lifecycle import VPNCertLifecycleService

    assert VPNCertLifecycleService._decrypted_config(None) is None


def test_the_round_trip_preserves_the_private_key() -> None:
    """The thing actually being protected."""
    assert "BEGIN PRIVATE KEY" in decrypt_credential(encrypt_credential(OVPN))


# ── 3. the fake Tailscale disconnect ─────────────────────────────


def test_the_tailscale_action_calls_the_real_service() -> None:
    from app.api.v1.endpoints import vpn as vpn_api

    code = _code(vpn_api.connection_action)
    assert "Tailscale managed at system level" not in code, (
        "disconnect still returns a hard-coded success while the node stays up"
    )
    assert "setup.disconnect()" in code
    assert "setup.reconnect(" in code


def test_reconnect_re_passes_the_netfilter_mode() -> None:
    """
    The endpoint resolves the NetBird-coexistence netfilter mode and hands it
    to ``reconnect``, which applies it with ``tailscale set`` on top of the
    node's kept preferences: a NetBird connection added after the login still
    gets --netfilter-mode=off, without which the two overlays fight over
    100.64.0.0/10. (``reconnect`` no longer runs ``up --reset``, which wiped
    every unspecified preference; see test_tailscale_reconnect_keeps_prefs.py.)
    The resolver for it already lives in this module.
    """
    from app.api.v1.endpoints import vpn as vpn_api

    code = _code(vpn_api.connection_action)
    assert "_resolve_tailscale_netfilter_mode(session, org_id)" in code


def test_the_status_write_is_still_gated_on_success() -> None:
    """
    The half that turned an inert call into a misleading one: a hard-coded
    success meant the row was ALWAYS marked disconnected. With a real result,
    a failed disconnect must leave the status alone.
    """
    from app.api.v1.endpoints import vpn as vpn_api

    code = _code(vpn_api.connection_action)
    assert 'if action_result.get("success"):' in code
    assert code.index('if action_result.get("success"):') < code.index("await _record_user_action(")


def test_the_staged_overlay_path_was_always_right() -> None:
    """Premise: the capability existed and one caller already used it."""
    from app.services import adapter_overlay_vpn

    code = _code(adapter_overlay_vpn)
    assert "TailscaleSetupService().disconnect()" in code
    assert "TailscaleSetupService().reconnect()" in code


# ── 4. the AI bridge site grant ──────────────────────────────────


def test_the_ai_bridge_threads_the_site_grant() -> None:
    """
    The regression. The same Fabric operations, reached through the AI
    assistant instead of the API, ran with no site restriction at all.
    """
    from app.core.fabric import ai_bridge

    assert "accessible_site_ids=" in _code(ai_bridge._make_handler)


async def test_it_only_restricts_a_site_limited_caller(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    An org admin has no grant rows; passing an empty set for them would be
    fail-closed to nothing and break Fabric for the people who use it most.
    """
    from app.core.fabric import ai_bridge
    from app.core.fabric.executor import operation_executor

    given: list[object] = []

    async def _execute(_op: object, ctx: Any) -> SimpleNamespace:
        given.append(ctx.accessible_site_ids)
        return SimpleNamespace(to_dict=dict)

    monkeypatch.setattr(operation_executor, "execute", _execute)
    run = ai_bridge._make_handler(SimpleNamespace(op_id="test.op"))
    org, site = uuid.uuid4(), uuid.uuid4()
    admin = SimpleNamespace(
        organization_id=org, id=uuid.uuid4(), is_site_limited=False, accessible_site_ids=set()
    )
    limited = SimpleNamespace(
        organization_id=org,
        id=uuid.uuid4(),
        is_site_limited=True,
        accessible_site_ids={site},
    )

    await run(admin, None)
    await run(limited, None)

    assert given == [None, {site}]


def test_the_http_path_still_threads_it() -> None:
    """The reference implementation. If it changes, the bridge follows."""
    from app.api.v1.endpoints import fabric

    assert "accessible_site_ids=" in _code(fabric.invoke_operation)


def test_the_context_field_means_unrestricted_when_none() -> None:
    """
    Premise, and why omitting it was a hole rather than a default: None is
    documented as "unrestricted", not "deny".
    """
    from app.core.fabric.execution import OperationContext

    doc = inspect.getsource(OperationContext)
    assert "None = unrestricted" in doc


NATIVE_TEMPLATE = {
    "server": {"name": "wg0", "privkey": "owned-privkey", "pubkey": "public-ok"},
    "peer": {"name": "b", "psk": "owned-psk", "pubkey": "peer-public"},
    "presharedKey": "owned-camel-psk",
    "PrivateKey": "owned-pascal-key",
    "tunnel_address": "10.9.0.1/30",
}


def _tunnel_response(config: dict):
    from uuid import uuid4

    from app.api.v1.endpoints.vpn_orchestration import SiteToSiteTunnelResponse

    return SiteToSiteTunnelResponse(
        id=uuid4(),
        organization_id=uuid4(),
        site_a_id=uuid4(),
        site_b_id=uuid4(),
        config_a=config,
        config_b={"servers": [config]},
    )


def test_native_wireguard_secrets_never_leave_a_template_or_tunnel() -> None:
    """Fails on the old six-name redactor: OPNsense ``privkey`` / ``psk`` and the
    camelCase aliases came back to any vpn:read caller."""
    template = _template_response(dict(NATIVE_TEMPLATE)).config_template
    tunnel = _tunnel_response(dict(NATIVE_TEMPLATE))
    for body in (template, tunnel.config_a, tunnel.config_b):
        assert "owned-" not in repr(body), body
    assert template["server"]["pubkey"] == "public-ok"
    assert template["tunnel_address"] == "10.9.0.1/30"
    assert tunnel.config_b["servers"][0]["peer"]["pubkey"] == "peer-public"


@pytest.mark.parametrize(("level", "refused"), [("read", True), ("write", False)])
async def test_a_template_of_everyone_is_not_changed_with_grants_that_only_read(
    level: str, refused: bool, db_session
) -> None:
    """E1342: every tunnel made from a template takes its settings, on any site. A site
    administrator with read access everywhere changed one; a connection was refused them."""
    from uuid import uuid4

    from fastapi import HTTPException

    from app.api.v1.endpoints import vpn_orchestration as vo
    from app.core.dependencies import DEFAULT_ROLE_PERMISSIONS, CurrentUser
    from app.models.core import Organization, Site, User

    org = Organization(name="vpn", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    user = User(
        email=f"{uuid4().hex}@example.invalid",
        username=uuid4().hex,
        hashed_password="x",
        organization_id=org.id,
        role="site_admin",
        is_active=True,
    )
    db_session.add_all([site, user])
    await db_session.commit()
    who = CurrentUser(
        user,
        permissions=DEFAULT_ROLE_PERMISSIONS["site_admin"],
        accessible_site_ids={site.id},
        site_access_levels={site.id: level},
    )
    body = vo.VPNTunnelTemplateCreate(name="t", vpn_type="wireguard", config_template={})
    if refused:
        for call in (
            vo.create_template(body, db_session, who),
            vo.update_template(uuid4(), vo.VPNTunnelTemplateUpdate(name="x"), db_session, who),
        ):
            with pytest.raises(HTTPException) as answer:
                await call
            assert answer.value.status_code == 403
        return
    made = await vo.create_template(body, db_session, who)
    changed = await vo.update_template(
        made.id, vo.VPNTunnelTemplateUpdate(name="x"), db_session, who
    )
    assert changed.name == "x"
