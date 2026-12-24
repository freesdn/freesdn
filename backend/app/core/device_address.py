# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A controller's host, typed as an address (``https://10.0.0.5:8443``).

A controller has a host, a port and an SSL switch of its own, and most adapters build
``scheme://host:port`` from them: a host with its own scheme became
``https://https://10.0.0.5:443``, which no request can reach. Every save and test takes
such an address apart here (:func:`saved_address`), and an adapter built from a row that
was saved before gets the parts as well (:func:`address_for_adapter`).

A stored address is reached as it always was, and for an Omada address with a scheme and
no port that is two ways. The poll, the connection test and the device pages send to the
address itself, on the scheme's own port (:func:`reached_address`). The live pages and the
staged changes send to its resolved IP address, with the port field and the SSL switch
(:func:`live_address`). ``https://10.0.0.5`` stored with 8043 is polled on 443 and has its
pages on 8043, and either may be the one that works, so both stay until a person changes
the host, the port or the SSL switch: that save stores one address for both
(:func:`edited_address`).
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Sequence
from typing import Any, NamedTuple
from urllib.parse import urlsplit

from app.core import security_utils
from app.core.device_slot import normalize_host
from app.core.url_host import url_host

#: Adapters that connect to an address with a scheme as it is, and leave the port field
#: and the SSL switch unread then.
_READ_A_WHOLE_ADDRESS = frozenset({"omada", "tplink_omada", "hikvision"})

#: Of those, the ones whose port field goes into an address that names no port, when it is
#: saved: an Omada controller listens on 8043, and ``https://10.0.0.5`` saved with that
#: number beside it was polled on 443.
_PORT_FIELD_COUNTS = frozenset({"omada", "tplink_omada"})

#: Adapters with a cloud of the vendor's own.
_HAS_A_CLOUD = frozenset({"omada", "tplink_omada"})

_HOST_AND_PORT = re.compile(r"(\[[^\[\]]+\]|[^:/@\[\]\s]+):(\d{1,5})")


class Address(NamedTuple):
    """A host, with the port and the scheme named beside it (None: not named)."""

    host: str
    port: int | None = None
    use_ssl: bool | None = None


def split_address(host: str) -> Address:
    """The parts of ``https://10.0.0.5:8443/`` or ``10.0.0.5:8443``. A bare host comes
    back as it is, and so does any text that is no address: the host checks judge it.

    Raises ValueError, never repeating the text (it may hold a login).
    """
    text = host.strip()
    if "://" not in text:
        match = _HOST_AND_PORT.fullmatch(text)
        if match is None:
            return Address(host)
        return Address(match[1].strip("[]"), _port(match[2]))
    parts = urlsplit(text)
    if parts.scheme.lower() not in ("http", "https"):
        raise ValueError("only http:// or https:// may stand before the host")
    if "@" in parts.netloc:
        raise ValueError(_A_LOGIN)
    if not parts.hostname:
        raise ValueError("the address names no host")
    try:
        port = parts.port
    except ValueError:
        raise ValueError(_BAD_PORT) from None
    named = None if port is None else _port(port)
    return Address(parts.hostname, named, parts.scheme.lower() == "https")


_A_LOGIN = "enter the host without a login; the login has its own fields"
_BAD_PORT = "the port in the host is not a port number (1 to 65535)"


def _port(value: str | int) -> int:
    port = int(value)
    if not 1 <= port <= 65535:
        raise ValueError(_BAD_PORT)
    return port


def reached_address(adapter_id: str, host: str, port: int | None, use_ssl: bool | None) -> Address:
    """Where a stored controller's requests go. The port in the host counts before the
    port field (it was typed for this box); the SSL switch counts before the scheme, so
    a login never goes out in clear while the switch says SSL."""
    own = split_address(host)
    if own.use_ssl is not None and adapter_id.lower() in _READ_A_WHOLE_ADDRESS:
        return Address(own.host, own.port or (443 if own.use_ssl else 80), own.use_ssl)
    return Address(own.host, own.port or port, use_ssl)


def live_address(adapter_id: str, host: str, port: int | None, use_ssl: bool | None) -> Address:
    """The port and SSL setting for a page's live read or a staged change of a stored
    controller. They connect to the resolved IP address, which has neither scheme nor port,
    so the port field and the SSL switch say them, unless the address names a port itself.
    With SSL on they do so for ``http://`` too, which was never sent there in clear. (An
    Omada address with a scheme and verified SSL is not resolved, and is used as it is.)"""
    own = split_address(host)
    reached = reached_address(adapter_id, host, port, use_ssl)
    if own.port is None or (use_ssl and not reached.use_ssl):
        return Address(own.host, port, use_ssl)
    return reached


def address_for_adapter(
    adapter_id: str, host: str, settings: dict[str, Any]
) -> tuple[str, dict[str, Any]]:
    """The host and settings to build an adapter with, for a host as it is stored."""
    if not host or ("://" in host and adapter_id.lower() in _READ_A_WHOLE_ADDRESS):
        return host, settings
    own = split_address(host)
    if own.port is not None:
        settings = {**settings, "port": own.port}
    return own.host, settings


def address_with_host(address: str, host: str) -> str:
    """``address`` with ``host`` (its own, resolved) in place of the one it names: a bare
    host is replaced, an address kept whole keeps its scheme, port and path."""
    own = split_address(address)
    if own.use_ssl is None:
        return host
    port = f":{own.port}" if own.port else ""
    path = urlsplit(address.strip()).path.rstrip("/")
    return f"{'https' if own.use_ssl else 'http'}://{url_host(host)}{port}{path}"


def host_addresses(host: str | None) -> list[str]:
    """The addresses behind a typed host: itself for an address, what its name resolves to
    now, nothing for a name without one. Looks the name up, so async callers run it in a
    thread (``app/services/public_host.py`` ``look_up``)."""
    try:
        # The host a URL built from it names: "8.8.8.8/" looked up as a name has no address,
        # and its login goes to 8.8.8.8. An IPv6 address loses its brackets here.
        name = normalize_host(host) or ""
        try:
            return [str(ipaddress.ip_address(name))]
        except ValueError:
            return security_utils._resolve_hostname(name) if name else []
    except ValueError:
        return []


def public_addresses(addresses: Iterable[str]) -> list[str]:
    """Those of ``addresses`` that are on the internet (F1).

    A saved controller, gateway or PBX sends its login to its host on every later test,
    sync and change, so a host on the internet is asked about where it is typed or saved
    (``app/services/public_host.py``), not at each of those requests. Every address of a
    NAME counts: each later connection looks it up again, and one with a private and a
    public address was judged by whichever came first (E781).
    """
    return [a for a in dict.fromkeys(addresses) if not security_utils.is_private_ip(a)]


def in_the_vendors_cloud(adapter_id: str | None, connection_mode: str | None) -> bool:
    """Whether a controller is reached at the vendor's own address and never at its host.

    Only Omada has such a cloud: the mode, sent with another type, took a login to a public
    host past the question (E831). Compared as the adapters do: "Cloud" is no cloud."""
    return connection_mode == "cloud" and (adapter_id or "").lower() in _HAS_A_CLOUD


def pinned_device_host(host: str, addresses: Sequence[str] | None = None) -> str:
    """The checked address to reach a device at (``resolve_and_pin_host``).

    A name that only the overlay knows comes back as it is: its proxy looks it up, inside
    the overlay, and it was refused as a name without an address (E829)."""
    from app.core.http_client import overlay_resolves

    name = split_address(host).host.strip("[]")
    try:
        return security_utils.resolve_and_pin_host(name, addresses=addresses)
    except security_utils.HostNotResolvedError:
        if overlay_resolves(name):
            return name
        raise


def _two_schemes(address_ssl: bool) -> ValueError:
    """The address says one scheme and the SSL switch sent with it the other."""
    typed, switch = ("https", "off") if address_ssl else ("http", "on")
    return ValueError(
        f"the host starts with {typed}:// but SSL is {switch}; enter the host alone and "
        "set SSL in its own field"
    )


def _has_path(address: str) -> bool:
    parts = urlsplit(address.strip())
    return bool(parts.path.strip("/") or parts.query or parts.fragment)


def _one_address(address: str, port: int | None, use_ssl: bool) -> Address:
    """An Omada address stored with this port and scheme, so that every connection reads
    the same: taken apart, or whole when it has a path."""
    own = split_address(address)
    if port == 443 and own.port is None and not own.use_ssl and not use_ssl:
        port = 80  # 443 beside http:// is the form's untouched default
    port = port or (443 if use_ssl else 80)
    if not _has_path(address):
        return Address(own.host, port, use_ssl)
    parts = urlsplit(address.strip())._replace(
        scheme="https" if use_ssl else "http", netloc=f"{url_host(own.host)}:{port}"
    )
    return Address(parts.geturl(), port, use_ssl)


def edited_address(adapter_id: str, stored: Address, sent: Address, *, verified: bool) -> Address:
    """What to store for an edit; ``sent`` is what the request says itself (an empty host
    or None: it does not say). ``verified``: the stored controller's certificate is checked.

    An Omada address with a scheme stays as it is stored until its host, port or SSL switch
    is changed: the form sends all three back with every save, that of a new name as well.
    What was changed counts before what the address says.

    Raises ValueError like :func:`saved_address`.
    """
    host = sent.host or stored.host
    if "://" not in host or adapter_id.lower() not in _PORT_FIELD_COUNTS:
        return saved_address(adapter_id, *sent) if sent.host else sent
    sent = sent._replace(host=sent.host.strip())
    if sent.use_ssl and sent.host.lower().startswith("http://"):
        raise _two_schemes(False)
    new_host = host.strip() != stored.host.strip()
    new_port = sent.port not in (None, stored.port)
    new_ssl = sent.use_ssl not in (None, stored.use_ssl)
    if not (new_host or new_port or new_ssl):
        return sent
    own = split_address(host)
    port = sent.port or stored.port
    if own.port is not None and (new_host or not new_port):
        port = own.port
    # With only the port changed, the scheme stays the one both ways used, and SSL where
    # only one of them did. The poll used the address's own; the live pages the switch, but
    # the address's own too with verified SSL, where it is not resolved (live_address).
    use_ssl = own.use_ssl or (stored.use_ssl and not verified and not new_host)
    return _one_address(host, port, bool(sent.use_ssl if new_ssl else use_ssl))


def saved_address(
    adapter_id: str, host: str, port: int | None = None, use_ssl: bool | None = None
) -> Address:
    """What to store for a host as it was typed. ``port`` and ``use_ssl`` are what the
    request says itself (None: it does not say).

    Raises ValueError with the reason when the address and the fields say two things, or
    when the host holds a login: it is shown wherever the controller is.
    """
    if "@" in host:
        raise ValueError(_A_LOGIN)
    if host and not host.strip():
        raise ValueError("the address names no host")
    host = host.strip()
    own = split_address(host)
    if own.use_ssl is not None and adapter_id.lower() in _PORT_FIELD_COUNTS:
        if use_ssl and not own.use_ssl:
            raise _two_schemes(False)
        # Works as it was typed: its scheme, and its port or else the field's.
        return _one_address(host, own.port or port, own.use_ssl)
    if own.use_ssl is not None and adapter_id.lower() in _READ_A_WHOLE_ADDRESS:
        # Hikvision's adapter speaks HTTPS to a whole address alone, so it stays whole.
        return Address(host, port, use_ssl)
    if own.use_ssl is not None and _has_path(host):
        raise ValueError("enter the host name or IP address alone, without a path")
    if own.port is not None and port not in (None, own.port):
        raise ValueError(
            f"the host names port {own.port} but the port field says {port}; enter the "
            "host alone and the port in its own field"
        )
    if own.use_ssl is not None and use_ssl not in (None, own.use_ssl):
        raise _two_schemes(own.use_ssl)
    return Address(
        own.host,
        own.port or port,
        use_ssl if own.use_ssl is None else own.use_ssl,
    )
