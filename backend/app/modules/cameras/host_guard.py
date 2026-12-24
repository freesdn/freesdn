# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Point-of-use check for a camera or NVR host read back from the database.

The create, edit, import and test endpoints validate a host with
``schemas._validate_host_not_ssrf`` (a plain hostname or IP address, never
loopback, link-local or a cloud metadata address). That protects what is
written through those endpoints today. It does not protect a row written before
the check was tightened, or by any other path, and every background task that
contacts a recorder reads ``nvr.ip_address`` straight from the row and pastes it
into an ISAPI or RTSP URL together with the stored login.

So the code that is about to send stored credentials to a stored host checks
that host again, here, with the same validator plus the rule the snapshot path
already applied: the stored camera login is only ever sent to a private
(on-premises) address. ``CameraStreamService._create_camera_adapter`` and the
camera Celery tasks share this one function so the two cannot drift.

The check resolves DNS, so async callers run it in a thread. It returns the
address it accepted, and callers connect to that address rather than the stored
name: handing the name to the transport would resolve it again, and a name that
answered with an allowed address during the check could answer with another one
by the time the login is sent (DNS rebinding).

A host somebody types is judged by :func:`refuse_a_public_camera_host` before its login
is sent in a test or saved: the recorder could be tested and added at a public address,
and was refused at its first read (E791).
"""

from __future__ import annotations

from app.core.device_address import host_addresses, public_addresses

__all__ = ["CameraHostRefused", "check_stored_camera_host", "refuse_a_public_camera_host"]


class CameraHostRefused(ValueError):
    """A camera or NVR host that must not be contacted."""


def _public(host: str) -> CameraHostRefused:
    return CameraHostRefused(
        f"Camera host {host!r} resolves to a PUBLIC address. Cameras and NVRs "
        "must live on a private/on-prem network; FreeSDN refuses to send "
        "camera credentials to a public-internet host. Set the camera's "
        "IP/host to its on-prem (RFC1918) address."
    )


def refuse_a_public_camera_host(host: object) -> None:
    """Raise :class:`CameraHostRefused` for a typed host with a public address.

    Every address of a name counts, as for a controller. A name without an address passes:
    nothing can be sent to it, and it may be known later. Resolves DNS, so async callers
    run it in a thread.
    """
    text = str(host or "").strip()
    if public_addresses(host_addresses(text)):
        raise _public(text)


def check_stored_camera_host(host: object) -> str:
    """Return the IP address to connect to if the stored login may go there.

    An IP literal comes back unchanged. A hostname comes back as the private
    IPv4 address it resolved to and that this check accepted. Adapters paste the
    host into URLs unbracketed, so a hostname is pinned to IPv4 only.

    Raises :class:`CameraHostRefused` when the host is empty, is not a plain
    hostname or IP address, is a loopback, link-local or metadata address, does
    not resolve, resolves to a public address, or (a hostname) has no private
    IPv4 address.
    """
    import ipaddress

    from app.core.security_utils import (
        _resolve_hostname,
        is_private_ip,
        resolve_and_pin_host,
        validate_target_host,
    )
    from app.modules.cameras.schemas import _validate_host_not_ssrf

    text = str(host or "").strip()
    if not text:
        raise CameraHostRefused("No host is stored for this camera or NVR")
    try:
        _validate_host_not_ssrf(text)
        pinned = resolve_and_pin_host(text, allow_private=True)
    except ValueError as exc:
        raise CameraHostRefused(str(exc)) from exc
    if not is_private_ip(pinned):
        raise _public(text)
    try:
        ipaddress.ip_address(text)
    except ValueError:
        pass
    else:
        return pinned
    if ":" not in pinned:
        return pinned
    for candidate in sorted(_resolve_hostname(text)):
        if ":" in candidate or not is_private_ip(candidate):
            continue
        try:
            validate_target_host(candidate, allow_private=True)
        except ValueError:
            continue
        return candidate
    raise CameraHostRefused(
        f"Camera host {text!r} has no private IPv4 address. Store the camera's "
        "IPv4 address instead of its name."
    )
