# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A push to a side of a site-to-site WireGuard tunnel that a gateway has already, and the
undo of a push, for a gateway that saves a change first and puts it in effect with an apply
of its own (OPNsense, pfSense). RouterOS takes each write at once: ``MikroTikAdapter``.

Every push deleted the side an earlier one had made and made a new one (E1065): peers,
addresses and a preshared key set by hand went with it, an interface assigned to the
tunnel lost it, and the undo of a push took away a side that had worked before.

The private key a side had before a push is kept in memory only, for the undo: it is in no
log, answer or text.
"""

from __future__ import annotations

import contextlib
import ipaddress
import logging
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, ClassVar

from app.adapters.apply_context import putting_back, writes_taken
from app.adapters.base import OUTCOME_UNKNOWN, AdapterResult
from app.adapters.exceptions import (
    AdapterError,
    AdapterOutcomeUnknownError,
    AdapterReadOnlyError,
)
from app.adapters.wireguard_link import (
    SWITCHED_ON,
    UNSETTLED_SIDE,
    TunnelSide,
    push_unsettled,
    side_name,
    wireguard_public_key,
)
from app.core.redaction import note_sent_secret
from app.core.tls_errors import failure_name
from app.core.url_secrets import exception_text

logger = logging.getLogger(__name__)


class OwnSideError(ValueError):
    """Which tunnel, or which peer on it, FreeSDN made cannot be told; the message says what
    to do."""


class LeftAloneError(AdapterError):
    """The side was left as it is. The text is FreeSDN's own."""


class HalfWrittenError(AdapterOutcomeUnknownError):
    """The gateway changed something, and not what was asked. The text is safe to show."""


@dataclass
class HeldSide:
    """A side as the gateway has it saved. The rows are the gateway's own and may hold the
    tunnel's private key."""

    #: What the gateway calls the tunnel, and FreeSDN's peer on it (None: it has no peer).
    tunnel: str
    peer: str | None
    tunnel_row: Mapping[str, Any] = field(repr=False)
    peer_row: Mapping[str, Any] = field(repr=False)
    #: Every peer on the tunnel.
    peers: frozenset[str]


@dataclass
class SideBefore:
    """What a push changed of a side, for ``undo_vpn_push``."""

    side: TunnelSide
    tunnel: str
    peer: str = ""
    #: The push made the tunnel and its peer.
    made: bool = False
    #: The fields it changed, with the values they had.
    tunnel_values: dict[str, Any] = field(default_factory=dict, repr=False)
    #: None: the push added the peer.
    peer_values: dict[str, Any] | None = field(default=None, repr=False)
    #: Every peer on the tunnel after the push.
    peers: frozenset[str] = frozenset()
    #: What the gateway could not keep on the way, and somebody has to set again.
    lost: list[str] = field(default_factory=list)


def networks(values: Iterable[Any]) -> set[str]:
    """Networks written one way, so that two lists of them can be compared."""
    found = set()
    for text in filter(None, (str(value).strip() for value in values)):
        try:
            found.add(str(ipaddress.ip_network(text, strict=False)))
        except ValueError:
            found.add(text)
    return found


def key_before(private_key: Any, public_key: Any) -> str:
    """The private key a gateway told for a tunnel; "" when it told none, or one that is not
    the tunnel's."""
    try:
        told = wireguard_public_key(str(private_key or "")) == str(public_key or "")
    except ValueError:
        told = False
    return str(private_key) if told else ""


def one_tunnel(
    box: str, rows: list[dict[str, Any]], side: TunnelSide, *, label: str
) -> dict[str, Any] | None:
    """The tunnel an earlier push made, among those a gateway lists: the one with the side's
    name in the field ``label``. None: there is none."""
    found = [row for row in rows if row.get(label) == side.name]
    if len(found) > 1:
        raise OwnSideError(
            f"This {box} has {len(found)} WireGuard tunnels called {side.name}, and FreeSDN "
            "cannot tell which one is its own, so nothing was pushed. Rename or remove the "
            "ones that FreeSDN did not make"
        )
    return found[0] if found else None


def own_peer(
    box: str,
    on_it: list[dict[str, Any]],
    side: TunnelSide,
    *,
    label: str,
    key: str,
    loose: Iterable[dict[str, Any]] = (),
) -> dict[str, Any] | None:
    """The peer an earlier push made, among the peers ``on_it`` (on the side's tunnel): the
    one with the side's name in the field ``label``, else the one with the other side's
    public key (``key``), else one of ``loose``, the peers with that name that are on no
    tunnel. None: the tunnel has no peer."""
    named = [row for row in on_it if row.get(label) == side.name]
    mine = named or [row for row in on_it if row.get(key) == side.peer_public_key] or list(loose)
    if len(mine) == 1 or not (mine or on_it):
        return mine[0] if mine else None
    raise OwnSideError(
        f"FreeSDN cannot tell which peer of the WireGuard tunnel {side.name} on this {box} is "
        "its own, so nothing was pushed. Remove the peers there that are not used, or call "
        f"the peer that is the other gateway {side.name}; FreeSDN overwrites the key and the "
        "addresses of the peer with that name, so give it to no other"
    )


async def _turn_still_held() -> None:
    """Raise when the gateway's write turn is not this task's any more: its write could then
    meet another push's (E50)."""
    from app.core.device_slot import turn_still_held

    if not await turn_still_held():
        raise LeftAloneError(
            "the gateway's write turn ended before the undo was done; nothing more was changed"
        )


class SideInPlace:
    """The pushes and undos of a gateway that has the side already. The gateway's adapter
    says how it reads and writes one."""

    #: The gateway's name in the answers, and its field for a tunnel's private key.
    _side_box: ClassVar[str]
    _side_key: ClassVar[str]

    host: str
    _sides_before: dict[str, SideBefore]

    # ---- the gateway's own part ----------------------------------------------

    async def _held_side(self, side: TunnelSide) -> HeldSide | None:
        """The side as the gateway has it saved now; None: no tunnel of it. Raises
        ``OwnSideError``."""
        raise NotImplementedError

    def _tunnel_change(self, held: HeldSide, side: TunnelSide) -> dict[str, Any]:
        """What a push changes of the tunnel. The private key is in it only when the tunnel
        has another one, told by its public key."""
        raise NotImplementedError

    def _peer_change(self, held: HeldSide, side: TunnelSide) -> dict[str, Any]:
        """What a push changes of FreeSDN's peer; a whole new peer when there is none."""
        raise NotImplementedError

    def _values_before(self, row: Mapping[str, Any], change: Mapping[str, Any]) -> dict[str, Any]:
        """What ``change`` replaces in ``row``, as the gateway takes it back. A private key
        that the gateway did not tell is ""."""
        raise NotImplementedError

    async def _save_tunnel(self, tunnel: str, values: dict[str, Any]) -> None:
        raise NotImplementedError

    async def _save_peer(
        self, tunnel: str, peer: str | None, values: dict[str, Any], lost: list[str]
    ) -> str:
        """Change ``peer``, or add one (None); what the gateway calls it afterwards. ``lost``
        gets what the change could not keep (``SideBefore.lost``)."""
        raise NotImplementedError

    async def _drop_peer(self, tunnel: str, peer: str) -> None:
        raise NotImplementedError

    async def _apply_side(self) -> None:
        raise NotImplementedError

    async def _remove_pushed(
        self, device_id: str, tunnel_id: str, before: SideBefore
    ) -> AdapterResult:
        """Remove the side that a push made."""
        raise NotImplementedError

    def _side_pushed(
        self, side: TunnelSide, tunnel: str, peer: str, done: str, replaced: list[str]
    ) -> AdapterResult:
        """The answer of a push that is done."""
        raise NotImplementedError

    # ---- a push ----------------------------------------------------------------

    async def _change_side(self, held: HeldSide, side: TunnelSide) -> AdapterResult:
        """Push ``side`` to the tunnel an earlier push made and to the peer that push made
        there, by saving what differs and applying it. What was set by hand on them stays.

        Nothing runs until the apply. When the tunnel is refused after the peer was saved,
        the peer gets its old values back; when an answer is lost, nothing more is sent and
        the side has to be checked. The apply is sent with nothing to change too: an earlier
        push may have saved the side without getting it applied."""
        on_tunnel = self._tunnel_change(held, side)
        on_peer = self._peer_change(held, side)
        added = held.peer is None
        before = SideBefore(
            side,
            held.tunnel,
            tunnel_values=self._values_before(held.tunnel_row, on_tunnel),
            peer_values=None if added else self._values_before(held.peer_row, on_peer),
        )
        note_sent_secret(before.tunnel_values.get(self._side_key))
        taken = writes_taken()
        try:
            before.peer = held.peer or ""
            if on_peer:
                before.peer = await self._save_peer(held.tunnel, held.peer, on_peer, before.lost)
        except Exception as exc:  # noqa: BLE001 - the answer names it
            return self._side_not_changed(exc, before.lost)
        before.peers = (held.peers - {held.peer or ""}) | {before.peer}
        with_peer = writes_taken()
        try:
            if on_tunnel:
                await self._save_tunnel(held.tunnel, on_tunnel)
        except Exception as exc:  # noqa: BLE001 - the answer names it
            if on_peer and not push_unsettled(exc, made=False):
                # A write the gateway took of a save it refused is not put back: it counts.
                alone = writes_taken() == with_peer
                try:
                    with putting_back(taken) if alone else contextlib.nullcontext():
                        await self._peer_as_before(before)
                except HalfWrittenError as half:  # the peer may be gone
                    return self._side_not_changed(exc, before.lost, f"; {exception_text(half)}")
                except Exception:  # noqa: BLE001 - said in the answer
                    kept = "; its peer kept the new values"
                    return self._side_not_changed(exc, before.lost, kept)
            return self._side_not_changed(exc, before.lost)
        try:
            await self._apply_side()
        except Exception as exc:  # noqa: BLE001 - the answer names it
            saved = "; the change is saved there, and may not be in effect"
            return self._side_not_changed(exc, before.lost, saved if on_peer or on_tunnel else "")
        self._sides_before[side.name] = before
        changed = on_peer or on_tunnel
        done = "changed in place" if changed else "had all of this already"
        answer = self._side_pushed(side, held.tunnel, before.peer, done, [])
        if "enabled" in on_tunnel or ("enabled" in on_peer and not added):
            answer.message = f"{answer.message}; {SWITCHED_ON}"
        answer.message = f"{answer.message}{_said(before.lost)}"
        return answer

    def _side_not_changed(self, exc: Exception, lost: list[str], left: str = "") -> AdapterResult:
        """The answer of a push that did not change a side in place. ``lost``:
        ``SideBefore.lost``; ``left``: what it left behind."""
        logger.error("%s %s: WireGuard tunnel push failed", self._side_box, self.host, exc_info=exc)
        if isinstance(exc, AdapterReadOnlyError) and not left:
            return AdapterResult.fail(exception_text(exc), error_code="READ_ONLY")
        failure = f"{self._side_box} did not take the tunnel ({_why(exc)}){left}"
        if left or push_unsettled(exc, made=False):
            return AdapterResult.fail(
                failure + _said(lost) + UNSETTLED_SIDE, error_code=OUTCOME_UNKNOWN
            )
        before = "has its values back" + _said(lost) if lost else "is as it was"
        return AdapterResult.fail(
            f"{failure}; the side pushed before {before}", error_code="WIREGUARD_PUSH_FAILED"
        )

    async def _peer_as_before(self, before: SideBefore) -> None:
        """Give FreeSDN's peer on a side the values it had, or remove one the push added."""
        if before.peer_values is None:
            await _turn_still_held()
            await self._drop_peer(before.tunnel, before.peer)
        elif before.peer_values:
            await _turn_still_held()
            await self._save_peer(before.tunnel, before.peer, before.peer_values, before.lost)

    # ---- its undo ----------------------------------------------------------------

    def undo_ends_the_side(self, tunnel_id: str) -> bool:
        """Whether :meth:`undo_vpn_push` takes the tunnel's side down: the push made it or its
        peer, or switched one of them on."""
        before = self._sides_before.get(side_name(tunnel_id))
        if before is None or before.made or before.peer_values is None:
            return True
        return "enabled" in before.tunnel_values or "enabled" in before.peer_values

    async def undo_vpn_push(self, device_id: str, tunnel_id: str) -> AdapterResult:
        """Take back what this object's last ``push_vpn_config`` of the tunnel changed: a side
        that was there before gets its values back, its private key too, and only a side that
        the push made is removed."""
        name = side_name(tunnel_id)
        before = self._sides_before.pop(name, None)
        if before is None:
            return AdapterResult.fail(
                "FreeSDN does not know what this side was before the push; it was left alone",
                error_code="WIREGUARD_UNDO_FAILED",
            )
        if before.made:
            return await self._remove_pushed(device_id, tunnel_id, before)
        sent = False
        try:
            if before.tunnel_values or before.peer_values != {}:
                await self._still_as_pushed(before)
                if before.tunnel_values:
                    if before.tunnel_values.get(self._side_key) == "":
                        raise LeftAloneError(
                            "FreeSDN could not read the key this side had before the push, so "
                            "the side was left as it was pushed"
                        )
                    note_sent_secret(before.tunnel_values.get(self._side_key))
                    await _turn_still_held()
                    await self._save_tunnel(before.tunnel, before.tunnel_values)
                    sent = True
                await self._peer_as_before(before)
                sent = True
                await self._apply_side()
        except Exception as exc:  # noqa: BLE001 - the answer names it
            # Its name only: the request may have held the key the side had.
            why = _why(exc)
            logger.warning("%s %s: tunnel push not undone (%s)", self._side_box, self.host, why)
            failure = f"{self._side_box} did not take the side back as it was ({why})"
            failure += _said(before.lost)
            if sent or push_unsettled(exc, made=False):
                return AdapterResult.fail(failure + UNSETTLED_SIDE, error_code=OUTCOME_UNKNOWN)
            return AdapterResult.fail(failure, error_code="WIREGUARD_UNDO_FAILED")
        again = "has its values from before this push again" + _said(before.lost)
        # ``put_back``: read from the change's record (``other_side_left_on``).
        return AdapterResult.ok(
            data={"put_back": True},
            message=f"The side {name} {again if before.lost else 'is as it was before this push'}",
        )

    async def _still_as_pushed(self, before: SideBefore) -> None:
        """Raise unless the tunnel and FreeSDN's peer on it are as the push left them, with no
        peer added or gone: what somebody set by hand since is not written over, and a peer
        added since has the key this push gave the tunnel."""
        side = before.side
        try:
            held = await self._held_side(side)
        except OwnSideError:
            held = None
        if (
            held is None
            or (held.tunnel, held.peer, held.peers) != (before.tunnel, before.peer, before.peers)
            or self._tunnel_change(held, side)
            or self._peer_change(held, side)
        ):
            raise LeftAloneError("the side was changed after this push, and was left alone")


def _said(lost: list[str]) -> str:
    return "".join(f"; {what}" for what in dict.fromkeys(lost))


def _why(exc: Exception) -> str:
    """A failure's own words when they are FreeSDN's, else its name only."""
    own = isinstance(exc, (LeftAloneError, HalfWrittenError))
    return exception_text(exc) if own else failure_name(exc)
