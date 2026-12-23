# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A certificate that was not accepted is named in a reply, in fixed words (SORT E88).

The failures are made by real handshakes against a local server, not written down, so
the exceptions are the ones the TLS library and the two HTTP clients raise.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import ipaddress
import ssl
from collections.abc import AsyncIterator, Callable
from pathlib import Path

import aiohttp
import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.core.tls_errors import _MAX_LINKS, tls_verify_failure
from app.core.url_secrets import REPLY_TEXT_HIDDEN, exception_text, reply_text

_LOGIN = "https://root:hunter2@10.0.0.5/api"


def _pem(folder: Path, name: str, *, days: tuple[int, int], san: x509.GeneralName) -> Path:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fsdn-test")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + dt.timedelta(days=days[0]))
        .not_valid_after(now + dt.timedelta(days=days[1]))
        .add_extension(x509.SubjectAlternativeName([san]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    path = folder / f"{name}.pem"
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        + cert.public_bytes(serialization.Encoding.PEM)
    )
    return path


Serve = Callable[[Path], "asyncio.Future[int]"]


@pytest.fixture
async def serve() -> AsyncIterator[Serve]:
    servers: list[asyncio.Server] = []

    async def _start(pem: Path) -> int:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(pem)

        async def _close(_reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            writer.close()

        server = await asyncio.start_server(_close, "127.0.0.1", 0, ssl=context)
        servers.append(server)
        return server.sockets[0].getsockname()[1]

    yield _start  # type: ignore[misc]
    for server in servers:
        server.close()


_HERE = x509.IPAddress(ipaddress.ip_address("127.0.0.1"))
_ELSEWHERE = x509.IPAddress(ipaddress.ip_address("192.0.2.9"))


async def _failure(client: str, port: int, trust: Path | None) -> Exception:
    context = ssl.create_default_context(cafile=str(trust) if trust else None)
    url = f"https://127.0.0.1:{port}/"
    with pytest.raises((httpx.ConnectError, aiohttp.ClientConnectorError)) as caught:
        if client == "httpx":
            async with httpx.AsyncClient(verify=context, trust_env=False) as session:
                await session.get(url)
        else:
            async with aiohttp.ClientSession() as session, session.get(url, ssl=context):
                pass
    return caught.value


@pytest.mark.parametrize("client", ["httpx", "aiohttp"])
@pytest.mark.parametrize(
    ("days", "san", "trusted", "reason"),
    [
        ((-1, 30), _HERE, False, "it is self-signed"),
        ((-30, -1), _HERE, True, "it has expired"),
        ((5, 30), _HERE, True, "it is not valid yet"),
        ((-1, 30), _ELSEWHERE, True, "it was issued for another IP address"),
    ],
)
async def test_a_real_handshake_names_the_reason(
    tmp_path: Path,
    serve: Callable,
    client: str,
    days: tuple[int, int],
    san: x509.GeneralName,
    trusted: bool,
    reason: str,
) -> None:
    pem = _pem(tmp_path, "server", days=days, san=san)
    failure = await _failure(client, await serve(pem), pem if trusted else None)

    # Passed as text, it is still hidden whole: the type is what names it.
    assert reply_text(str(failure)) == REPLY_TEXT_HIDDEN
    expected = f"The TLS certificate was not accepted ({reason})."
    assert reply_text(failure) == expected
    assert exception_text(failure) == expected
    # The words stand on their own later, in a record or a longer text.
    assert reply_text(expected) == expected
    assert reply_text(f"Connection failed: {exception_text(failure)}").endswith(expected)


def _verify_error(code: object = 18) -> ssl.SSLCertVerificationError:
    exc = ssl.SSLCertVerificationError(1, "certificate verify failed: self-signed certificate")
    if code is not None:
        exc.verify_code = code  # type: ignore[assignment]
    return exc


def test_an_adapters_wrapped_failure_is_named_without_its_text() -> None:
    try:
        try:
            raise _verify_error()
        except ssl.SSLCertVerificationError as exc:
            raise RuntimeError(f"Cannot reach {_LOGIN}: {exc}") from exc
    except RuntimeError as wrapped:
        shown = reply_text(wrapped)
    assert shown == "The TLS certificate was not accepted (it is self-signed)."


def test_an_exceptions_own_text_is_never_copied() -> None:
    exc = _verify_error("hunter2")
    exc.verify_message = "hunter2"  # type: ignore[misc]
    exc.reason = "hunter2"  # type: ignore[misc]
    assert reply_text(exc) == "The TLS certificate was not accepted (it could not be verified)."


@pytest.mark.parametrize("code", [None, 9999, True])
def test_an_unknown_number_gets_the_general_words(code: object) -> None:
    assert tls_verify_failure(_verify_error(code)) == (
        "The TLS certificate was not accepted (it could not be verified)."
    )


def test_a_text_that_is_shown_anyway_stays_as_it_is() -> None:
    try:
        raise ValueError("The phone refused the request") from _verify_error()
    except ValueError as exc:
        assert reply_text(exc) == "The phone refused the request"
        assert exception_text(exc) == "The phone refused the request"


def test_anything_else_that_may_hold_a_credential_is_still_hidden() -> None:
    plain = RuntimeError(f"Cannot connect to {_LOGIN}")
    assert tls_verify_failure(plain) is None
    assert reply_text(plain) == REPLY_TEXT_HIDDEN
    # The text for a record is the exception's own: the reply that shows it judges it.
    assert exception_text(plain) == str(plain)
    assert reply_text(exception_text(plain)) == REPLY_TEXT_HIDDEN
    # Another TLS failure is not a certificate that was not accepted.
    assert tls_verify_failure(ssl.SSLError(1, "wrong version number")) is None


def test_a_failure_raised_from_none_is_found() -> None:
    """As httpcore raises it: only the context still names the TLS failure."""
    try:
        try:
            raise _verify_error()
        except ssl.SSLCertVerificationError:
            raise RuntimeError(f"Cannot connect to {_LOGIN}") from None
    except RuntimeError as cut:
        shown = reply_text(cut)
    assert shown == "The TLS certificate was not accepted (it is self-signed)."


def test_the_search_ends_in_a_loop_and_past_its_bound() -> None:
    first, second = RuntimeError("a"), RuntimeError("b")
    first.__cause__, second.__cause__ = second, first
    assert tls_verify_failure(first) is None

    deep: BaseException = _verify_error()
    for _ in range(_MAX_LINKS):
        outer = RuntimeError("wrapped")
        outer.__cause__ = deep
        deep = outer
    assert tls_verify_failure(deep) is None
