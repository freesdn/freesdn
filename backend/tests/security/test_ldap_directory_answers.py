# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What a directory server does to the rest of FreeSDN, and what its answer means.

E283: every ldap3 call blocked the event loop and waited for good, so one directory
server that accepted the connection and then said nothing stopped a whole API worker.
E290: a person in two or more groups got the default role, because the list of groups
was turned into one string.
Only an answer about the person is a refused sign-in. A directory that is busy, goes away,
or is not set up for this has refused nobody, whether it says so to the search or to the
person's own bind.
The connection test says what is wrong with a setup that connects: a certificate nobody
checks, and a user search filter without the name.
"""

from __future__ import annotations

import logging
import socketserver
import ssl
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import ldap3
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from ldap3.core.exceptions import LDAPSocketReceiveError
from ldap3.protocol.rfc4511 import LDAPMessage
from pyasn1.codec.ber.decoder import decode
from pyasn1.codec.ber.encoder import encode
from pyasn1.error import PyAsn1Error

from app.api.v1.endpoints.auth import WRONG_LOGIN
from app.core.security_utils import encrypt_field
from app.models.sso import SSOProtocol, SSOProvider, SSOProviderStatus
from app.services import sso
from app.services.sso import SSOAuthError, SSOService, SSOUnavailableError

GROUPS = ["cn=netops,dc=example", "cn=everyone,dc=example"]


class _Entry:
    entry_dn = "uid=jane,dc=example"
    entry_attributes = ("mail", "memberOf", "title")

    def __getitem__(self, name: str) -> Any:
        values = {
            "mail": ["jane@example.com", "j.smith@example.com"],
            "memberOf": GROUPS,
            "title": ["Engineer"],
        }
        return SimpleNamespace(value=values[name])


@pytest.fixture
def directory(monkeypatch: pytest.MonkeyPatch) -> Any:
    """A directory that notes how it is asked, and from which thread."""
    seen = SimpleNamespace(connections=[], servers=[], calls=[], search_error=None)
    real_server = ldap3.Server

    def note(call: str) -> None:
        seen.calls.append((call, threading.current_thread() is threading.main_thread()))

    class _Connection:
        entries = (_Entry(),)
        result = {"description": "success"}

        def __init__(self, *_a: Any, **kwargs: Any) -> None:
            note("connect")
            seen.connections.append(kwargs)

        def open(self, **_k: Any) -> None:
            note("open")

        def bind(self, **_k: Any) -> bool:
            note("bind")
            return True

        def search(self, *_a: Any, **_k: Any) -> bool:
            note("search")
            if seen.search_error:
                raise seen.search_error
            return True

        def unbind(self) -> None:
            note("unbind")

    def _server(*args: Any, **kwargs: Any) -> Any:
        server = real_server(*args, **kwargs)
        seen.servers.append(server)
        return server

    monkeypatch.setattr(ldap3, "Server", _server)
    monkeypatch.setattr(ldap3, "Connection", _Connection)
    return seen


def _provider(**fields: Any) -> Any:
    values = {
        "protocol": SSOProtocol.LDAP,
        "status": SSOProviderStatus.ACTIVE,
        "ldap_url": "ldap://10.20.30.40",
        "ldap_use_tls": False,
        "ldap_tls_ca_cert": None,
        "ldap_bind_dn": "cn=reader",
        "ldap_bind_password": None,
        "ldap_base_dn": "dc=example",
        "ldap_user_search_filter": "(uid={username})",
        "attribute_mapping": {},
        "role_mapping": {"operator": "cn=netops,dc=example"},
        "default_role": "viewer",
        **fields,
    }
    return SSOProvider(**values)


class _NobodyChangesAccounts:
    """The database, as far as a sign-in asks it before the account's part."""

    async def scalar(self, *_a: Any) -> bool:
        return False


async def _authenticate(
    monkeypatch: pytest.MonkeyPatch,
    provider: Any,
    password: str = "a-password",
    name: str = "jane",
) -> dict[str, Any]:
    """The real LDAP sign-in; what it hands to the account step."""
    got: dict[str, Any] = {}

    async def provision(_provider: Any, attrs: Any, claims: Any, **kw: Any) -> None:
        got.update(attrs=attrs, claims=claims, account=kw)

    async def issue(*_a: Any) -> str:
        return "signed in"

    service = SSOService(_NobodyChangesAccounts())  # type: ignore[arg-type]
    monkeypatch.setattr(service, "_provision_or_update_user", provision)
    monkeypatch.setattr(service, "_issue_tokens", issue)
    await service.ldap_authenticate(provider, name, password)
    return got


def _assert_never_waits(seen: Any) -> None:
    assert seen.calls
    assert [call for call, on_the_loop in seen.calls if on_the_loop] == [], "blocks the worker"
    assert all(0 < server.connect_timeout <= 10 for server in seen.servers)
    assert all(0 < options["receive_timeout"] <= 10 for options in seen.connections)


async def test_a_sign_in_never_waits_on_the_event_loop(
    directory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E283."""
    await _authenticate(monkeypatch, _provider())
    assert len(directory.connections) == 2  # the search account, then the person
    _assert_never_waits(directory)


@pytest.mark.parametrize("scheme", ["ldap", "ldaps"])
async def test_the_connection_test_never_waits_on_the_event_loop(
    directory: Any, scheme: str
) -> None:
    """E283: the Test button of a provider asks the same server."""
    service = SSOService(SimpleNamespace())  # type: ignore[arg-type]
    await service._test_ldap(_provider(id=uuid4(), ldap_url=f"{scheme}://10.20.30.40"))
    assert len(directory.connections) == (2 if scheme == "ldaps" else 1)
    _assert_never_waits(directory)


async def test_a_directory_that_stops_answering_is_a_failed_sign_in(
    directory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E283: with a timeout the search can fail; that was an answer of 500."""
    directory.search_error = LDAPSocketReceiveError("no answer in time")
    with pytest.raises(SSOAuthError):
        await _authenticate(monkeypatch, _provider())


@pytest.mark.parametrize("fails", ["search", "accounts"])
async def test_the_search_accounts_connection_is_closed_whatever_fails(
    directory: Any, monkeypatch: pytest.MonkeyPatch, fails: str
) -> None:
    async def gone(*_a: Any) -> bool:
        raise ConnectionError("the database is gone")

    if fails == "search":
        directory.search_error = LDAPSocketReceiveError("no answer in time")
    else:
        monkeypatch.setattr(_NobodyChangesAccounts, "scalar", gone)
    with pytest.raises((SSOAuthError, ConnectionError)):
        await _authenticate(monkeypatch, _provider())
    assert [call for call, _ in directory.calls] == ["connect", "open", "bind", "search", "unbind"]


class _Named(dict):  # type: ignore[type-arg]
    def __init__(self, name: str, **parts: Any) -> None:
        super().__init__(parts)
        self.name = name

    def getName(self) -> str:  # noqa: N802
        return self.name


class _Wire(socketserver.StreamRequestHandler):
    """An LDAP server that finds Jane and answers her bind with the code the test wants."""

    def _read(self) -> Any:
        header = self.rfile.read(2)
        if len(header) < 2:
            return None
        length = header[1]
        if length & 128:
            more = self.rfile.read(length & 127)
            header, length = header + more, int.from_bytes(more)
        body = self.rfile.read(length)
        try:
            return decode(header + body, asn1Spec=LDAPMessage())[0]
        except PyAsn1Error:  # a filter within a filter, which this model cannot read
            number = int.from_bytes(body[2 : 2 + body[1]])
            search = _Named("searchRequest", searchRequest={"filter": _Named("and")})
            return {"messageID": number, "protocolOp": search}

    def _reply(self, request: Any, operation: str, code: int | None = None) -> None:
        """An answer with this result code, or without one the entry that was found."""
        message = LDAPMessage()
        message["messageID"] = request["messageID"]
        body = message["protocolOp"][operation]
        if code is None:
            body["object"] = _Entry.entry_dn
            body["attributes"].clear()
        else:
            body["resultCode"] = code
            body["matchedDN"] = ""
            body["diagnosticMessage"] = self.server.seen.text if code else ""  # type: ignore[attr-defined]
            if code == 10 and self.server.seen.refer_to:  # type: ignore[attr-defined]
                body["referral"].append(self.server.seen.refer_to)  # type: ignore[attr-defined]
        self.wfile.write(encode(message))

    def _finds(self, request: Any) -> bool:
        """Not when somebody else's name is looked for."""
        wanted = request["protocolOp"]["searchRequest"]["filter"]
        if wanted.getName() != "equalityMatch":
            return True
        return bytes(wanted["equalityMatch"]["assertionValue"]) == b"jane"

    def _start_tls(self, context: ssl.SSLContext) -> None:
        self.request = context.wrap_socket(self.request, server_side=True)
        self.setup()

    def handle(self) -> None:
        seen = self.server.seen  # type: ignore[attr-defined]
        name = ""
        while (request := self._read()) is not None:
            operation = request["protocolOp"].getName()
            if operation == "searchRequest":
                seen.searched_as.append(name)
            if operation == "bindRequest":
                name = str(request["protocolOp"][operation]["name"])
                seen.binds.append(name)
                seen.passwords.append(
                    bytes(request["protocolOp"][operation]["authentication"]["simple"])
                )
                code = seen.reader if name == "cn=reader" else seen.code
                if code is None:
                    return
                self._reply(request, "bindResponse", code)
            elif operation == "searchRequest":
                if seen.search is None and self._finds(request):
                    self._reply(request, "searchResEntry")
                self._reply(request, "searchResDone", seen.search or 0)
            elif operation == "extendedReq" and seen.start_tls:
                self._reply(request, "extendedResp", 0)
                try:
                    self._start_tls(seen.start_tls)
                except OSError:
                    return
            elif operation == "extendedReq":
                self._reply(request, "extendedResp", 10)
            else:
                return


@contextmanager
def _directory_server(ldaps: ssl.SSLContext | None = None) -> Iterator[Any]:
    """A directory on a port of its own, with what it answers and what it was asked."""
    seen = SimpleNamespace(
        code=0,
        reader=0,
        search=None,
        refer_to=None,
        text=b"a diagnostic text",
        get_info=ldap3.NONE,
        start_tls=None,
        binds=[],
        passwords=[],
        searched_as=[],
        connections=0,
    )

    class _Counted(_Wire):
        def setup(self) -> None:
            seen.connections += 1
            super().setup()

    class _Server(socketserver.ThreadingTCPServer):
        def get_request(self) -> Any:
            sock, address = super().get_request()
            return (ldaps.wrap_socket(sock, server_side=True) if ldaps else sock), address

    with _Server(("127.0.0.1", 0), _Counted) as server:
        server.daemon_threads = True
        server.seen = seen  # type: ignore[attr-defined]
        seen.port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield seen
        finally:
            server.shutdown()
            thread.join(timeout=5)


@pytest.fixture
def wire(monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    """What the LDAP library itself makes of an answer decides, so nothing of it is faked."""
    with _directory_server() as seen:

        async def pinned(_provider: Any) -> Any:
            return ldap3.Server(
                "127.0.0.1",
                port=seen.port,
                tls=ldap3.Tls(),
                get_info=seen.get_info,
                connect_timeout=5,
            )

        monkeypatch.setattr(sso, "_ldap_server", pinned)
        yield seen


def _reader() -> Any:
    return _provider(ldap_bind_password=encrypt_field("the reader's"))


FAULT = "The directory server could not check this sign-in. Try again later."


@pytest.mark.parametrize(
    ("code", "refused", "logged"),
    [
        (49, True, None),
        (19, True, "constraintViolation"),
        (50, True, "insufficientAccessRights"),
        (53, True, "unwillingToPerform"),
        (1, False, "operationsError"),
        (3, False, "timeLimitExceeded"),
        (10, False, "did not check a password"),
        (13, False, "confidentialityRequired"),
        (51, False, "busy"),
        (52, False, "unavailable"),
        (80, False, "other"),
        (None, False, "LDAP"),
    ],
)
async def test_only_an_answer_about_the_person_is_a_refusal(
    wire: Any,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    code: int | None,
    refused: bool,
    logged: str | None,
) -> None:
    """Everything that went wrong with the person's own bind was a wrong password, and ten
    of those blocked the address of an office. For a locked account some directories answer
    19 or 53 before they look at the password: that is a refusal too, with its own reason.
    A fault of the directory or our settings is none, and says so."""
    wire.code = code
    with caplog.at_level(logging.WARNING, logger=sso.__name__):
        with pytest.raises(SSOAuthError) as failure:
            await _authenticate(monkeypatch, _reader())

    assert wire.binds == ["cn=reader", _Entry.entry_dn]
    assert str(failure.value) == (WRONG_LOGIN if refused else FAULT)
    assert isinstance(failure.value, SSOUnavailableError) is not refused
    assert getattr(failure.value, "answer", None) == (logged if refused else None)
    assert bool(caplog.records) is bool(logged)
    if logged:
        assert logged in caplog.text
        assert "a-password" not in caplog.text and "jane" not in caplog.text


@pytest.mark.parametrize("code", [49, 19, 50, 53])
async def test_a_refusal_with_a_text_in_another_character_set_is_a_refusal(
    wire: Any, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    """The decoder that can read a referral fails on such a text, so a wrong password was a
    fault of the directory, and counted for nobody. The directory is asked once: a second
    time would count twice there."""
    wire.code, wire.text = code, "Ung\u00fcltiges Kennwort".encode("latin-1")
    with pytest.raises(SSOAuthError) as failure:
        await _authenticate(monkeypatch, _reader())

    assert str(failure.value) == WRONG_LOGIN
    assert not isinstance(failure.value, SSOUnavailableError)
    assert wire.binds == ["cn=reader", _Entry.entry_dn]


@pytest.mark.parametrize(
    ("code", "logged"), [(0, None), (51, "busy"), (32, "noSuchObject"), (3, "timeLimitExceeded")]
)
async def test_a_search_the_directory_refuses_is_no_unknown_name(
    wire: Any,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    code: int,
    logged: str | None,
) -> None:
    """The library raises nothing for it, so everybody had typed a name nobody has, and that
    is a guess."""
    wire.search = code
    with caplog.at_level(logging.WARNING, logger=sso.__name__):
        with pytest.raises(SSOAuthError) as failure:
            await _authenticate(monkeypatch, _reader())

    assert wire.binds == ["cn=reader"]
    assert isinstance(failure.value, SSOUnavailableError) is bool(logged)
    assert str(failure.value) == (FAULT if logged else WRONG_LOGIN)
    if logged:
        assert logged in caplog.text


@pytest.mark.parametrize("name", ["unknown", "wrong_password", "right_password"])
async def test_a_known_name_costs_the_same_work_as_an_unknown_one(
    wire: Any, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    """Only an unknown name cost a password hash, and that takes far longer than the bind of
    a known one: the time of the answer told which names the directory has."""
    hashed: list[str] = []
    monkeypatch.setattr(sso, "_dummy_verify", hashed.append)
    wire.search = 0 if name == "unknown" else None
    wire.code = 49 if name == "wrong_password" else 0

    if name == "right_password":
        await _authenticate(monkeypatch, _reader())
    else:
        with pytest.raises(SSOAuthError):
            await _authenticate(monkeypatch, _reader())

    assert hashed == ["a-password"]


async def test_nothing_is_read_after_the_persons_own_bind(
    wire: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The library reads what a server says of itself after a bind that worked, and after no
    other. So the right password took longer, and a timeout there gave the text of a fault."""
    wire.get_info = ldap3.DSA
    await _authenticate(monkeypatch, _reader())

    assert wire.binds == ["cn=reader", _Entry.entry_dn]
    assert wire.searched_as == ["cn=reader", "cn=reader"]  # the server's own entry, then Jane


async def test_the_persons_bind_goes_to_the_server_that_was_checked(
    directory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _authenticate(monkeypatch, _provider(ldap_url="ldaps://10.20.30.40", ldap_use_tls=True))

    search, person = directory.servers
    assert (search.get_info, person.get_info) == (ldap3.ALL, ldap3.NONE)
    assert (person.host, person.port, person.ssl) == ("10.20.30.40", 636, True)
    assert person.tls is search.tls and person.tls.valid_names == ["10.20.30.40"]


@pytest.fixture
def referred(wire: Any) -> Iterator[Any]:
    """Another directory, which would take any credentials, and which ``wire`` refers to."""
    with _directory_server() as seen:
        wire.refer_to = f"ldap://127.0.0.1:{seen.port}/cn=not-for-the-log,dc=example"
        yield seen


REFERRED: dict[str, dict[str, Any]] = {
    "search_account": {"reader": 10},
    "search": {"search": 10},
    "person": {"code": 10},
    "start_tls": {},
}


@pytest.mark.parametrize("step", REFERRED)
async def test_a_sign_in_follows_no_referral(
    wire: Any,
    referred: Any,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    step: str,
) -> None:
    """The library went to whatever host a directory named, with the credentials: past the
    check of the address, and without the encryption of the first connection."""
    vars(wire).update(REFERRED[step])
    provider = _reader()
    provider.ldap_use_tls = step == "start_tls"
    said = "signed in"
    with caplog.at_level(logging.WARNING, logger=sso.__name__):
        try:
            await _authenticate(monkeypatch, provider)
        except SSOUnavailableError as e:
            said = str(e)

    assert (referred.connections, referred.binds) == (0, [])
    assert said == FAULT
    assert f"referral to 127.0.0.1:{referred.port}" in caplog.text
    assert "not-for-the-log" not in caplog.text and "a-password" not in caplog.text


@pytest.mark.parametrize("step", ["search_account", "search", "start_tls"])
async def test_the_connection_test_says_what_to_do_about_a_referral(
    wire: Any, referred: Any, caplog: pytest.LogCaptureFixture, step: str
) -> None:
    """A server that holds other accounts takes the bind, so the test said all was well."""
    vars(wire).update(REFERRED[step])
    provider = _reader()
    provider.ldap_use_tls = step == "start_tls"
    with caplog.at_level(logging.WARNING, logger=sso.__name__):
        answer = await SSOService(SimpleNamespace())._test_ldap(provider)  # type: ignore[arg-type]

    assert (referred.connections, referred.binds) == (0, [])
    assert answer.success is False
    assert f"127.0.0.1:{referred.port}" in answer.message
    assert "Use the address of the server that holds the accounts" in answer.message
    assert "global catalog" in answer.message
    assert f"referral to 127.0.0.1:{referred.port}" in caplog.text
    assert "not-for-the-log" not in caplog.text + answer.message


#: What the settings page put into a new provider.
PAGE_FILTER = "(uid={{username}})"


@pytest.mark.parametrize("search_filter", ["(uid={username})", PAGE_FILTER, None])
async def test_the_connection_test_of_the_right_server_still_succeeds(
    wire: Any, search_filter: str | None
) -> None:
    """And it says that the passwords go to an ldap:// server in the clear: it said only that
    all was well."""
    provider = _reader()
    provider.ldap_user_search_filter = search_filter
    answer = await SSOService(SimpleNamespace())._test_ldap(provider)  # type: ignore[arg-type]
    assert answer.success is True
    assert answer.message.startswith("LDAP bind successful. The connection to this server is not")
    assert "the password of the search account and of everybody who signs in" in answer.message
    assert 'Turn on "Use SSL/TLS"' in answer.message


@pytest.mark.parametrize("name", ["jane", "john"])
async def test_the_filter_the_settings_page_saves_finds_people(
    wire: Any, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    """It looked for somebody called "{jane}", so nobody could sign in."""
    provider = _reader()
    provider.ldap_user_search_filter = PAGE_FILTER
    if name == "john":
        with pytest.raises(SSOAuthError, match=WRONG_LOGIN):
            await _authenticate(monkeypatch, provider, name=name)
        assert wire.binds == ["cn=reader"]
        return
    got = await _authenticate(monkeypatch, provider, name=name)
    assert got["claims"] == {"dn": _Entry.entry_dn}


async def test_the_connection_test_names_a_filter_without_the_name(wire: Any) -> None:
    provider = _reader()
    provider.ldap_user_search_filter = "(uid=jane)"
    answer = await SSOService(SimpleNamespace())._test_ldap(provider)  # type: ignore[arg-type]

    assert answer.success is False
    assert "the user search filter has no {username} in it" in answer.message
    assert "the same entry whatever name somebody types" in answer.message
    assert "is not encrypted" in answer.message


async def test_a_filter_without_the_name_lets_nobody_in_without_that_entrys_password(
    wire: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Whatever name is typed, it is that entry's sign-in, and the directory is asked about
    the password as for any other."""
    provider = _reader()
    provider.ldap_user_search_filter = "(uid=jane)"
    wire.code = 49
    with pytest.raises(SSOAuthError, match=WRONG_LOGIN):
        await _authenticate(monkeypatch, provider, "a-guess", name="john")
    assert (wire.binds[-1], wire.passwords[-1]) == (_Entry.entry_dn, b"a-guess")

    wire.code = 0
    got = await _authenticate(monkeypatch, provider, name="john")
    assert (wire.binds[-1], wire.passwords[-1]) == (_Entry.entry_dn, b"a-password")
    assert got["claims"] == {"dn": _Entry.entry_dn}


def _certificate(folder: Path, name: str, days: int) -> Path:
    """A self-signed certificate for this name, and its key."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=30))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    path = folder / "directory.pem"
    path.write_bytes(
        certificate.public_bytes(serialization.Encoding.PEM)
        + key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return path


NOT_ACCEPTED = "The TLS certificate was not accepted ({})."
#: The name in the certificate, the days it is valid for, whether the provider has it as
#: its CA, and why it is not accepted.
CERTIFICATES = {
    "good": ("dir.example", 30, True, None),
    "self_signed": ("dir.example", 30, False, NOT_ACCEPTED.format("it is self-signed")),
    "expired": ("dir.example", -1, True, NOT_ACCEPTED.format("it has expired")),
    "other_name": (
        "other.example",
        30,
        True,
        NOT_ACCEPTED.format("it was issued for another host name"),
    ),
}


@contextmanager
def _tls_directory(
    monkeypatch: pytest.MonkeyPatch, folder: Path, certificate: str, scheme: str = "ldaps"
) -> Iterator[tuple[Any, Any, str | None]]:
    """The directory with this certificate, its provider, and why it is not accepted."""
    name, days, trusted, refused = CERTIFICATES[certificate]
    pem = _certificate(folder, name, days)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pem)

    async def here(_host: str, _port: int) -> list[str]:
        return ["127.0.0.1"]

    monkeypatch.setattr(sso, "validate_target_host", lambda _host: None)
    monkeypatch.setattr("app.core.http_client.checked_addresses", here)
    with _directory_server(None if scheme == "ldap" else context) as seen:
        seen.start_tls = context if scheme == "ldap" else None
        provider = _reader()
        provider.id, provider.slug = uuid4(), "office"
        provider.ldap_url = f"{scheme}://dir.example:{seen.port}"
        if trusted:
            text = pem.read_text()
            provider.ldap_tls_ca_cert = text[: text.index("-----BEGIN PRIVATE KEY")]
        yield seen, provider, refused


@pytest.mark.parametrize("certificate", CERTIFICATES)
async def test_the_connection_test_says_that_a_certificate_is_not_checked(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, certificate: str
) -> None:
    """ldaps:// with the switch off took any certificate, and the test said all was well.
    What the switch would do is tried without a name or a password."""
    with _tls_directory(monkeypatch, tmp_path, certificate) as (seen, provider, refused):
        answer = await SSOService(SimpleNamespace())._test_ldap(provider)  # type: ignore[arg-type]

    assert answer.success is True
    assert answer.message.startswith("LDAP bind successful. The certificate of this server is not")
    assert "the password of the search account and of everybody who signs in" in answer.message
    assert answer.message.endswith(
        f'With "Use SSL/TLS" on, the connection fails at present: {refused}'
        if refused
        else 'The certificate passes the check, so turn on "Use SSL/TLS" for this provider.'
    )
    assert (seen.binds, seen.passwords) == (["cn=reader"], [b"the reader's"])


@pytest.mark.parametrize("scheme", ["ldaps", "LDAPS", "ldap"])
@pytest.mark.parametrize("certificate", CERTIFICATES)
async def test_a_certificate_that_is_checked_is_named_in_our_words(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, certificate: str, scheme: str
) -> None:
    """The words of the TLS library were hidden or left out the reason. No password goes to
    such a server."""
    with _tls_directory(monkeypatch, tmp_path, certificate, scheme) as (seen, provider, refused):
        provider.ldap_use_tls = True
        answer = await SSOService(SimpleNamespace())._test_ldap(provider)  # type: ignore[arg-type]

    assert answer.success is not bool(refused)
    assert answer.message == (f"LDAP bind failed: {refused}" if refused else "LDAP bind successful")
    assert seen.binds == ([] if refused else ["cn=reader"])


async def test_a_filter_without_the_name_does_not_hide_the_certificate(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    with _tls_directory(monkeypatch, tmp_path, "good") as (_seen, provider, _refused):
        provider.ldap_user_search_filter = "(uid=jane)"
        answer = await SSOService(SimpleNamespace())._test_ldap(provider)  # type: ignore[arg-type]

    assert answer.success is False
    assert "has no {username} in it" in answer.message
    assert "The certificate of this server is not checked" in answer.message


async def test_the_log_says_once_that_a_certificate_is_not_checked(
    directory: Any, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Once per provider and start, not at every sign-in."""
    monkeypatch.setattr(sso, "_UNCHECKED_LOGGED", set(), raising=False)
    ldaps = {"ldap_url": "ldaps://10.20.30.40"}
    office = _provider(id=uuid4(), slug="office", **ldaps)
    with caplog.at_level(logging.WARNING, logger=sso.__name__):
        for _ in range(2):
            await _authenticate(monkeypatch, office)
        await _authenticate(monkeypatch, _provider(id=uuid4(), slug="branch", **ldaps))
        await _authenticate(
            monkeypatch, _provider(id=uuid4(), slug="checked", ldap_use_tls=True, **ldaps)
        )

    said = [record.getMessage() for record in caplog.records]
    assert [text.split()[2] for text in said] == ["office", "branch"]
    assert all("does not check the certificate" in text for text in said)


@pytest.mark.parametrize(
    ("urls", "said"),
    [
        (["ldap://jane:secret@dc2.example:389/dc=example"], "referral to dc2.example:389"),
        (["ldaps://dc2.example", "ldap://[::1"], "referral to dc2.example, an unreadable address"),
        (["ldap:///dc=example"], "referral to an unreadable address"),
        (None, "referral to a server it does not name"),
    ],
)
def test_a_referral_is_named_by_its_hosts_only(urls: list[str] | None, said: str) -> None:
    assert str(sso._LDAPAnswerError({"description": "referral", "referrals": urls})) == said


async def test_the_right_password_signs_in(wire: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    got = await _authenticate(monkeypatch, _reader())
    assert got["claims"] == {"dn": _Entry.entry_dn}


async def test_a_password_no_directory_can_have_is_a_wrong_one(
    wire: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The library refuses to send it, so the directory is not at fault. Nor is an answer
    needed: one that is nothing once it is prepared would even ask for no password."""
    for password in ("\ue000", "\u00ad"):
        with pytest.raises(SSOAuthError) as failure:
            await _authenticate(monkeypatch, _reader(), password)
        assert not isinstance(failure.value, SSOUnavailableError)
    assert _Entry.entry_dn not in wire.binds


async def test_a_person_in_several_groups_gets_the_role_of_their_group(
    directory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E290."""
    provider = _provider()
    got = await _authenticate(monkeypatch, provider)

    assert got["claims"]["memberOf"] == GROUPS
    service = SSOService(SimpleNamespace())  # type: ignore[arg-type]
    assert service._map_role(provider, got["claims"]) == "operator"
    # Of several addresses the first is the account's, not all of them as one text.
    assert got["attrs"]["email"] == "jane@example.com"
    assert got["claims"]["title"] == "Engineer"


# ── What the sign-in walk of 2026-12-26 found ──


async def _tested(provider: Any) -> Any:
    return await SSOService(SimpleNamespace())._test_ldap(provider)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("fields", "code", "says"),
    [
        ({}, 32, "no entry with the base DN"),
        ({"ldap_base_dn": None}, None, "no base DN is set"),
        ({"ldap_user_search_filter": "(&(uid={username})"}, None, "user search filter cannot be"),
        ({"ldap_group_search_filter": "member={dn})("}, None, "group search filter cannot be"),
        ({}, 50, "would not let it look for a person (insufficientAccessRights)"),
    ],
)
async def test_the_test_says_no_to_a_setup_nobody_can_sign_in_with(
    wire: Any, fields: dict[str, Any], code: int | None, says: str
) -> None:
    """E1356: "LDAP bind successful", and then every sign-in failed."""
    wire.search = code
    reader = encrypt_field("the reader's")
    answer = await _tested(
        _provider(id=uuid4(), slug="dir", ldap_bind_password=reader, **fields)
    )
    assert answer.success is False
    assert says in answer.message
    assert "hidden" not in answer.message


async def test_two_people_for_one_name_are_nobody(
    directory: Any, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """E1357: the first one was taken, whoever it was."""
    monkeypatch.setattr(ldap3.Connection, "entries", (_Entry(), _Entry()))
    with pytest.raises(sso.SSODirectoryRefusedError) as refused:
        await _authenticate(monkeypatch, _provider(slug="dir"))
    assert str(refused.value) == WRONG_LOGIN
    assert "found 2 entries for one name" in caplog.text
    assert len(directory.connections) == 1  # nobody's password was tried


async def test_the_groups_a_directory_lists_only_at_the_group_count(
    directory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1362: the group filter was stored and never used."""
    asked: list[str] = []

    def search(self: Any, _base: str, found: str, **_k: Any) -> bool:
        asked.append(found)
        if "member=" in found:
            self.entries = (SimpleNamespace(entry_dn="cn=netops,dc=example"),)
        return True

    monkeypatch.setattr(ldap3.Connection, "search", search)
    fields = {"ldap_group_search_filter": "(member={user_dn})", "slug": "dir"}
    got = await _authenticate(monkeypatch, _provider(**fields))
    assert got["claims"]["groups"] == ["cn=netops,dc=example"]
    assert asked == ["(uid=jane)", "(member=uid=jane,dc=example)"]

    # Nothing depends on them: not asked. And without them a person gets no more, not less.
    await _authenticate(monkeypatch, _provider(role_mapping={}, **fields))
    assert len(asked) == 3
    broken = {**fields, "ldap_group_search_filter": "(member={user_dn}"}

    def fails(self: Any, base: str, found: str, **k: Any) -> bool:
        if found == broken["ldap_group_search_filter"].replace("{user_dn}", _Entry.entry_dn):
            raise LDAPSocketReceiveError("gone")
        return search(self, base, found, **k)

    monkeypatch.setattr(ldap3.Connection, "search", fails)
    got = await _authenticate(monkeypatch, _provider(**broken))
    assert got["claims"]["groups"] == []


@pytest.mark.parametrize("told", [True, False])
def test_operational_attributes_are_read_where_the_directory_has_them(told: bool) -> None:
    """The lasting id is one, and in OpenLDAP a person's groups are."""
    features = [("1.3.6.1.4.1.4203.1.5.1", "FEATURE", "All Op Attrs", "RFC3673")] if told else []
    server = SimpleNamespace(info=SimpleNamespace(supported_features=features))
    assert sso._ldap_attributes(server) == (["*", "+"] if told else "*")
    assert sso._ldap_attributes(SimpleNamespace(info=None)) == "*"


GUID = bytes(range(16))


@pytest.mark.parametrize(
    ("raw", "lasting"),
    [
        ({"entryUUID": [b"597AE2F6-16A6-1027-98F4-D28B5365DC14"]},
         "entryuuid=597ae2f6-16a6-1027-98f4-d28b5365dc14"),
        ({"nsUniqueId": [b"66446001-1dd211b2-66225011-2ee211db"]},
         "nsuniqueid=66446001-1dd211b2-66225011-2ee211db"),
        ({"objectGUID": [GUID]}, "objectguid=03020100-0504-0706-0809-0a0b0c0d0e0f"),
        ({"objectGUID": [b"short"], "uid": [b"jane"]}, None),
        ({"entryUUID": []}, None),
        ({}, None),
    ],
)  # fmt: skip
def test_the_id_a_directory_gives_for_good(raw: dict[str, Any], lasting: str | None) -> None:
    assert sso._directory_id(SimpleNamespace(entry_raw_attributes=raw)) == lasting
    assert sso._directory_id(SimpleNamespace()) is None


MADE = datetime(2026, 3, 1, 8, 15, 30, tzinfo=UTC)


@pytest.mark.parametrize(
    ("raw", "since"),
    [
        ({"createTimestamp": [b"20260301081530Z"]}, MADE),
        ({"whenCreated": [b"20260301081530.0Z"]}, MADE),
        ({"createTimestamp": ["20260301081530Z"]}, MADE),
        ({"createTimestamp": [b"20260301081530+0100"]}, None),
        ({"createTimestamp": [b"20260301081530"]}, None),
        ({"createTimestamp": [b"yesterday"]}, None),
        ({"createTimestamp": []}, None),
        ({}, None),
    ],
)
def test_when_the_directory_made_an_entry(raw: dict[str, Any], since: datetime | None) -> None:
    assert sso._in_directory_since(SimpleNamespace(entry_raw_attributes=raw)) == since
    assert sso._in_directory_since(SimpleNamespace()) is None


async def test_the_sign_in_hands_both_to_the_account_step(
    directory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    raw = {
        "entryUUID": [b"597ae2f6-16a6-1027-98f4-d28b5365dc14"],
        "createTimestamp": [b"20260301081530Z"],
    }
    monkeypatch.setattr(_Entry, "entry_raw_attributes", raw, raising=False)
    account = (await _authenticate(monkeypatch, _provider()))["account"]
    assert account["lasting_subject"] == "entryuuid=597ae2f6-16a6-1027-98f4-d28b5365dc14"
    assert account["in_directory_since"] == MADE
