# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E343: a backup reaches an S3-compatible server by the hostname in its certificate.

The address is resolved once and pinned (against DNS rebinding), so the request goes to
an IP. The certificate has to be checked against the name the operator typed all the
same, and the server has to be told that name. The installed botocore talks to a TLS
server on this machine; nothing leaves it. E575: over plain HTTP the name was not told.
E922: the SDK's calls held the event loop. E925: an object of another bucket was "deleted".
E919: so was one that a new server never had.
"""

from __future__ import annotations

import asyncio
import io
import ssl
import sys
import threading
import time
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from uuid import uuid4

import boto3
import boto3.session
import botocore
import botocore.config
import botocore.exceptions
import botocore.httpsession
import botocore.session
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.services import backup as backup_service
from app.services.backup import S3StorageBackend
from app.services.backup_transport import StorageConfigurationError

HOST = "s3.owned.test"
# Other test files leave stand-ins for the SDK in sys.modules; these are the real ones.
_SDK = {
    module.__name__: module
    for module in (
        boto3,
        boto3.session,
        botocore,
        botocore.config,
        botocore.exceptions,
        botocore.httpsession,
        botocore.session,
    )
}


def _unchunk(stream) -> bytes:
    """The payload of a chunked body: HTTP's own, or the SDK's with a checksum trailer."""
    body = b""
    while size := int(stream.readline().split(b";")[0], 16):
        body += stream.read(size)
        stream.readline()
    while stream.readline().strip():
        pass
    return body


@pytest.fixture
def s3_server(request, tmp_path, monkeypatch):
    """An S3-like store with a certificate for HOST only, or over plain HTTP."""
    scheme = getattr(request, "param", "https")
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Owned test CA")])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_file, key_file = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_file.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    state = SimpleNamespace(
        scheme=scheme, objects={}, names=[], hosts=[], deletions=0, refuse_heads=False
    )

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _answer(self, status: int, body: bytes = b"") -> None:
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_PUT(self) -> None:
            if self.headers.get("Expect", "").lower() == "100-continue":
                self.send_response_only(100)
                self.end_headers()
            state.hosts.append(self.headers["Host"])
            if self.headers.get("Transfer-Encoding") == "chunked":
                body = _unchunk(self.rfile)
            else:
                body = self.rfile.read(int(self.headers["Content-Length"]))
            if "aws-chunked" in self.headers.get("Content-Encoding", ""):
                body = _unchunk(io.BytesIO(body))
            state.objects[self.path] = body
            self._answer(200)

        def do_GET(self) -> None:
            state.hosts.append(self.headers["Host"])
            found = state.objects.get(self.path.partition("?")[0])
            self._answer(200 if found is not None else 404, found or b"")

        def do_HEAD(self) -> None:
            if state.refuse_heads:
                self._answer(403)
            else:
                self.do_GET()

        def do_DELETE(self) -> None:
            state.deletions += 1
            state.objects.pop(self.path.partition("?")[0], None)
            self._answer(204)  # as S3 answers, whether it had the object or not

        def handle_expect_100(self) -> bool:
            return True

        def log_message(self, *_args) -> None:
            pass

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_file, key_file)
    context.sni_callback = lambda _socket, server_name, _context: state.names.append(server_name)
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    if scheme == "https":
        server.socket = context.wrap_socket(server.socket, server_side=True)
    server.handle_error = lambda *_args: None  # a client that refuses the certificate hangs up
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    state.port = server.server_port
    # The owned loopback peer stands in for a public address.
    monkeypatch.setattr(backup_service, "_validate_endpoint_url", lambda _url: None)
    monkeypatch.setattr(
        backup_service, "resolve_and_pin_host", lambda _host, **_options: "127.0.0.1"
    )
    for module_name, module in _SDK.items():
        monkeypatch.setitem(sys.modules, module_name, module)
    monkeypatch.setenv("AWS_CA_BUNDLE", str(cert_file))
    monkeypatch.setenv("NO_PROXY", "*")
    yield state
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


def _backend(server, hostname: str) -> S3StorageBackend:
    return S3StorageBackend(
        {
            "bucket": "owned-bucket",
            "endpoint_url": f"{server.scheme}://{hostname}:{server.port}",
            "access_key": "owned-fixture-access",
            "secret_key": "owned-fixture-secret",
        }
    )


async def test_a_backup_is_stored_and_read_back_over_verified_tls(s3_server) -> None:
    """E343: the certificate names the host, not the address the request goes to."""
    backend = _backend(s3_server, HOST)
    payload = b"owned archive\x00" * 100

    path = await backend.save(str(uuid4()), payload, "backup.fsdn")

    assert await backend.load(path) == payload
    assert await backend.exists(path) and await backend.get_size(path) == len(payload)
    assert set(s3_server.names) == {HOST}
    assert set(s3_server.hosts) == {f"{HOST}:{s3_server.port}"}


@pytest.mark.parametrize("s3_server", ["http"], indirect=True)
async def test_a_plain_http_server_is_told_the_hostname(s3_server) -> None:
    """E575: it got the address as Host, and one that chooses the site by name refused it."""
    backend = _backend(s3_server, HOST)
    payload = b"owned archive\x00" * 100

    path = await backend.save(str(uuid4()), payload, "backup.fsdn")

    assert await backend.load(path) == payload
    assert set(s3_server.hosts) == {f"{HOST}:{s3_server.port}"}


@pytest.mark.parametrize(
    ("endpoint", "host"),
    [
        (f"http://{HOST}", HOST),
        (f"http://{HOST}:80", HOST),
        (f"http://{HOST}:443", f"{HOST}:443"),
        (f"https://{HOST}:80", f"{HOST}:80"),
        (f"https://{HOST}:443", HOST),
        ("http://[2001:db8:0:0::1]:9000", "[2001:db8:0:0::1]:9000"),
    ],
)
async def test_the_host_header_has_only_a_port_that_is_not_the_usual_one(
    s3_server, endpoint, host
) -> None:
    """E575: 80 is the usual port of http and 443 of https, as every client writes it."""
    backend = S3StorageBackend(
        {"bucket": "b", "endpoint_url": endpoint, "access_key": "a", "secret_key": "s"}
    )
    sent = []

    def stop(request, **_kwargs):
        sent.append(request.headers["Host"].decode())
        raise ConnectionAbortedError

    backend.client.meta.events.register("before-send.s3", stop)
    with pytest.raises(ConnectionAbortedError):
        backend.client.list_buckets()
    assert sent == [host]


async def test_a_certificate_for_another_name_is_still_refused(s3_server) -> None:
    """E343: pinned or not, a server that cannot prove the name gets no backup."""
    backend = _backend(s3_server, "other.owned.test")

    with pytest.raises(botocore.exceptions.SSLError):
        await backend.save(str(uuid4()), b"owned archive", "backup.fsdn")
    assert s3_server.objects == {}


async def _longest_pause(work) -> float:
    """How long the event loop stood still while ``work`` ran."""
    longest, last = 0.0, time.monotonic()
    task = asyncio.ensure_future(work)
    while not task.done():
        await asyncio.sleep(0.01)
        longest, last = max(longest, time.monotonic() - last), time.monotonic()
    await task
    return longest


async def test_a_slow_server_does_not_stop_the_api(s3_server) -> None:
    """E922: every request of the worker waited while S3 answered."""
    backend = _backend(s3_server, HOST)
    path = await backend.save(str(uuid4()), b"owned archive", "backup.fsdn")
    waited = []

    def slowly(request, **_kwargs) -> None:
        waited.append(request.method)
        time.sleep(0.6)

    backend.client.meta.events.register("before-send.s3", slowly)
    for call in (
        lambda: backend.save(str(uuid4()), b"another", "backup.fsdn"),
        lambda: backend.load(path),
        lambda: backend.exists(path),
        lambda: backend.get_size(path),
    ):
        waited.clear()
        assert await _longest_pause(call()) < 0.4
        assert waited, "the call did not reach the server"


async def test_the_client_is_made_off_the_event_loop_with_time_limits(
    s3_server, monkeypatch
) -> None:
    """E922: making it looks the name up and reads the SDK's service files."""
    made_in = []

    def pin(_host, **_options) -> str:
        made_in.append(threading.current_thread())
        return "127.0.0.1"

    monkeypatch.setattr(backup_service, "resolve_and_pin_host", pin)
    config = {
        "bucket": "owned-bucket",
        "endpoint_url": f"https://{HOST}:{s3_server.port}",
        "access_key": "a",
        "secret_key": "s",
    }
    backend = await backup_service.open_storage_backend("s3", config)

    assert made_in and threading.main_thread() not in made_in
    limits = backend.client.meta.config
    assert (limits.connect_timeout, limits.read_timeout) == (10, 60)
    assert limits.retries["total_max_attempts"] == 2
    path = await backend.save(str(uuid4()), b"owned archive", "backup.fsdn")
    assert await backend.load(path) == b"owned archive"


async def test_an_object_that_is_not_there_is_not_reported_as_deleted(s3_server) -> None:
    """E919: a new server with a bucket of the same name never had the older backups, and S3
    answers the deletion of a missing object with success."""
    backend = _backend(s3_server, HOST)
    path = await backend.save(str(uuid4()), b"owned archive", "backup.fsdn")

    assert await backend.delete(path) is True
    assert s3_server.objects == {} and s3_server.deletions == 1

    with pytest.raises(FileNotFoundError):
        await backend.delete(path)

    path = await backend.save(str(uuid4()), b"owned archive", "backup.fsdn")
    s3_server.refuse_heads = True  # no permission is not "not there": the key may still delete
    with pytest.raises(PermissionError):
        await backend.delete(path)
    assert await backend.delete(path, unseen=True) is True
    assert s3_server.objects == {} and s3_server.deletions == 2


async def test_each_client_has_a_session_of_its_own(s3_server, monkeypatch) -> None:
    """E922: the clients are made in threads, and boto3's shared session is not made for that."""

    def shared(*_args, **_kwargs):
        raise AssertionError("boto3's shared session was used")

    monkeypatch.setattr(boto3, "_get_default_session", shared)
    backend = _backend(s3_server, HOST)
    path = await backend.save(str(uuid4()), b"owned archive", "backup.fsdn")
    assert await backend.load(path) == b"owned archive"


async def test_an_object_of_another_bucket_is_refused(s3_server) -> None:
    """E925: S3 answers the deletion of a missing object with success, so the record of a
    backup went while its file stayed in the location's earlier bucket."""
    backend = _backend(s3_server, HOST)
    for operation in (backend.load, backend.delete, backend.exists, backend.get_size):
        for path in ("s3://earlier-bucket/freesdn/one.fsdn", "s3://owned-bucket"):
            with pytest.raises(StorageConfigurationError):
                await operation(path)
    assert s3_server.hosts == []
