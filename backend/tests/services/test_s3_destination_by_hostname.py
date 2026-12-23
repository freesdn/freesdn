# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E343: a backup reaches an S3-compatible server by the hostname in its certificate.

The address is resolved once and pinned (against DNS rebinding), so the request goes to
an IP. The certificate has to be checked against the name the operator typed all the
same, and the server has to be told that name. The installed botocore talks to a TLS
server on this machine; nothing leaves it. E575: over plain HTTP the name was not told.
"""

from __future__ import annotations

import io
import ssl
import sys
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from uuid import uuid4

import boto3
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

HOST = "s3.owned.test"
# Other test files leave stand-ins for the SDK in sys.modules; these are the real ones.
_SDK = {
    module.__name__: module
    for module in (
        boto3,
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
    state = SimpleNamespace(scheme=scheme, objects={}, names=[], hosts=[])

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

        do_HEAD = do_GET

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
