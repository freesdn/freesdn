# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""FTPS transfer against a real peer that wants the TLS session again on the data channel."""

from __future__ import annotations

import contextlib
import socket
import ssl
import threading
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.services import backup_transport, vault_remote_transport
from app.services.backup import FTPStorageBackend


def _certificate(folder):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "backup.test")])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("backup.test")]), False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
        .sign(key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    (folder / "server.pem").write_bytes(certificate.public_bytes(pem))
    (folder / "server.key").write_bytes(
        key.private_bytes(
            pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    return folder / "server.pem", folder / "server.key"


class _Session:
    """One control connection: as much of RFC 4217 as a backup needs."""

    def __init__(self, sock, context, root, seen):
        self.sock, self.context, self.root, self.seen = sock, context, root, seen
        self.file = sock.makefile("rb")
        self.data = self.renamed = None

    def say(self, line):
        self.sock.sendall(line.encode() + b"\r\n")

    def local(self, name):
        return self.root / name.strip().lstrip("/")

    def data_channel(self):
        raw, _ = self.data.accept()
        raw.settimeout(5)
        self.data.close()
        channel = self.context.wrap_socket(raw, server_side=True)
        self.seen.append(channel.session_reused)
        if channel.session_reused:
            return channel
        # What vsftpd says with its default require_ssl_reuse=YES. ProFTPD and FileZilla
        # Server refuse the same.
        channel.close()
        self.say("522 SSL connection failed; session reuse required")
        return None

    def run(self):
        self.say("220 ready")
        while line := self.file.readline():
            word, _, rest = line.decode().strip().partition(" ")
            if word.upper() == "QUIT":
                return self.say("221 bye")
            getattr(self, f"do_{word.lower()}", self.unknown)(rest)

    def unknown(self, _rest):
        self.say("500 unknown")

    def do_auth(self, _rest):
        self.say("234 go on")
        self.sock = self.context.wrap_socket(self.sock, server_side=True)
        self.file = self.sock.makefile("rb")

    def do_user(self, _rest):
        self.say("331 and the password")

    def do_pass(self, rest):
        self.say("230 in" if rest == "fixture-password" else "530 no")

    def do_pbsz(self, _rest):
        self.say("200 ok")

    do_prot = do_type = do_pbsz

    def do_cwd(self, rest):
        self.say("250 ok" if self.local(rest).is_dir() else "550 no such directory")

    def do_mkd(self, rest):
        self.local(rest).mkdir()
        self.say(f'257 "{rest}"')

    def do_pasv(self, _rest):
        self.data = socket.create_server(("127.0.0.1", 0))
        self.data.settimeout(5)
        port = self.data.getsockname()[1]
        self.say(f"227 entering (127,0,0,1,{port >> 8},{port & 255})")

    def do_stor(self, rest):
        self.say("150 send")
        if channel := self.data_channel():
            with channel, self.local(rest).open("wb") as target:
                while chunk := channel.recv(65536):
                    target.write(chunk)
                with contextlib.suppress(OSError):
                    channel.unwrap()
            self.say("226 stored")

    def do_retr(self, rest):
        self.say("150 here it is")
        if channel := self.data_channel():
            with channel:
                channel.sendall(self.local(rest).read_bytes())
                with contextlib.suppress(OSError):
                    channel.unwrap()
            self.say("226 sent")

    def do_rnfr(self, rest):
        self.renamed = self.local(rest)
        self.say("350 to where")

    def do_rnto(self, rest):
        self.renamed.rename(self.local(rest))
        self.say("250 ok")

    def do_size(self, rest):
        file = self.local(rest)
        self.say(f"213 {file.stat().st_size}" if file.is_file() else "550 no such file")

    def do_dele(self, rest):
        self.local(rest).unlink()
        self.say("250 gone")


@pytest.fixture(params=[ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3], ids=["tls12", "tls13"])
def ftps_peer(request, tmp_path, monkeypatch):
    certificate, key = _certificate(tmp_path)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    context.minimum_version = context.maximum_version = request.param
    root = tmp_path / "remote"
    root.mkdir()
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.1)
    stop = threading.Event()
    seen: list[bool] = []

    def serve():
        while not stop.is_set():
            try:
                sock, _ = listener.accept()
            except TimeoutError:
                continue
            sock.settimeout(5)
            session = _Session(sock, context, root, seen)
            with contextlib.suppress(OSError):  # the client closes without a word
                session.run()
            session.sock.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    monkeypatch.setenv("SSL_CERT_FILE", str(certificate))
    monkeypatch.setattr("app.services.backup.resolve_and_pin_host", lambda *_a, **_kw: "127.0.0.1")
    yield SimpleNamespace(
        config={
            "host": "backup.test",
            "port": listener.getsockname()[1],
            "username": "test",
            "password": "fixture-password",
            "use_tls": True,
        },
        root=root,
        seen=seen,
    )
    stop.set()
    thread.join(10)
    listener.close()
    assert not thread.is_alive()


async def test_the_data_channel_continues_the_tls_session(ftps_peer):
    """E1728: vsftpd, ProFTPD and FileZilla Server refuse a data channel with a TLS session
    of its own, so no backup reached such a server with its default settings."""
    backend = FTPStorageBackend(ftps_peer.config)
    data = b"vault-content\x00\xff" * 20_000
    path = await backend.save("test", data, "backup.fsdn")
    assert await backend.exists(path)
    assert await backend.get_size(path) == len(data)
    assert await backend.load(path) == data
    assert await backend.delete(path)
    assert not [item for item in ftps_peer.root.rglob("*") if item.is_file()]
    assert ftps_peer.seen == [True, True]


@pytest.mark.parametrize("transport", [backup_transport, vault_remote_transport])
def test_both_transports_continue_it(ftps_peer, transport):
    (ftps_peer.root / "file").write_bytes(b"vault-content")
    config, got = ftps_peer.config, []
    with transport.ftps_connection(
        config["host"], "127.0.0.1", config["port"], "test", config["password"], True
    ) as client:
        client.retrbinary("RETR /file", got.append)
    assert b"".join(got) == b"vault-content"
    assert ftps_peer.seen == [True]
