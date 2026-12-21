# SPDX-License-Identifier: AGPL-3.0-only
"""SMTP connects to an address of its host checked once (security review 2026-12-12,
Low: SMTP resolved its host unchecked, so a provider could point the server at its own
loopback or the cloud metadata address). A relay on the LAN stays fine; a name that does
not resolve stays an unreachable host, retried; the name stays the session's for the
STARTTLS certificate check (tests/services/test_sla_report_mail.py, over a real peer)."""

import socket

import pytest

from app.services import notification as nt
from app.services.sla_report_mail import send_notice
from app.tasks.notification_retry import is_transient_error


@pytest.mark.parametrize("host", ["127.0.0.1", "::1", "169.254.169.254", "0.0.0.0"])
async def test_an_address_smtp_must_not_reach_is_refused(host) -> None:
    with pytest.raises(ValueError, match="SSRF"):
        await nt._smtp_address(host, 587)


@pytest.mark.parametrize("host", ["10.0.0.25", "192.168.1.5", "fd00::25", "203.0.113.7"])
async def test_a_relay_on_the_lan_or_outside_is_its_own_address(host) -> None:
    assert await nt._smtp_address(host, 587) == (host,)


async def test_a_name_that_does_not_resolve_is_unreachable_not_refused(monkeypatch) -> None:
    async def _no_answer(host, port, **kwargs):
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    monkeypatch.setattr("app.core.http_client.checked_addresses", _no_answer)
    with pytest.raises(socket.gaierror):
        await nt._smtp_address("relay.example.test", 587)


async def test_the_session_connects_to_the_checked_address(monkeypatch) -> None:
    seen = []

    async def _answers(host, port, **kwargs):
        seen.append((host, port))
        return ["192.0.2.25"]

    opened = []

    class _Session:
        def __init__(self, host, address, port, timeout):
            opened.append((host, address, port))

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def starttls(self, context):
            pass

        def login(self, user, secret):
            pass

        def send_message(self, msg, from_addr, to_addrs):
            return {}

    monkeypatch.setattr("app.core.http_client.checked_addresses", _answers)
    monkeypatch.setattr(nt, "_open_smtp", _Session)
    provider = nt.SMTPProvider(
        {"host": "relay.example.test", "port": 587, "from_email": "a@example.test"}
    )

    result = await provider.send("b@example.test", nt.NotificationPayload("t", "b"))

    assert result.success
    assert seen == [("relay.example.test", 587)]
    assert opened == [("relay.example.test", ("192.0.2.25",), 587)]


async def test_a_refused_smtp_host_is_a_lasting_configuration_error(monkeypatch) -> None:
    def _no_session(*a, **k):
        raise AssertionError("a refused host was connected to")

    monkeypatch.setattr(nt, "_open_smtp", _no_session)
    provider = nt.SMTPProvider(
        {"host": "127.0.0.1", "port": 25, "from_email": "a@example.test", "use_tls": True}
    )

    result = await provider.send("b@example.test", nt.NotificationPayload("t", "b"))
    ok, message = await provider.verify()

    assert not result.success and "SSRF" in (result.error or "")
    assert not is_transient_error(result.error)
    assert not ok and "SSRF" in message
    notice = await send_notice(provider, "b@example.test", "https://x.test/r", "<m@x.test>")
    assert (notice.state, notice.error_code) == ("failed", "smtp_host_refused")


async def test_a_notice_to_a_host_that_does_not_resolve_is_a_retry(monkeypatch) -> None:
    async def _no_answer(host, port, **kwargs):
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    monkeypatch.setattr("app.core.http_client.checked_addresses", _no_answer)
    provider = nt.SMTPProvider(
        {"host": "relay.example.test", "port": 587, "from_email": "a@example.test"}
    )

    notice = await send_notice(provider, "b@example.test", "https://x.test/r", "<m@x.test>")

    assert (notice.state, notice.error_code) == ("retry", "smtp_connection_interrupted")


def test_the_session_tries_each_checked_address_in_turn(monkeypatch) -> None:
    """12-17 evening reviews (Medium, Low): the session went to the first checked
    address only, so a relay whose name answers with an IPv6 address first could not
    be reached from a host without IPv6."""
    tried = []

    class _Sock:
        def settimeout(self, _value: float) -> None:
            return None

    sock = _Sock()

    def _connect(address, timeout, source):
        tried.append(address)
        if address[0] == "2001:db8::25":
            raise OSError("Network is unreachable")
        return sock

    monkeypatch.setattr(nt.socket, "create_connection", _connect)
    session = nt._PinnedSMTP.__new__(nt._PinnedSMTP)
    session._addresses = ("2001:db8::25", "192.0.2.25")
    session.source_address = None

    assert session._get_socket("relay.example.test", 587, 5.0) is sock
    assert tried == [("2001:db8::25", 587), ("192.0.2.25", 587)]


def test_the_last_failure_stands_when_no_address_answers(monkeypatch) -> None:
    def _connect(address, timeout, source):
        raise OSError(f"no route to {address[0]}")

    monkeypatch.setattr(nt.socket, "create_connection", _connect)
    session = nt._PinnedSMTP.__new__(nt._PinnedSMTP)
    session._addresses = ("2001:db8::25", "192.0.2.25")
    session.source_address = None

    with pytest.raises(OSError, match="192.0.2.25"):
        session._get_socket("relay.example.test", 587, 5.0)


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def monotonic(self) -> float:
        return self.now


def test_every_address_shares_one_timeout(monkeypatch) -> None:
    """12-17 late review (High): three addresses timing out at ten seconds each outlasted
    the sender's thirty-second bound, and the thread went on to deliver through a fourth
    after the send was set for a retry. All addresses now share the one timeout."""
    clock = _Clock()
    given = []

    def _connect(address, timeout, source):
        given.append((address[0], timeout))
        clock.now += timeout if address[0] != "192.0.2.1" else 1.0
        raise OSError(f"no answer from {address[0]}")

    monkeypatch.setattr(nt, "time", clock)
    monkeypatch.setattr(nt.socket, "create_connection", _connect)
    session = nt._PinnedSMTP.__new__(nt._PinnedSMTP)
    session._addresses = ("192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4")
    session.source_address = None

    with pytest.raises(OSError, match="192.0.2.2"):
        session._get_socket("relay.example.test", 587, 10.0)

    assert given == [("192.0.2.1", 10.0), ("192.0.2.2", 9.0)]


def test_the_session_reads_and_writes_with_its_whole_timeout(monkeypatch) -> None:
    """12-18 review (High): the connect's budget left after a slow first address became
    the socket's I/O timeout, so a relay given a fifth of a second to acknowledge the
    message failed the send, and its retry sent it again."""
    clock = _Clock()

    class _Socket:
        timeout = None

        def settimeout(self, value):
            self.timeout = value

    opened = _Socket()

    def _connect(address, timeout, source):
        if address[0] == "192.0.2.1":
            clock.now += 9.8
            raise OSError("no answer from 192.0.2.1")
        opened.timeout = timeout
        return opened

    monkeypatch.setattr(nt, "time", clock)
    monkeypatch.setattr(nt.socket, "create_connection", _connect)
    session = nt._PinnedSMTP.__new__(nt._PinnedSMTP)
    session._addresses = ("192.0.2.1", "192.0.2.2")
    session.source_address = None

    sock = session._get_socket("relay.example.test", 587, 10.0)

    assert sock is opened
    assert sock.timeout == 10.0


class _Wire:
    """A connected socket that keeps what was written and the timeout last set."""

    def __init__(self) -> None:
        self.sent: list[bytes] = []
        self.timeout: float | None = None

    def settimeout(self, value: float) -> None:
        self.timeout = value

    def sendall(self, data: bytes) -> None:
        self.sent.append(data)


def _held_session(clock: _Clock, left: float, given_up=None, submitted=None):
    import threading

    session = nt._PinnedSMTP.__new__(nt._PinnedSMTP)
    session.sock = _Wire()
    session.timeout = 10.0
    session.command_encoding = "ascii"  # set by SMTP.__init__, not run here
    session.hold_to(clock.now + left, given_up or threading.Event(), submitted)
    return session


def test_no_command_is_sent_once_the_senders_bound_has_passed(monkeypatch) -> None:
    """12-18 recheck (High): the sender records a send as failed once its outer bound
    passes and sets it for a retry; the thread went on, a relay slow at every step took
    the message after that, and the retry delivered it again."""
    import threading

    clock = _Clock()
    monkeypatch.setattr(nt, "time", clock)
    late = _held_session(clock, 30.0)
    clock.now += 31.0
    given_up = threading.Event()
    cancelled = _held_session(clock, 30.0, given_up)
    given_up.set()

    for session in (late, cancelled):
        with pytest.raises(TimeoutError):
            session.mail("a@example.test")
        with pytest.raises(TimeoutError):
            session.rcpt("b@example.test")
        assert session.sock.sent == []


def test_the_message_is_sent_only_with_a_whole_step_left(monkeypatch) -> None:
    """The submission starts only with a whole step's timeout left: a relay that used
    most of the bound before it is not sent the message to acknowledge in a moment. One
    reached after a slow connect (12-18 review) keeps its whole timeout for each step,
    and no step waits past the bound."""
    import smtplib

    clock = _Clock()
    monkeypatch.setattr(nt, "time", clock)
    monkeypatch.setattr(smtplib.SMTP, "getreply", lambda _self: (250, b"ok"))

    short = _held_session(clock, 9.5)
    with pytest.raises(TimeoutError):
        short.mail("a@example.test")
    assert short.sock.sent == []

    after_slow_connect = _held_session(clock, 20.2)
    assert after_slow_connect.mail("a@example.test") == (250, b"ok")
    assert [s.lower() for s in after_slow_connect.sock.sent] == [b"mail from:<a@example.test>\r\n"]
    assert after_slow_connect.sock.timeout == 10.0
    clock.now += 14.2
    after_slow_connect.rcpt("b@example.test")
    assert after_slow_connect.sock.timeout == pytest.approx(6.0)


async def test_the_sender_bounds_its_session_and_gives_up_on_it(monkeypatch) -> None:
    """The session is given the sender's own bound, and told when the sender stops
    waiting for it, so it sends nothing after the send was recorded as failed."""
    import asyncio
    import time

    held = []

    class _Slow:
        def __init__(self, host, address, port, timeout):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def hold_to(self, deadline, given_up, submitted=None):
            held.append((deadline, given_up))

        def starttls(self, context):
            time.sleep(0.5)

        def send_message(self, msg, from_addr, to_addrs):
            return {}

    async def _address(host, port):
        return ("192.0.2.25",)

    monkeypatch.setattr(nt, "_SMTP_TOTAL_TIMEOUT_SECONDS", 0.2)
    monkeypatch.setattr(nt, "_smtp_address", _address)
    monkeypatch.setattr(nt, "_open_smtp", _Slow)
    provider = nt.SMTPProvider({"host": "relay.example.test", "from_email": "a@example.test"})
    started = time.monotonic()

    result = await provider.send("b@example.test", nt.NotificationPayload("t", "b"))

    assert not result.success
    [(deadline, given_up)] = held
    assert started < deadline <= started + 0.3
    assert given_up.is_set()
    await asyncio.sleep(0.5)  # the thread ends; nothing is left running


async def test_a_message_the_relay_took_is_not_a_failed_send(monkeypatch) -> None:
    """12-18 recheck: the relay accepted the message and its QUIT then failed (or the
    bound passed while the session closed): the send was recorded as failed, and its
    retry delivered the message twice."""

    class _Took:
        def __init__(self, host, address, port, timeout):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            raise TimeoutError("the relay did not answer QUIT")

        def starttls(self, context):
            pass

        def send_message(self, msg, from_addr, to_addrs):
            return {}

    async def _address(host, port):
        return ("192.0.2.25",)

    monkeypatch.setattr(nt, "_smtp_address", _address)
    monkeypatch.setattr(nt, "_open_smtp", _Took)
    provider = nt.SMTPProvider({"host": "relay.example.test", "from_email": "a@example.test"})

    result = await provider.send("b@example.test", nt.NotificationPayload("t", "b"))

    assert result.success


def test_the_message_itself_goes_out_only_with_a_whole_step_left(monkeypatch) -> None:
    """12-18 (High): the reserve was checked at MAIL alone. MAIL, RCPT and the
    DATA invitation could use it up, the message went out with a moment left, and the
    relay acknowledged it after the sender gave up: the retry sent it twice. It is
    checked again before DATA and before the message, which is marked once it went
    out; a sender that gave up first is sent no message, and the mark is cleared."""
    import smtplib
    import threading

    clock = _Clock()
    monkeypatch.setattr(nt, "time", clock)
    replies = []

    def _reply(_self):
        seconds, reply = replies.pop(0)
        clock.now += seconds
        return reply

    monkeypatch.setattr(smtplib.SMTP, "getreply", _reply)
    submitted = threading.Event()

    late = _held_session(clock, 9.0, submitted=submitted)
    with pytest.raises(TimeoutError):
        late.data(b"hello")
    assert late.sock.sent == []

    invited_late = _held_session(clock, 11.0, submitted=submitted)
    replies[:] = [(2.0, (354, b"go on"))]
    with pytest.raises(TimeoutError):
        invited_late.data(b"hello")
    assert [s.lower() for s in invited_late.sock.sent] == [b"data\r\n"]
    assert not submitted.is_set()

    in_time = _held_session(clock, 25.0, submitted=submitted)
    replies[:] = [(1.0, (354, b"go on")), (1.0, (250, b"queued"))]
    assert in_time.data(b"hello") == (250, b"queued")
    assert in_time.sock.sent[1] == b"hello\r\n.\r\n"
    assert submitted.is_set()

    given_up, mark = threading.Event(), threading.Event()
    stopped = _held_session(clock, 25.0, given_up, submitted=mark)

    def _invite_then_give_up(_self):
        given_up.set()
        return (354, b"go on")

    monkeypatch.setattr(smtplib.SMTP, "getreply", _invite_then_give_up)
    with pytest.raises(TimeoutError):
        stopped.data(b"hello")
    assert len(stopped.sock.sent) == 1
    assert not mark.is_set()


@pytest.mark.parametrize("refused", [False, True])
async def test_a_message_sent_whose_answer_never_came_is_not_sent_again(
    monkeypatch, refused
) -> None:
    """12-18 (High): the message went out and the relay's answer to it never
    came: the send was recorded as failed, and its retry delivered the message twice.
    It is recorded as sent, said to be unconfirmed; a refusal the relay answered with
    stays a failed send."""
    import smtplib

    class _Unanswered:
        def __init__(self, host, address, port, timeout):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def hold_to(self, deadline, given_up, submitted=None):
            self.submitted = submitted

        def starttls(self, context):
            pass

        def send_message(self, msg, from_addr, to_addrs):
            self.submitted.set()
            if refused:
                # As the session does with a refusal (``_PinnedSMTP._refused``).
                self.submitted.refusal = 554
                self.submitted.clear()
                raise smtplib.SMTPDataError(554, b"refused")
            raise TimeoutError("the SMTP session ran out of time")

    async def _address(host, port):
        return ("192.0.2.25",)

    monkeypatch.setattr(nt, "_smtp_address", _address)
    monkeypatch.setattr(nt, "_open_smtp", _Unanswered)
    provider = nt.SMTPProvider({"host": "relay.example.test", "from_email": "a@example.test"})

    result = await provider.send("b@example.test", nt.NotificationPayload("t", "b"))

    if refused:
        assert not result.success
        assert result.error == "SMTP permanent failure (code 554)"
    else:
        assert result.success
        assert result.error == nt._SMTP_UNCONFIRMED


@pytest.mark.parametrize(
    ("answer", "taken"),
    [
        ((250, b"queued"), True),
        ((25, b""), True),
        ((-1, b"garbled"), True),
        ((451, b"try later"), False),
        ((421, b"closing"), False),
        ((554, b"refused"), False),
    ],
)
def test_only_a_refusal_says_the_relay_did_not_take_the_message(monkeypatch, answer, taken) -> None:
    """(High)smtplib raises on any answer to the message but 250, and every
    one was read as a refusal. A reply cut short (25 of 250) or one smtplib could not
    read may be the relay's acceptance: the message stays possibly taken. Only a
    negative completion (4xx, 5xx) clears the mark, and says with what."""
    import smtplib

    clock = _Clock()
    monkeypatch.setattr(nt, "time", clock)
    replies = [(354, b"go on"), answer]
    monkeypatch.setattr(smtplib.SMTP, "getreply", lambda _self: replies.pop(0))
    submitted = nt._Submission()
    session = _held_session(clock, 25.0, submitted=submitted)

    assert session.data(b"hello") == answer

    assert submitted.is_set() is taken
    assert submitted.refusal == (None if taken else answer[0])


class _Line(_Wire):
    def close(self) -> None:
        return None


def _scripted(monkeypatch, replies):
    """A real session over a wire that keeps what was sent; the relay's replies come in
    order (a callable is called with the session first)."""
    import smtplib

    def _reply(session):
        reply = replies.pop(0)
        return reply(session) if callable(reply) else reply

    monkeypatch.setattr(smtplib.SMTP, "getreply", _reply)
    session = nt._PinnedSMTP.__new__(nt._PinnedSMTP)
    smtplib.SMTP.__init__(session, "", 0, local_hostname="sender.example.test", timeout=10.0)
    session._addresses = ()
    session.sock = _Line()

    async def _address(host, port):
        return ("192.0.2.25",)

    monkeypatch.setattr(nt, "_smtp_address", _address)
    monkeypatch.setattr(nt, "_open_smtp", lambda *_a, **_k: session)
    return session


_BEFORE_THE_MESSAGE = [(250, b"relay"), (250, b"ok"), (250, b"ok"), (354, b"go on")]


async def test_a_reply_cut_short_after_the_message_is_not_a_failed_send(monkeypatch) -> None:
    """(High)the relay took the message and sent two bytes of its 250 before
    the connection dropped; smtplib read code 25 and raised, and the send was retried
    as refused: the message was delivered twice. It is recorded as sent, unconfirmed."""
    session = _scripted(
        monkeypatch, [*_BEFORE_THE_MESSAGE, (25, b""), (250, b"reset"), (221, b"bye")]
    )
    wire = session.sock  # smtplib's close drops it from the session
    provider = nt.SMTPProvider(
        {"host": "relay.example.test", "from_email": "a@example.test", "use_tls": False}
    )

    result = await provider.send("b@example.test", nt.NotificationPayload("t", "b"))

    assert result.success
    assert result.error == nt._SMTP_UNCONFIRMED
    assert sum(sent.endswith(b"\r\n.\r\n") for sent in wire.sent) == 1


async def test_a_refusal_whose_cleanup_stalls_stays_a_refusal(monkeypatch) -> None:
    """(High)the relay refused the message (451), then did not answer the RSET
    smtplib sends after a refusal; the sender's bound passed meanwhile, and the send was
    recorded as sent, possibly taken: the retry the refusal asked for was lost. It stays
    a refusal, retried."""
    import asyncio

    def _stall(session):
        session._given_up.wait(5.0)  # until the sender has given up on the session
        return (250, b"reset")

    _scripted(monkeypatch, [*_BEFORE_THE_MESSAGE, (451, b"try later"), _stall])
    monkeypatch.setattr(nt, "_SMTP_TOTAL_TIMEOUT_SECONDS", 1.0)
    monkeypatch.setattr(nt, "_SMTP_SUBMIT_RESERVE_SECONDS", 0.0)
    provider = nt.SMTPProvider(
        {"host": "relay.example.test", "from_email": "a@example.test", "use_tls": False}
    )

    result = await provider.send("b@example.test", nt.NotificationPayload("t", "b"))

    assert not result.success
    assert result.error == "SMTP temporary failure (code 451)"
    assert is_transient_error(result.error)
    await asyncio.sleep(0.3)  # the thread ends; nothing is left running


def test_a_reply_that_came_late_leaves_the_next_step_its_own_time(monkeypatch) -> None:
    """(Medium)the reply's reader left on the socket what the reply had
    left, so a STARTTLS invitation whose last bytes came at 9.9 seconds left its
    handshake a tenth of a second. After a reply the socket has a whole step again,
    never past the sender's bound."""
    import threading

    clock = _Clock()
    monkeypatch.setattr(nt, "time", clock)
    original = nt._ReplyReader.readinto

    def _late(self, b):
        clock.now += 9.9  # the reply's last bytes come at the end of its time
        return original(self, b)

    monkeypatch.setattr(nt._ReplyReader, "readinto", _late)
    for bound, after in [(30.0, 10.0), (15.0, 5.1)]:
        ours, relay = socket.socketpair()
        try:
            session = nt._PinnedSMTP.__new__(nt._PinnedSMTP)
            session.sock = ours
            session.timeout = 10.0
            session.hold_to(clock.now + bound, threading.Event())
            relay.sendall(b"220 ready to start TLS\r\n")
            assert session.getreply() == (220, b"ready to start TLS")
            assert ours.gettimeout() == pytest.approx(after)
        finally:
            relay.close()
            ours.close()


def test_the_session_holds_the_senders_bound_from_its_connect_on(monkeypatch) -> None:
    """(Medium)the session was held to the sender's bound only after its
    greeting, so a thread started late spent a whole connect timeout and another
    reading the greeting past it. It is held from the connect on."""
    import contextvars
    import smtplib
    import threading

    clock = _Clock()
    monkeypatch.setattr(nt, "time", clock)
    given = []

    class _Sock:
        def settimeout(self, _value):
            return None

    def _connect(address, timeout, source):
        given.append(timeout)
        return _Sock()

    monkeypatch.setattr(nt.socket, "create_connection", _connect)
    monkeypatch.setattr(nt.socket, "getfqdn", lambda *_a: "sender.example.test")
    monkeypatch.setattr(smtplib.SMTP, "getreply", lambda _self: (220, b"ready"))

    def _open(left: float) -> None:
        nt._SESSION_HOLD.set((clock.now + left, threading.Event(), None))
        nt._PinnedSMTP("relay.example.test", ("192.0.2.25",), 25, 10.0)

    contextvars.copy_context().run(_open, 3.0)
    assert given == [pytest.approx(3.0)]

    with pytest.raises(TimeoutError):
        contextvars.copy_context().run(_open, -1.0)
    assert len(given) == 1  # past the bound: no connect at all
    assert nt._SESSION_HOLD.get() is None


def test_a_reply_is_read_within_its_time_however_the_relay_sends_it(monkeypatch) -> None:
    """12-18 (Medium): smtplib reads a reply line by line, each read with the
    whole timeout, so a relay trickling its greeting or a reply held the thread past
    the sender's bound. The whole reply now has the timeout, never past the bound."""
    import smtplib

    class _Ticking(_Clock):
        def monotonic(self) -> float:
            self.now += 6.0
            return self.now

    monkeypatch.setattr(nt, "time", _Ticking())
    read_with = []
    original = nt._ReplyReader.readinto

    def _recorded(self, b):
        try:
            return original(self, b)
        finally:
            read_with.append(self._held.gettimeout())

    monkeypatch.setattr(nt._ReplyReader, "readinto", _recorded)

    ours, relay = socket.socketpair()
    try:
        session = nt._PinnedSMTP.__new__(nt._PinnedSMTP)
        session.sock = ours
        session.timeout = 10.0
        relay.sendall(b"220 ready\r\n")
        assert session.getreply() == (220, b"ready")
        assert read_with == [pytest.approx(4.0)]
        relay.sendall(b"250-first line\r\n")  # the rest never comes
        with pytest.raises(smtplib.SMTPServerDisconnected, match="ran out of time"):
            session.getreply()
        assert session.sock is None
    finally:
        relay.close()


@pytest.mark.parametrize(
    ("refusal", "quit_reply", "error", "retried"),
    [
        (451, 550, "SMTP temporary failure (code 451)", True),
        (550, 451, "SMTP permanent failure (code 550)", False),
    ],
)
async def test_the_messages_refusal_wins_over_its_cleanup(
    monkeypatch, refusal, quit_reply, error, retried
) -> None:
    """(High)the relay refused the message with 451, took the RSET, then
    answered the QUIT with 550. smtplib's exit raised the QUIT's 550 over the 451, and
    the send was recorded as a permanent failure: the retry the 451 asked for was lost.
    The other way round, a message the relay refused for good was retried."""
    _scripted(
        monkeypatch,
        [*_BEFORE_THE_MESSAGE, (refusal, b"refused"), (250, b"reset"), (quit_reply, b"bye")],
    )
    provider = nt.SMTPProvider(
        {"host": "relay.example.test", "from_email": "a@example.test", "use_tls": False}
    )

    result = await provider.send("b@example.test", nt.NotificationPayload("t", "b"))

    assert not result.success
    assert result.error == error
    assert is_transient_error(result.error) is retried


async def test_the_senders_session_is_held_to_its_bound_from_the_connect(monkeypatch) -> None:
    """(Low)the test above sets the session's bound itself. Through the sender:
    its thread hands the session the bound before the connect, so the connect is given
    what is left of the sender's bound, not a whole timeout. (Low): the worker
    thread starts a second late (a busy pool), and the connect is given what is left
    of the bound the sender set before it: a bound set in the thread would give a late
    worker the whole three seconds again."""
    import asyncio
    import smtplib
    import time

    given = []
    to_thread = asyncio.to_thread

    async def _late_worker(func, /, *args, **kwargs):
        def _late():
            time.sleep(1.0)
            return func(*args, **kwargs)

        return await to_thread(_late)

    def _connect(address, timeout, source):
        given.append(timeout)
        return _Line()

    replies = [
        (220, b"ready"),
        *_BEFORE_THE_MESSAGE,
        (250, b"queued"),
        (221, b"bye"),
    ]

    async def _address(host, port):
        return ("192.0.2.25",)

    monkeypatch.setattr(nt.socket, "create_connection", _connect)
    monkeypatch.setattr(nt.socket, "getfqdn", lambda *_a: "sender.example.test")
    monkeypatch.setattr(smtplib.SMTP, "getreply", lambda _self: replies.pop(0))
    monkeypatch.setattr(nt, "_smtp_address", _address)
    monkeypatch.setattr(nt, "_SMTP_TOTAL_TIMEOUT_SECONDS", 3.0)
    monkeypatch.setattr(nt, "_SMTP_SUBMIT_RESERVE_SECONDS", 0.0)
    monkeypatch.setattr(nt.asyncio, "to_thread", _late_worker)
    provider = nt.SMTPProvider(
        {"host": "relay.example.test", "from_email": "a@example.test", "use_tls": False}
    )

    result = await provider.send("b@example.test", nt.NotificationPayload("t", "b"))

    assert result.success and result.error is None
    # Three seconds less the second the worker started late (a whole timeout is 10 s).
    assert len(given) == 1 and 0 < given[0] <= 2.2
    assert not replies
