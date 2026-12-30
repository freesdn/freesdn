# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What a reply says when a device's TLS certificate is not accepted (SORT E88).

The library's own words ("certificate verify failed: self-signed certificate") read as
a credential's name before a colon, so ``reply_text`` hides them, and an operator who
adds a device with a self-signed certificate learns nothing. Reading the text to exempt
it proved unsafe. The words here come from the exception instead: its type, and the
number OpenSSL gave the failure, choose one of the fixed sentences below. No part of an
exception's text is copied.
"""

from __future__ import annotations

import ssl

from app.core.login_backoff import login_limit_words_in

#: OpenSSL's X509_V_ERR numbers an operator can act on, in fixed words.
_REASONS = {
    2: "its issuer is unknown",
    9: "it is not valid yet",
    10: "it has expired",
    18: "it is self-signed",
    19: "its chain ends in a self-signed certificate",
    20: "its issuer is unknown",
    21: "its issuer is unknown",
    23: "it was revoked",
    62: "it was issued for another host name",
    64: "it was issued for another IP address",
}
_OTHER = "it could not be verified"
_WORDS = "The TLS certificate was not accepted ({})."
#: For a client library that compares the name itself, so OpenSSL has no number for it.
OTHER_HOST_NAME = _WORDS.format(_REASONS[62])
#: Every sentence there is. They hold no part of an error's text.
_SENTENCES = tuple(_WORDS.format(reason) for reason in {*_REASONS.values(), _OTHER})

#: How many linked exceptions are looked at. A client library wraps a failure two or
#: three times, an adapter once or twice more.
_MAX_LINKS = 20


def tls_verify_failure(exc: BaseException) -> str | None:
    """The fixed words for a certificate that was not accepted, when ``exc`` is such a
    failure or was raised because of one (``raise ... from exc``, or raised while it
    was handled); None for anything else. ``raise ... from None`` does not end the
    search: httpcore words every failure of the TLS library that way, so an httpx
    error is linked to its cause only by the context the traceback leaves out. aiohttp's
    own certificate error has the type but not the number, so a link without a known
    number is not the end either."""
    failed = False
    seen: set[int] = set()
    link: BaseException | None = exc
    while link is not None and id(link) not in seen and len(seen) < _MAX_LINKS:
        if isinstance(link, ssl.SSLCertVerificationError):
            failed = True
            code = getattr(link, "verify_code", None)
            if type(code) is int and code in _REASONS:
                return _WORDS.format(_REASONS[code])
        seen.add(id(link))
        link = link.__cause__ or link.__context__
    return _WORDS.format(_OTHER) if failed else None


def without_tls_words(text: str) -> str:
    """``text`` without the fixed sentences, for the check that hides a text which may
    hold a credential: "certificate" is a sensitive name there, so a colon after the
    sentence hid the whole text ("interface wg0 (The TLS certificate ...): ...")."""
    for sentence in _SENTENCES:
        text = text.replace(sentence, " ")
    return text


def tls_words_in(text: object) -> str | None:
    """The fixed sentence ``text`` holds, for a reply that shows a fixed diagnosis and
    none of the text itself. Only the constant is returned, never a part of ``text``. An
    exception is read by its text: ldap3 passes on no more of a certificate failure."""
    if isinstance(text, BaseException):
        text = str(text)
    if isinstance(text, str):
        for sentence in _SENTENCES:
            if sentence in text:
                return sentence
    return None


def with_tls_reason(message: str, exc: BaseException) -> str:
    """An adapter's own short message, with the fixed words after it when ``exc`` is a
    certificate that was not accepted. For a result that shows none of the error's
    own text ("Could not connect to OPNsense")."""
    words = tls_verify_failure(exc)
    return f"{message.rstrip('.')}. {words}" if words else message


def failure_name(exc: BaseException) -> str:
    """An error's class name, for a result that shows none of the error's text. A
    certificate that was not accepted, or a console that takes no more logins for now
    (E1535), is added in its fixed words. The class name stays
    in front: the pollers read it to tell a device that did not answer from one that
    refused (``app.adapters.io_policy``)."""
    words = tls_verify_failure(exc) or login_limit_words_in(exc)
    return f"{type(exc).__name__}: {words}" if words else type(exc).__name__


def failure_in_words(exc: BaseException) -> str:
    """:func:`failure_name` for a person: what a class name such as FreePBXConnectionError
    says, in words and without any of the error's own text (E1771)."""
    if words := tls_verify_failure(exc) or login_limit_words_in(exc):
        return words
    kinds = [kind.__name__ for kind in type(exc).__mro__]
    if any("Timeout" in name for name in kinds):
        return "the device did not answer in time"
    if any("Auth" in name for name in kinds):
        return "the device did not accept the login"
    if any("Connect" in name for name in kinds):
        return "the device could not be reached"
    return type(exc).__name__
