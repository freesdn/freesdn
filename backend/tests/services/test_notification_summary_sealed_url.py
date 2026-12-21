"""A provider's config summary shows a sealed webhook address as the mask (SORT row E44).

Since provider urls are sealed at rest, the summary's ``value[:25] + "…"`` showed the
start of a Fernet token ("gAAAAAB…"), meaningless to a reader. A sealed address now reads
as the mask, which an edit may send back to keep the stored address.
"""

from __future__ import annotations

from app.services import notification as nt

Service = nt.NotificationService
MASK = "\u2022" * 8
URL = "https://hooks.example.invalid/in/e44-path-canary"


def test_a_sealed_url_is_summarized_as_the_mask() -> None:
    stored = Service._encrypt_sensitive_config({"url": URL, "webhook_url": URL})
    assert nt.is_encrypted(stored["url"]) and nt.is_encrypted(stored["webhook_url"])

    summary = Service._safe_config_summary(stored)

    assert summary == {"url": MASK, "webhook_url": MASK}


def test_a_plain_url_keeps_its_short_prefix() -> None:
    summary = Service._safe_config_summary({"webhook_url": URL, "url": "https://a.invalid"})

    assert summary == {"webhook_url": URL[:25] + "\u2026", "url": MASK}


def test_the_mask_sent_back_keeps_the_stored_url() -> None:
    stored = Service._encrypt_sensitive_config({"url": URL})
    summary = Service._safe_config_summary(stored)

    assert Service._is_masked_echo("url", summary["url"], {"url": URL})
