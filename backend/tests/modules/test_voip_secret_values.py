# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Which sent values a PBX or phone message may not repeat (secret_values)."""

from app.modules.voip.setting_secrets import secret_values, shown_provider_text


def test_a_secret_field_is_collected_at_any_depth():
    payload = {"extension": {"secret": "s3cret-77", "name": "Front desk"}, "pin": "4321"}
    assert sorted(secret_values(payload)) == ["4321", "s3cret-77"]


def test_a_name_value_pair_is_judged_by_its_name():
    # ARI's /asterisk/variable takes {"variable": NAME, "value": VALUE}.
    assert secret_values({"variable": "SIP_PASSWORD", "value": "hunter22"}) == ["hunter22"]
    assert secret_values({"name": "api_token", "value": "tok-998877"}) == ["tok-998877"]
    assert secret_values([{"variable": "QUEUE_PASS", "value": "q-55"}]) == ["q-55"]


def test_a_pair_with_an_ordinary_name_is_not_a_secret():
    assert secret_values({"variable": "CALLERID_NAME", "value": "Reception"}) == []
    assert secret_values({"value": "no-name-at-all"}) == []


def test_short_values_stay_below_the_cutoff():
    # Deliberate: a one- or two-character value would match almost any message.
    assert secret_values({"variable": "VM_PIN", "value": "12"}) == []


def test_a_message_repeating_a_paired_secret_is_hidden():
    sent = secret_values({"variable": "SIP_PASSWORD", "value": "hunter22"})
    assert "hidden" in shown_provider_text("bad value hunter22 for SIP", secrets=sent)
    assert shown_provider_text("Variable not found", secrets=sent) == "Variable not found"
