# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
Regression: an SSO provider's group->role ``role_mapping`` must be tier-capped
exactly like ``default_role``.

A self-audit found ``_validate_default_role`` guarded ``default_role`` but NOT
``role_mapping``; ``_map_role`` blocks super_admin from group claims yet does not
tier-check the other roles. ``_validate_role_mapping`` closes the asymmetry; these
lock it. Since S8 a target must be BELOW the caller's role: an org_admin mapping a
group to org_admin minted peers it could not create as accounts.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app.api.v1.endpoints.sso import _validate_default_role, _validate_role_mapping
from app.models import UserRole


def _user(role: str):
    return SimpleNamespace(role=role)


def test_none_or_empty_mapping_is_allowed():
    _validate_role_mapping(None, _user(UserRole.ORG_ADMIN.value))
    _validate_role_mapping({}, _user(UserRole.ORG_ADMIN.value))


def test_super_admin_target_rejected_even_for_super_admin_caller():
    for caller in (UserRole.SUPER_ADMIN.value, UserRole.ORG_ADMIN.value):
        with pytest.raises(HTTPException) as ei:
            _validate_role_mapping({"super_admin": ["admins"]}, _user(caller))
        assert ei.value.status_code == 400


def test_targets_below_caller_tier_allowed():
    # org_admin (tier 1) may map site_admin + operator (lower tiers)
    _validate_role_mapping(
        {"site_admin": ["a"], "operator": ["b"]}, _user(UserRole.ORG_ADMIN.value)
    )
    # a super_admin may map org_admin
    _validate_role_mapping({"org_admin": ["a"]}, _user(UserRole.SUPER_ADMIN.value))


def test_target_at_caller_tier_rejected():
    # an org_admin must not map a group to org_admin: a peer it could not create (S8)
    with pytest.raises(HTTPException) as ei:
        _validate_role_mapping({"org_admin": ["admins"]}, _user(UserRole.ORG_ADMIN.value))
    assert ei.value.status_code == 403


def test_default_role_must_be_below_the_caller():
    with pytest.raises(HTTPException) as ei:
        _validate_default_role("org_admin", _user(UserRole.ORG_ADMIN.value))
    assert ei.value.status_code == 403
    _validate_default_role("site_admin", _user(UserRole.ORG_ADMIN.value))
    _validate_default_role("org_admin", _user(UserRole.SUPER_ADMIN.value))


def test_target_above_caller_tier_rejected():
    # a site_admin must not map a group to org_admin (a higher tier)
    with pytest.raises(HTTPException) as ei:
        _validate_role_mapping({"org_admin": ["admins"]}, _user(UserRole.SITE_ADMIN.value))
    assert ei.value.status_code == 403


def test_invalid_role_name_rejected():
    with pytest.raises(HTTPException) as ei:
        _validate_role_mapping({"wizard": ["g"]}, _user(UserRole.ORG_ADMIN.value))
    assert ei.value.status_code == 400
