// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

/** The server's role levels (ROLE_HIERARCHY in backend/app/core/dependencies.py); a parity test compares the two. */
export const ROLE_LEVELS: Record<string, number> = {
  super_admin: 100,
  admin: 80,
  org_admin: 60,
  site_admin: 40,
  operator: 20,
  viewer: 10,
  guest: 0,
};

/** The roles an account can be given, highest first. super_admin is never one: the server refuses to assign it. */
export const ASSIGNABLE_ROLES = ['org_admin', 'site_admin', 'operator', 'viewer'] as const;

/** The roles the caller may give: strictly below their own, as validate_role_assignment on the server requires. */
export function assignableRolesFor(callerRole: string | undefined): readonly string[] {
  const callerLevel = ROLE_LEVELS[callerRole ?? ''] ?? 0;
  return ASSIGNABLE_ROLES.filter((r) => ROLE_LEVELS[r] < callerLevel);
}

const isBelow = (role: string, callerRole: string | undefined) =>
  (ROLE_LEVELS[role] ?? Infinity) < (ROLE_LEVELS[callerRole ?? ''] ?? 0);

/** Whether the caller may change the role this account has now: one below their own, for a super admin too. */
export const mayChangeRole = (callerRole: string | undefined, role: string) => isBelow(role, callerRole);

/** Whether the caller may change, disable or delete another account, as _assert_may_change_account on the server. */
export const mayChangeAccount = (callerRole: string | undefined, role: string) =>
  callerRole === 'super_admin' || isBelow(role, callerRole);
