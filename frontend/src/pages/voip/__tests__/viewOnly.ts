// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** For tests of what an account sees that may open a page but not change anything on it. */
import { screen } from '@testing-library/react';
import { expect } from 'vitest';
import { useAuthStore, type User } from '@/stores/authStore';

export const VIEW_ONLY_NOTE = 'Your access lets you view this page, but not change anything on it.';

/** Signs in an account with exactly these permissions, as /auth/me gives them. */
export function signInAs(role: string, permissions: string[]): void {
  useAuthStore.setState({
    user: {
      id: 'u-1', username: role, email: `${role}@example.com`, organization_id: 'o1', role, is_active: true,
      is_superuser: role === 'super_admin', is_org_admin: ['super_admin', 'admin', 'org_admin'].includes(role), permissions, roles: [role],
    } as unknown as User,
    isAuthenticated: true,
  });
}

/** Every button (or menu item) with one of these names is there and disabled. */
export function expectDisabled(names: (string | RegExp)[], role: 'button' | 'menuitem' | 'switch' = 'button'): void {
  for (const name of names) {
    for (const control of screen.getAllByRole(role, { name })) {
      if (role === 'menuitem') expect(control).toHaveAttribute('aria-disabled', 'true');
      else expect(control).toBeDisabled();
    }
  }
}
