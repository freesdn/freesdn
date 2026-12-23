// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Everybody sees that device writes are off; the badge leads to the switch only where that page opens. */
import { afterEach, beforeEach, expect, it } from 'vitest';
import { screen } from '@testing-library/react';

import { useUIStore } from '@/stores';
import { useAuthStore } from '@/stores/authStore';
import { makeUser, renderWithProviders } from '@/test-utils';
import { ReadOnlyBadge } from '../ReadOnlyBadge';

const before = { user: useAuthStore.getState().user, readOnlyMode: useUIStore.getState().readOnlyMode };
beforeEach(() => useUIStore.setState({ readOnlyMode: true }));
afterEach(() => {
  useAuthStore.setState({ user: before.user });
  useUIStore.setState({ readOnlyMode: before.readOnlyMode });
});

it.each([
  { permissions: ['settings:read'], links: 1 },
  { permissions: ['device:read'], links: 0 },
])('shows the badge to $permissions with $links link', ({ permissions, links }) => {
  useAuthStore.setState({ user: makeUser({ is_org_admin: false, permissions }) });
  renderWithProviders(<ReadOnlyBadge collapsed={false} />);
  expect(screen.getByText('Read only')).toBeInTheDocument();
  expect(screen.queryAllByRole('link')).toHaveLength(links);
});
