// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The settings menu: what a user without `settings:read` sees, and what the open page is called. */
import { describe, it, expect, vi } from 'vitest';
import { screen } from '@testing-library/react';
import { SettingsPage } from '@/pages/settings/SettingsPage';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/components/auth', () => ({ UserProfile: () => <p>Password and MFA</p> }));
vi.mock('@/pages/settings/AboutSettingsTab', () => ({ AboutSettingsTab: () => <p>About tab</p> }));

const signIn = (permissions: string[]) =>
  useAuthStore.setState({ user: { id: 'u-1', is_superuser: false, permissions } as unknown as User, isAuthenticated: true });
const open = (tab: string) =>
  // App.tsx mounts the security tab on a route of its own, without the :tab param.
  renderWithProviders(<SettingsPage />, {
    initialPath: `/settings/${tab}`,
    routePath: tab === 'security' ? '/settings/security' : '/settings/:tab',
  });

describe('SettingsPage menu', () => {
  it('shows only the account page to a user who may not read settings', () => {
    signIn(['devices:read']);
    open('security');
    expect(screen.getByText('Password and MFA')).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /general|modules|api keys|notifications/i })).not.toBeInTheDocument();
  });

  it('shows every page to a user who may', () => {
    signIn(['settings:read']);
    open('security');
    expect(screen.getAllByRole('link', { name: /general/i }).length).toBeGreaterThan(0);
  });

  it('names the open page', () => {
    signIn(['settings:read']);
    open('about');
    expect(screen.getByRole('region', { name: /about/i })).toBeInTheDocument();
  });
});
