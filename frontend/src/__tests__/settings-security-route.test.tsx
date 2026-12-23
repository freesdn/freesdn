// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Password and MFA belong to the account. `/settings/security` asked for
 * `settings:read`, which operators, viewers and guests do not have, so the
 * profile's "Enable MFA" button led them to the 403 page. It opens for every
 * signed-in user; no other settings page does.
 */
import type { ReactNode } from 'react';
import { render, screen } from '@testing-library/react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('@/stores/authStore', async () => {
  const actual = await vi.importActual<typeof import('@/stores/authStore')>('@/stores/authStore');
  return { ...actual, useInitAuth: () => ({ initAuth: () => {} }) };
});
vi.mock('@/hooks/useWebSocket', () => ({ useWebSocket: () => {} }));
vi.mock('@/hooks/useModules', () => ({ useModulesInit: () => {} }));
vi.mock('@/components/layout', () => ({ MainLayout: ({ children }: { children: ReactNode }) => children }));
vi.mock('@/pages/dashboard/DashboardPage', () => ({ default: () => <p>Dashboard page</p> }));
vi.mock('@/pages/settings/SettingsPage', () => ({ default: () => <p>Settings page</p> }));
vi.mock('@/modules/ModuleRoutes', () => ({ renderModuleRoutes: () => [] }));

import App from '@/App';
import { useAuthStore, type User } from '@/stores/authStore';

function Where() {
  return <output aria-label="location">{useLocation().pathname}</output>;
}
const open = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <App />
      <Where />
    </MemoryRouter>,
  );
const signIn = (permissions: string[] | null) =>
  useAuthStore.setState({
    user: permissions ? ({ id: 'u-1', is_superuser: false, permissions } as unknown as User) : null,
    isAuthenticated: !!permissions, isLoading: false, _isHydrated: true, _isAuthInitialized: true,
  });

beforeEach(() => signIn(['devices:read']));

describe('/settings/security', () => {
  it('opens for a signed-in user without settings:read', async () => {
    open('/settings/security');
    expect(await screen.findByText('Settings page')).toBeInTheDocument();
    expect(screen.getByLabelText('location')).toHaveTextContent('/settings/security');
  });

  it.each(['/settings', '/settings/general', '/settings/access', '/settings/api-keys'])('keeps %s closed for them', async (path) => {
    open(path);
    expect(await screen.findByText('403')).toBeInTheDocument();
    expect(screen.queryByText('Settings page')).not.toBeInTheDocument();
  });

  it('opens the other tabs with settings:read', async () => {
    signIn(['settings:read']);
    open('/settings/general');
    expect(await screen.findByText('Settings page')).toBeInTheDocument();
  });

  it('is closed without a session', async () => {
    signIn(null);
    open('/settings/security');
    await screen.findByLabelText('location');
    expect(screen.getByLabelText('location')).toHaveTextContent('/login');
    expect(screen.queryByText('Settings page')).not.toBeInTheDocument();
  });
});
