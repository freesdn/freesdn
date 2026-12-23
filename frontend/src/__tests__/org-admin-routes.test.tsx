// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Pages whose every read the server gives to organization admins only. Below that role they opened and showed "Something
 * went wrong" with a "Try again" that could never work; /organizations was the other way round and refused an
 * organization admin their own organization, which the server lets them read and edit. The real App routes and guard.
 */
import type { ReactNode } from 'react';
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('@/stores/authStore', async () => {
  const actual = await vi.importActual<typeof import('@/stores/authStore')>('@/stores/authStore');
  return { ...actual, useInitAuth: () => ({ initAuth: () => {} }) };
});
vi.mock('@/hooks/useWebSocket', () => ({ useWebSocket: () => {} }));
vi.mock('@/hooks/useModules', () => ({ useModulesInit: () => {} }));
vi.mock('@/components/auth', async () => {
  const { ProtectedRoute } = await vi.importActual<typeof import('@/components/auth/ProtectedRoute')>(
    '@/components/auth/ProtectedRoute',
  );
  const Stub = () => null;
  return {
    ProtectedRoute,
    LoginPage: Stub, RegisterPage: Stub, ForgotPasswordPage: Stub, UnauthorizedPage: () => <p>Not for you</p>,
  };
});
vi.mock('@/components/layout', () => ({ MainLayout: ({ children }: { children: ReactNode }) => children }));
vi.mock('@/pages/dashboard/DashboardPage', () => ({ default: () => <p>Dashboard page</p> }));
vi.mock('@/pages/organizations/OrganizationsPage', () => ({ default: () => <p>The page</p> }));
vi.mock('@/pages/organizations/OrganizationDetailPage', () => ({ default: () => <p>The page</p> }));
vi.mock('@/pages/users/UsersPage', () => ({ default: () => <p>The page</p> }));
vi.mock('@/pages/automation', () => ({ AutomationPage: () => <p>The page</p> }));
vi.mock('@/pages/webhooks', () => ({ WebhooksPage: () => <p>The page</p> }));
vi.mock('@/pages/integrations', () => ({ IntegrationsPage: () => <p>The page</p> }));
vi.mock('@/pages/security', () => ({ SecurityPage: () => <p>The page</p> }));
vi.mock('@/modules/ModuleRoutes', () => ({ renderModuleRoutes: () => [] }));

import App from '@/App';
import { useAuthStore, type User } from '@/stores/authStore';

const before = useAuthStore.getState();
afterEach(() => {
  useAuthStore.setState({ user: before.user, isAuthenticated: before.isAuthenticated });
});

function openAs(role: string, permissions: string[], path: string) {
  useAuthStore.setState({
    user: {
      id: 'me', role, permissions, organization_id: 'o-1', is_superuser: role === 'super_admin',
      is_org_admin: role === 'super_admin' || role === 'org_admin',
    } as unknown as User,
    isAuthenticated: true, isLoading: false, _isHydrated: true, _isAuthInitialized: true,
  });
  render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );
}

const PATHS = [
  '/organizations', '/organizations/o-1', '/organizations/o-1/settings', '/users', '/automation', '/automation/history',
  '/webhooks', '/integrations', '/security', '/security/logs',
];

describe('pages for organization admins', () => {
  it.each(PATHS)('%s opens for an organization admin', async (path) => {
    openAs('org_admin', ['user:read', 'audit:read'], path);
    expect(await screen.findByText('The page')).toBeInTheDocument();
  });

  it.each(PATHS)('%s sends a site admin to the unauthorized page', async (path) => {
    openAs('site_admin', ['user:read', 'audit:read', 'settings:read'], path);
    expect(await screen.findByText('Not for you')).toBeInTheDocument();
    expect(screen.queryByText('The page')).toBeNull();
  });

  it('/users opens for a super admin', async () => {
    openAs('super_admin', ['*'], '/users');
    expect(await screen.findByText('The page')).toBeInTheDocument();
  });
});
