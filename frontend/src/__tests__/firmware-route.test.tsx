// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The firmware page reads with firmware:read, which a guest does not have (item 5), so a guest saw the page with
 * every read failing on 403. Both firmware routes now require that permission, as the settings and user pages
 * require theirs, and send a guest to the unauthorized page. The real App routes; the guard records what it asks.
 */
import type { ReactNode } from 'react';
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';

vi.mock('@/stores/authStore', async () => {
  const actual = await vi.importActual<typeof import('@/stores/authStore')>('@/stores/authStore');
  return { ...actual, useInitAuth: () => ({ initAuth: () => {} }) };
});
vi.mock('@/hooks/useWebSocket', () => ({ useWebSocket: () => {} }));
vi.mock('@/hooks/useModules', () => ({ useModulesInit: () => {} }));
vi.mock('@/components/auth', () => {
  const Stub = () => null;
  return {
    ProtectedRoute: ({ children, requiredPermissions = [] }: { children: ReactNode; requiredPermissions?: string[] }) => (
      <section aria-label="guard" data-permissions={requiredPermissions.join(',')}>{children}</section>
    ),
    LoginPage: Stub, RegisterPage: Stub, ForgotPasswordPage: Stub, UnauthorizedPage: Stub,
  };
});
vi.mock('@/components/layout', () => ({ MainLayout: ({ children }: { children: ReactNode }) => children }));
vi.mock('@/pages/dashboard/DashboardPage', () => ({ default: () => <p>Dashboard page</p> }));
vi.mock('@/pages/firmware', () => ({ FirmwarePage: () => <p>Firmware page</p> }));
vi.mock('@/modules/ModuleRoutes', () => ({ renderModuleRoutes: () => [] }));

import App from '@/App';

describe('/firmware', () => {
  it.each(['/firmware', '/firmware/repository'])('%s requires firmware:read', async (path) => {
    render(
      <MemoryRouter initialEntries={[path]}>
        <App />
      </MemoryRouter>,
    );
    const page = await screen.findByText('Firmware page');
    expect(page.closest('section[aria-label="guard"]')?.getAttribute('data-permissions')).toBe('firmware:read');
  });
});
