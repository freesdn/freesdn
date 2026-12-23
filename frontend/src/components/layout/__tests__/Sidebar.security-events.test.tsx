// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The alert badge reads the security events only for those who may: GET /audit/security answers anyone else 403.
 * With a minimum severity it counts the incidents itself, in every active state and not only the open ones.
 */
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';

import { api } from '@/lib/api';
import { useAlertBadgeStore } from '@/stores/alertBadgeStore';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import { MainLayout } from '../MainLayout';

vi.mock('../../cameras/CameraEventAlerts', () => ({ EventToastContainer: () => null }));

const adapter = api.defaults.adapter;
let asked: string[];
beforeEach(() => {
  asked = [];
  vi.stubGlobal('matchMedia', (query: string) => ({ matches: true, media: query, addEventListener: () => {}, removeEventListener: () => {} }));
  api.defaults.adapter = async (config) => {
    asked.push(String(config.url));
    return { data: {}, status: 200, statusText: 'OK', headers: {}, config };
  };
});
afterEach(() => {
  api.defaults.adapter = adapter;
  useAuthStore.setState({ user: null, isAuthenticated: false });
  vi.unstubAllGlobals();
});

it.each([[false, false], [true, true]])('organization administrator: %s, asks for the security events: %s', async (isOrgAdmin, asks) => {
  useAuthStore.setState({
    user: { id: 'u-1', is_org_admin: isOrgAdmin, is_superuser: false, permissions: [], roles: [] } as unknown as User, isAuthenticated: true,
  });
  renderWithProviders(<MainLayout><p>Page</p></MainLayout>);
  await waitFor(() => expect(asked).toContain('/correlation/stats'));
  expect(asked.includes('/audit/security')).toBe(asks);
});

it('counts incidents under investigation too when a minimum severity is set', async () => {
  const before = useAlertBadgeStore.getState();
  useAlertBadgeStore.setState({ minSeverity: 'warning', lastReviewedAt: null, sources: { security: false, rules: false, incidents: true } });
  api.defaults.adapter = async (config) => {
    const status = (config.params as { status?: string } | undefined)?.status;
    const incidents = config.url === '/correlation/incidents' && status ? [{ id: status, status, severity: 'high', opened_at: '2026-12-22T01:00:00Z' }] : [];
    return { data: status ? { incidents } : { items: [], notifications: [] }, status: 200, statusText: 'OK', headers: {}, config };
  };
  useAuthStore.setState({ user: { id: 'u-1', is_org_admin: true, is_superuser: false, permissions: [], roles: [] } as unknown as User, isAuthenticated: true });
  try {
    renderWithProviders(<MainLayout><p>Page</p></MainLayout>);
    await waitFor(() => expect(screen.getAllByRole('button', { name: 'Badge settings' })[0]).toHaveTextContent('3'));
  } finally {
    useAlertBadgeStore.setState(before, true);
  }
});
