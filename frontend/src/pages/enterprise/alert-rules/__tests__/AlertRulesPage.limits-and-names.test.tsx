// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What the page says to an account that does not see everything. The rule form called every channel "No provider
 * configured" for an account that may not read the providers, and after a failed read. The rules of the whole
 * organization are hidden from an account limited to sites, and the page said "No rules found".
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import AlertRulesPage from '../AlertRulesPage';
import { alertRulesApi, notificationApi } from '@/lib/api';
import { useAuthStore } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';

vi.setConfig({ testTimeout: 20_000 });

vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  alertRulesApi: { getStats: vi.fn(), listRules: vi.fn(), listAlerts: vi.fn() },
  notificationApi: { getProviders: vi.fn(), getProviderTypes: vi.fn() },
}));

beforeEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  sessionStorage.clear();
  useSiteStore.setState({ selectedSiteId: null });
  useAuthStore.setState({ user: makeUser(), isAuthenticated: true });
  vi.mocked(alertRulesApi.getStats).mockResolvedValue({ data: { active_rules: 0, firing_alerts: 0, alerts_last_24h: 0, critical_firing: 0 } } as never);
  vi.mocked(alertRulesApi.listRules).mockResolvedValue({ data: { rules: [], total: 0 } } as never);
  vi.mocked(alertRulesApi.listAlerts).mockResolvedValue({ data: { alerts: [], total: 0 } } as never);
  vi.mocked(notificationApi.getProviders).mockResolvedValue({ data: [] } as never);
  vi.mocked(notificationApi.getProviderTypes).mockResolvedValue({ data: [] } as never);
});

function renderPage(path = '/alert-rules') {
  const user = userEvent.setup();
  renderWithProviders(<AlertRulesPage />, { initialPath: path, routePath: '/alert-rules/:tab?' });
  return user;
}
async function newRule() {
  const user = renderPage();
  await user.click((await screen.findAllByRole('button', { name: 'New rule' }))[0]);
  return screen.findByRole('dialog');
}
const siteAdmin = (more = {}) => makeUser({ role: 'site_admin', roles: ['site_admin'], is_org_admin: false, permissions: ['alert:read', 'alert:create', 'alert:update'], ...more });

it('does not call a channel without a provider when the account may not read them', async () => {
  useAuthStore.setState({ user: siteAdmin() });
  const dialog = await newRule();
  expect(notificationApi.getProviders).not.toHaveBeenCalled();
  expect(within(dialog).queryByText('No provider configured')).toBeNull();
});

it('does not after a failed read either', async () => {
  vi.mocked(notificationApi.getProviders).mockRejectedValue(new Error('503'));
  const dialog = await newRule();
  expect(within(dialog).queryByText('No provider configured')).toBeNull();
});

it('names a channel without a provider when the list was read', async () => {
  const dialog = await newRule();
  expect(within(dialog).getAllByText('No provider configured')).toHaveLength(5);
});

it('tells an account limited to sites that the rules of the organization are not shown', async () => {
  useAuthStore.setState({ user: siteAdmin({ site_access: { 's-1': 'write' } } as never) });
  renderPage();
  expect(await screen.findByText('Rules for the whole organization are not shown: your account is limited to some sites.')).toBeInTheDocument();
});

it('names the alert on the buttons of its row', async () => {
  vi.mocked(alertRulesApi.listAlerts).mockResolvedValue({
    data: { alerts: [{ id: 'a-1', title: 'CPU above 90', message: 'cpu 95', severity: 'warning', status: 'firing', suppressed: false, occurrence_count: 1, notifications_sent: 0, fired_at: '2026-12-20T00:00:00Z', context: {} }], total: 1 },
  } as never);
  renderPage('/alert-rules/alerts');
  expect(await screen.findByRole('button', { name: 'Acknowledge CPU above 90' })).toBeEnabled();
  expect(screen.getByRole('button', { name: 'Resolve CPU above 90' })).toBeEnabled();
});
