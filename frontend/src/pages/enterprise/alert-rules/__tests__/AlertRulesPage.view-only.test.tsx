// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Adding, changing and deleting an alert rule are three permissions on the server (alert_rules.py): what an account
 * may not do is disabled, and the page says so when that is everything.
 */
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import AlertRulesPage from '../AlertRulesPage';
import { alertRulesApi, notificationApi } from '@/lib/api';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  alertRulesApi: { getStats: vi.fn(), listRules: vi.fn(), listAlerts: vi.fn() },
  notificationApi: { getProviders: vi.fn(), getProviderTypes: vi.fn() },
}));

const NOTE = 'Your access lets you view this page, but not change anything on it.';
const rule = {
  id: 'rule-1', name: 'Link down', description: null, rule_type: 'threshold', severity: 'warning', scope: 'organization',
  scope_ids: [], conditions: {}, notification_channels: {}, status: 'active', fire_count: 0, last_evaluated_at: null,
};
const alert = {
  id: 'a-1', title: 'CPU above 90', message: 'cpu 95', severity: 'warning', status: 'firing', suppressed: false, occurrence_count: 1,
  notifications_sent: 0, fired_at: '2026-12-20T00:00:00Z', details: {}, tags: [],
};

const before = useAuthStore.getState().user;
beforeEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  sessionStorage.clear();
  vi.mocked(alertRulesApi.getStats).mockResolvedValue({
    data: { total_rules: 1, active_rules: 1, firing_alerts: 1, critical_firing: 0, alerts_last_24h: 1 },
  } as never);
  vi.mocked(alertRulesApi.listRules).mockResolvedValue({ data: { rules: [rule], total: 1 } } as never);
  vi.mocked(alertRulesApi.listAlerts).mockResolvedValue({ data: { alerts: [alert], total: 1 } } as never);
  vi.mocked(notificationApi.getProviders).mockResolvedValue({ data: [] } as never);
  vi.mocked(notificationApi.getProviderTypes).mockResolvedValue({ data: [] } as never);
});
afterEach(() => { useAuthStore.setState({ user: before }); });

function renderAs(permissions: string[], path = '/alert-rules') {
  useAuthStore.setState({ user: { id: 'u-1', email: 'viewer@example.com', is_superuser: false, permissions } as unknown as User });
  const user = userEvent.setup();
  renderWithProviders(<AlertRulesPage />, { initialPath: path, routePath: '/alert-rules/:tab?' });
  return user;
}

it('offers no rule change to an account that may only look', async () => {
  renderAs(['alert:read']);
  await screen.findByText('Link down');
  expect(screen.getByText(NOTE)).toBeInTheDocument();
  expect(screen.queryAllByRole('checkbox')).toHaveLength(0);
  for (const name of ['New rule', 'Evaluate now', 'Edit Link down', 'Disable Link down', 'Delete Link down']) {
    expect(screen.getByRole('button', { name })).toBeDisabled();
  }
});

it('offers no alert change to an account that may only look', async () => {
  const user = renderAs(['alert:read'], '/alert-rules/alerts');
  await screen.findByText('CPU above 90');
  for (const name of [/^Acknowledge ./, /^Resolve ./]) expect(screen.getByRole('button', { name })).toBeDisabled();
  await user.click(screen.getByRole('button', { name: 'View CPU above 90' }));
  const dialog = await screen.findByRole('dialog');
  for (const name of ['Acknowledge', 'Resolve']) expect(within(dialog).getByRole('button', { name })).toBeDisabled();
});

it('offers a site administrator everything but deleting', async () => {
  const user = renderAs(['alert:read', 'alert:create', 'alert:update']);
  await screen.findByText('Link down');
  expect(screen.queryByText(NOTE)).not.toBeInTheDocument();
  for (const name of ['New rule', 'Evaluate now', 'Edit Link down', 'Disable Link down']) expect(screen.getByRole('button', { name })).toBeEnabled();
  expect(screen.getByRole('button', { name: 'Delete Link down' })).toBeDisabled();
  await user.click(within(screen.getByText('Link down').closest('tr') as HTMLElement).getByRole('checkbox'));
  expect(await screen.findByRole('button', { name: 'Enable' })).toBeEnabled();
  expect(screen.getByRole('button', { name: 'Delete' })).toBeDisabled();
});

it('does not ask for the notification providers, which only an organization admin may read', async () => {
  vi.mocked(notificationApi.getProviders).mockRejectedValue(new Error('403'));
  renderAs(['alert:read'], '/alert-rules/channels');
  await screen.findByText('Link down');
  expect(notificationApi.getProviders).not.toHaveBeenCalled();
  expect(screen.queryByRole('tab', { name: /Channels/ })).not.toBeInTheDocument();
  expect(screen.queryByText('Some data failed to load. Results may be incomplete.')).not.toBeInTheDocument();
});

it('says why an account limited to some sites cannot add a rule', async () => {
  const SITE = '22222222-2222-4222-8222-222222222222';
  useAuthStore.setState({ user: { id: 'u-1', email: 'site@example.com', is_superuser: false, permissions: ['alert:*'], site_access: { [SITE]: 'write' } } as unknown as User });
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });
  await screen.findByText('Link down');
  expect(screen.getByRole('button', { name: 'New rule' })).toBeDisabled();
  expect(screen.getByText(/^A new rule covers the whole organization, so an account limited to some sites cannot create one\./)).toBeInTheDocument();
});
