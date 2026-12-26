// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The page reads three lists and two sets of counts. While one is still on its way, its rows and counts are unknown,
 * not none; and an open alert ends by itself, so its details follow the list.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import AlertsPage from '../AlertsPage';
import { alertRulesApi, api, correlationApi } from '@/lib/api';
import { useAuthStore } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { makeUser, renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  api: { get: vi.fn() },
  alertRulesApi: { getStats: vi.fn(), listAlerts: vi.fn() },
  correlationApi: { getStats: vi.fn(), listIncidents: vi.fn(), getIncidentEvents: vi.fn() },
}));

const alert = (over: Record<string, unknown> = {}) => ({
  id: 'a-1', title: 'CPU above 90', message: 'cpu 95', severity: 'warning', status: 'firing', suppressed: false, occurrence_count: 1,
  notifications_sent: 0, fired_at: '2026-12-20T00:00:00Z', details: {}, tags: [], site_id: null, ...over,
});
const never = (() => new Promise(() => {})) as never;
const alerts = (...list: unknown[]) => vi.mocked(alertRulesApi.listAlerts).mockResolvedValue({ data: { alerts: list, total: list.length } } as never);

beforeEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  sessionStorage.clear();
  useSiteStore.setState({ selectedSiteId: null });
  useAuthStore.setState({ user: makeUser(), isAuthenticated: true });
  alerts();
  vi.mocked(alertRulesApi.getStats).mockResolvedValue({ data: { active_rules: 4, firing_alerts: 0, critical_firing: 0, alerts_last_24h: 0 } } as never);
  vi.mocked(correlationApi.getStats).mockResolvedValue({ data: { open_incidents: 7 } } as never);
  vi.mocked(correlationApi.listIncidents).mockResolvedValue({ data: { incidents: [], total: 0 } } as never);
  vi.mocked(api.get).mockResolvedValue({ data: { items: [], total: 0 } } as never);
});

function renderPage(path = '/alerts') {
  const user = userEvent.setup();
  return { user, ...renderWithProviders(<AlertsPage />, { initialPath: path, routePath: '/alerts/:tab?' }) };
}
const settled = async ({ queryClient }: ReturnType<typeof renderPage>) => {
  await waitFor(() => expect(queryClient.getQueryData(['alert-instances-all', { siteId: null }])).toBeDefined());
  await waitFor(() => expect(screen.getByRole('tab', { name: /^Rule/ })).toHaveTextContent('0'));
};

describe('while the incidents are still being read', () => {
  beforeEach(() => { vi.mocked(correlationApi.listIncidents).mockImplementation(never); });

  it.each([['all', '/alerts'], ['incidents', '/alerts/incidents']])('does not say on the %s tab that there is nothing', async (_name, path) => {
    await settled(renderPage(path));
    expect(screen.queryByText('All clear')).not.toBeInTheDocument();
    expect(screen.getByRole('tab', { name: /^Incidents/ })).not.toHaveTextContent('0');
    expect(screen.getByRole('tab', { name: /^All/ })).not.toHaveTextContent('0');
    expect(screen.getByTestId('stats-skeleton')).toBeInTheDocument();
  });

  it('shows what was read already', async () => {
    alerts(alert());
    renderPage();
    expect(await screen.findByText('CPU above 90')).toBeInTheDocument();
  });
});

it('does not give a number of open incidents or active rules before it has them', async () => {
  vi.mocked(correlationApi.getStats).mockImplementation(never);
  vi.mocked(alertRulesApi.getStats).mockImplementation(never);
  await settled(renderPage());
  expect(screen.queryByText('Open incidents')).not.toBeInTheDocument();
  expect(screen.queryByText(/0 active rules/)).not.toBeInTheDocument();
});

it('follows an open alert that ends by itself', async () => {
  alerts(alert());
  const { user, queryClient } = renderPage('/alerts/rules');
  await user.click(await screen.findByRole('button', { name: 'View CPU above 90' }));
  const dialog = within(await screen.findByRole('dialog'));
  expect(dialog.getByRole('button', { name: 'Resolve' })).toBeInTheDocument();
  alerts(alert({ status: 'resolved', resolved_at: '2026-12-20T01:00:00Z' }));
  await queryClient.invalidateQueries({ queryKey: ['alert-instances-all'] });
  await waitFor(() => expect(dialog.queryByRole('button', { name: 'Resolve' })).not.toBeInTheDocument());
  expect(dialog.queryByRole('button', { name: 'Acknowledge' })).not.toBeInTheDocument();
  expect(dialog.getAllByText('Resolved').length).toBeGreaterThan(0);
});

it('says of an alert that ended while it was suppressed that it is resolved', async () => {
  alerts(alert({ status: 'resolved', suppressed: true, suppressed_until: '2099-01-01T00:00:00Z' }), alert({ id: 'a-2', title: 'Link down', suppressed: true, suppressed_until: '2099-01-01T00:00:00Z' }));
  renderPage('/alerts/rules');
  const row = (name: string) => screen.getByText(name).closest('tr')!;
  await screen.findByText('CPU above 90');
  expect(within(row('CPU above 90')).getByText('Resolved')).toBeInTheDocument();
  expect(within(row('Link down')).getByText('Suppressed')).toBeInTheDocument();
});
