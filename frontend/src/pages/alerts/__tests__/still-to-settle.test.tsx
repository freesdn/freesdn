// SPDX-License-Identifier: AGPL-3.0-only
/**
 * An alert about an OPNsense lockout that an automation, or somebody without write access to the firewall, resolved
 * still counts for the server ("still_to_settle"): it goes on refusing changes to that firewall. Both alert pages
 * showed it as resolved, without a button, so nobody could end it there.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { ReactElement } from 'react';

import AlertsPage from '../AlertsPage';
import AlertRulesPage from '@/pages/enterprise/alert-rules/AlertRulesPage';
import { alertRulesApi, api, correlationApi, notificationApi } from '@/lib/api';
import { Toaster } from '@/components/ui/toast';
import { useAuthStore, type User } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  api: { get: vi.fn() },
  alertRulesApi: { getStats: vi.fn(), listRules: vi.fn(), listAlerts: vi.fn(), resolveAlert: vi.fn() },
  correlationApi: { getStats: vi.fn(), listIncidents: vi.fn(), getIncidentEvents: vi.fn() },
  notificationApi: { getProviders: vi.fn(), getProviderTypes: vi.fn() },
}));

const alert = (over: Record<string, unknown> = {}) => ({
  id: 'a-1', title: 'FreeSDN did not get in again', message: 'after a load', severity: 'critical', status: 'resolved', still_to_settle: true,
  suppressed: false, occurrence_count: 1, notifications_sent: 0, fired_at: '2026-12-20T00:00:00Z', details: {}, tags: [], site_id: null, ...over,
});
const before = useAuthStore.getState().user;
const signIn = (permissions: string[]) =>
  useAuthStore.setState({ user: { id: 'u-1', is_superuser: false, is_org_admin: false, roles: [], permissions } as unknown as User, isAuthenticated: true });
const show = (...alerts: unknown[]) => vi.mocked(alertRulesApi.listAlerts).mockResolvedValue({ data: { alerts, total: alerts.length } } as never);

beforeEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  sessionStorage.clear();
  useSiteStore.setState({ selectedSiteId: null });
  signIn(['alert:read', 'alert:update', 'firewall:write']);
  show(alert());
  vi.mocked(api.get).mockResolvedValue({ data: { items: [], total: 0 } } as never);
  vi.mocked(alertRulesApi.getStats).mockResolvedValue({ data: { total_rules: 0, active_rules: 0, firing_alerts: 0, critical_firing: 0, alerts_last_24h: 1 } } as never);
  vi.mocked(alertRulesApi.listRules).mockResolvedValue({ data: { rules: [], total: 0 } } as never);
  vi.mocked(alertRulesApi.resolveAlert).mockResolvedValue({ data: alert({ still_to_settle: false }) } as never);
  vi.mocked(correlationApi.getStats).mockResolvedValue({ data: {} } as never);
  vi.mocked(correlationApi.listIncidents).mockResolvedValue({ data: { incidents: [], total: 0 } } as never);
  vi.mocked(notificationApi.getProviders).mockResolvedValue({ data: [] } as never);
  vi.mocked(notificationApi.getProviderTypes).mockResolvedValue({ data: [] } as never);
});
afterEach(() => { useAuthStore.setState({ user: before }); });

const NOTE = /^This alert was resolved by an automation, or by someone who may not change the firewall\./;
const PAGES: Array<[string, ReactElement, string, string]> = [
  ['alerts page', <AlertsPage />, '/alerts/:tab?', '/alerts/rules'],
  ['alert rules page', <AlertRulesPage />, '/alert-rules/:tab?', '/alert-rules/alerts'],
];

async function openDetails(page: ReactElement, routePath: string, initialPath: string) {
  const user = userEvent.setup();
  renderWithProviders(<Toaster>{page}</Toaster>, { routePath, initialPath });
  expect((await screen.findAllByText('Resolved, not settled')).length).toBeGreaterThan(0);
  const view = screen.queryAllByRole('button', { name: /^View/ })[0];
  await user.click(view ?? screen.getAllByText('FreeSDN did not get in again')[0]);
  return { user, dialog: within(await screen.findByRole('dialog')) };
}

describe.each(PAGES)('the %s', (_name, page, routePath, initialPath) => {
  it('says that the alert is not settled, and settles it', async () => {
    const { user, dialog } = await openDetails(page, routePath, initialPath);
    expect(dialog.getByText(NOTE)).toBeInTheDocument();
    await user.click(dialog.getByRole('button', { name: 'Resolve' }));
    await waitFor(() => expect(alertRulesApi.resolveAlert).toHaveBeenCalledWith('a-1'));
  });

  it('offers no button that would do nothing to somebody who may not change the firewall', async () => {
    signIn(['alert:read', 'alert:update']);
    const { dialog } = await openDetails(page, routePath, initialPath);
    expect(dialog.getByRole('button', { name: 'Resolve' })).toBeDisabled();
  });

  it('says so at once when resolving did not settle it', async () => {
    signIn(['alert:read', 'alert:update']);
    show(alert({ status: 'firing', still_to_settle: false }));
    vi.mocked(alertRulesApi.resolveAlert).mockResolvedValue({ data: alert() } as never);
    const user = userEvent.setup();
    renderWithProviders(<Toaster>{page}</Toaster>, { routePath, initialPath });
    await screen.findAllByText('FreeSDN did not get in again');
    await user.click(screen.queryAllByRole('button', { name: /^View/ })[0] ?? screen.getAllByText('FreeSDN did not get in again')[0]);
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Resolve' }));
    expect(await screen.findByText(NOTE)).toBeInTheDocument();
  });

  it('leaves an alert that is settled alone', async () => {
    show(alert({ still_to_settle: false }));
    renderWithProviders(<Toaster>{page}</Toaster>, { routePath, initialPath });
    await screen.findAllByText('FreeSDN did not get in again');
    expect(screen.queryByText('Resolved, not settled')).toBeNull();
    expect(screen.queryByRole('button', { name: 'Resolve' })).toBeNull();
  });
});
