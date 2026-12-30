// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The alerts console: security events only for those who may read them, every active alert in the list, what the
 * header buttons did, and details that belong to the alert that is open.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import AlertsPage from '../AlertsPage';
import { ToastProvider } from '@/components/ui/toast';
import { alertRulesApi, api, correlationApi, notificationApi, usersApi } from '@/lib/api';
import { useAlertBadgeStore } from '@/stores/alertBadgeStore';
import { useAuthStore, type User } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  api: { get: vi.fn() },
  alertRulesApi: { getStats: vi.fn(), listAlerts: vi.fn(), triggerEvaluation: vi.fn(), suppressAlert: vi.fn(), acknowledgeAlert: vi.fn() },
  notificationApi: { markAllAsRead: vi.fn() },
  correlationApi: { getStats: vi.fn(), listIncidents: vi.fn(), getIncidentEvents: vi.fn(), trigger: vi.fn() },
  usersApi: { getById: vi.fn() },
}));

const alert = (over: Record<string, unknown>) => ({
  id: 'a-1', title: 'CPU above 90', message: 'cpu 95', severity: 'warning', status: 'firing', suppressed: false, occurrence_count: 1,
  notifications_sent: 0, fired_at: '2026-12-20T00:00:00Z', details: {}, tags: [], ...over,
});
const incident = (over: Record<string, unknown>) => ({
  id: 'i-1', title: 'Uplink storm', description: 'flaps', severity: 'critical', status: 'open', event_count: 3, affected_devices: [],
  assigned_to: null, opened_at: '2026-12-20T00:00:00Z', tags: [], ...over,
});
const loginFailed = {
  id: 's-1', timestamp: '2026-12-20T00:00:00Z', event_type: 'login_failed', user_email: 'x@example.test', success: false, risk_score: 90, details: {},
};
const signIn = (over: Partial<User>) =>
  useAuthStore.setState({ user: { id: 'u-1', is_org_admin: true, is_superuser: false, permissions: ['alert:*', 'event:read', 'event:write'], roles: [], ...over } as User, isAuthenticated: true });

beforeEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  sessionStorage.clear();
  useSiteStore.setState({ selectedSiteId: null });
  signIn({});
  vi.mocked(api.get).mockResolvedValue({ data: { items: [loginFailed], total: 1 } } as never);
  vi.mocked(alertRulesApi.getStats).mockResolvedValue({ data: { active_rules: 1, firing_alerts: 1, alerts_last_24h: 1, critical_firing: 0 } } as never);
  vi.mocked(alertRulesApi.listAlerts).mockResolvedValue({ data: { alerts: [alert({})], total: 1 } } as never);
  vi.mocked(correlationApi.getStats).mockResolvedValue({ data: { open_incidents: 1 } } as never);
  vi.mocked(correlationApi.listIncidents).mockResolvedValue({ data: { incidents: [incident({})], total: 1 } } as never);
  vi.mocked(correlationApi.getIncidentEvents).mockResolvedValue({ data: [] } as never);
});

function renderPage(path = '/alerts') {
  const user = userEvent.setup();
  renderWithProviders(<ToastProvider><AlertsPage /></ToastProvider>, { initialPath: path, routePath: '/alerts/:tab?' });
  return user;
}

describe('security events', () => {
  it('shows the risk as a score of 100, not as a share', async () => {
    const user = renderPage('/alerts/security');
    await user.click(await screen.findByRole('button', { name: /^View / }));
    expect(within(await screen.findByRole('dialog')).getByText('90/100')).toBeInTheDocument();
  });

  it('are not asked for, nor reported as a failure, when the user may not read them', async () => {
    signIn({ is_org_admin: false });
    vi.mocked(api.get).mockRejectedValue(new Error('403'));
    renderPage('/alerts/security');
    expect(await screen.findByText('CPU above 90')).toBeInTheDocument();
    expect(api.get).not.toHaveBeenCalledWith('/audit/security', expect.anything());
    expect(screen.queryByRole('tab', { name: /Security/ })).not.toBeInTheDocument();
    expect(screen.queryByText('Failed security')).not.toBeInTheDocument();
    expect(screen.queryByText(/Some data failed to load/)).not.toBeInTheDocument();
    expect(screen.getByRole('tab', { name: /^All/ })).toHaveTextContent('2');
  });

  it('are shown to an organization administrator', async () => {
    renderPage();
    expect(await screen.findByText('Failed login')).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: /Security/ })).toBeInTheDocument();
  });
});

describe('list', () => {
  it('has the active alerts older than the newest 200, and says that it is not all', async () => {
    vi.mocked(alertRulesApi.listAlerts).mockImplementation(((params: { status?: string }) =>
      Promise.resolve({
        data: params.status === 'firing'
          ? { alerts: [alert({ id: 'a-old', title: 'Old link down', fired_at: '2026-01-01T00:00:00Z' })], total: 1 }
          : { alerts: [alert({ status: 'resolved' })], total: 500 },
      })) as never);
    renderPage('/alerts/rules');
    expect(await screen.findByText('Old link down')).toBeInTheDocument();
    expect(screen.getByText(/Showing 2 of 500/)).toBeInTheDocument();
  });

  it('sorts by severity, not by its word', async () => {
    vi.mocked(correlationApi.listIncidents).mockResolvedValue({ data: { incidents: [], total: 0 } } as never);
    vi.mocked(api.get).mockResolvedValue({ data: { items: [], total: 0 } } as never);
    vi.mocked(alertRulesApi.listAlerts).mockResolvedValue({
      data: { alerts: [alert({ title: 'W' }), alert({ id: 'a-2', title: 'C', severity: 'critical' }), alert({ id: 'a-3', title: 'I', severity: 'info' })], total: 3 },
    } as never);
    const user = renderPage();
    await screen.findByText('W');
    await user.click(screen.getByRole('button', { name: /Severity/ }));
    const names = screen.getAllByRole('row').slice(1).map((row) => ['W', 'C', 'I'].find((name) => within(row).queryByText(name)));
    expect(names).toEqual(['I', 'W', 'C']);
  });

  it('finds an alert by the source it shows', async () => {
    const user = renderPage();
    await screen.findByText('CPU above 90');
    await user.type(screen.getByRole('textbox', { name: /Search alerts/ }), 'alert rule');
    expect(screen.getByText('CPU above 90')).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByText('Uplink storm')).not.toBeInTheDocument());
  });
});

describe('header buttons', () => {
  it('say what the evaluation and the correlation did', async () => {
    vi.mocked(alertRulesApi.triggerEvaluation).mockResolvedValue({ data: { rules_evaluated: 4, alerts_fired: 0 } } as never);
    vi.mocked(correlationApi.trigger).mockResolvedValue({ data: { incidents_created: 1, incidents_updated: 2 } } as never);
    const user = renderPage();
    await user.click(await screen.findByRole('button', { name: 'Evaluate rules' }));
    expect(await screen.findByText('4 rules checked · 0 alerts fired')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Correlate' }));
    expect(await screen.findByText('1 incident created · 2 updated')).toBeInTheDocument();
  });
});

describe('details', () => {
  it('do not keep the suppress form of the alert before', async () => {
    const user = renderPage();
    await user.click(await screen.findByRole('button', { name: 'View CPU above 90' }));
    await user.click(await screen.findByRole('button', { name: 'Suppress' }));
    expect(screen.getByRole('button', { name: 'Confirm suppress' })).toBeInTheDocument();
    await user.click(within(screen.getByRole('dialog')).getAllByRole('button', { name: 'Close' })[0]);
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    await user.click(screen.getByRole('button', { name: 'View Failed login' }));
    await screen.findByRole('dialog');
    expect(screen.queryByRole('button', { name: 'Confirm suppress' })).not.toBeInTheDocument();
  });

  it('show the reason somebody gave for silencing an alert', async () => {
    vi.mocked(alertRulesApi.listAlerts).mockResolvedValue({
      data: { alerts: [alert({ suppressed: true, suppressed_until: '2099-01-01T00:00:00Z', suppression_reason: 'Switch swap in rack 2' })], total: 1 },
    } as never);
    const user = renderPage();
    await user.click(await screen.findByRole('button', { name: 'View CPU above 90' }));
    expect(within(await screen.findByRole('dialog')).getByText('Switch swap in rack 2')).toBeInTheDocument();
  });

  it('do not call a failed read of the linked events "none"', async () => {
    vi.mocked(correlationApi.getIncidentEvents).mockRejectedValue(new Error('503'));
    const user = renderPage();
    await user.click(await screen.findByRole('button', { name: 'View Uplink storm' }));
    const dialog = await screen.findByRole('dialog');
    expect(await within(dialog).findByRole('button', { name: /Try again|Retry/ })).toBeInTheDocument();
    expect(within(dialog).queryByText(/No linked events/)).not.toBeInTheDocument();
  });

  it('name the assignee, not the id', async () => {
    vi.mocked(correlationApi.listIncidents).mockResolvedValue({ data: { incidents: [incident({ assigned_to: 'user-uuid-9' })], total: 1 } } as never);
    vi.mocked(usersApi.getById).mockResolvedValue({ data: { id: 'user-uuid-9', full_name: 'Rae Kim', username: 'rkim', email: 'rkim@example.test' } } as never);
    const user = renderPage();
    await user.click(await screen.findByRole('button', { name: 'View Uplink storm' }));
    expect(await screen.findByText('Rae Kim')).toBeInTheDocument();
    expect(screen.queryByText('user-uuid-9')).not.toBeInTheDocument();
  });

  it('say so when the assignee cannot be read', async () => {
    signIn({ is_org_admin: false });
    vi.mocked(correlationApi.listIncidents).mockResolvedValue({ data: { incidents: [incident({ assigned_to: 'user-uuid-9' })], total: 1 } } as never);
    const user = renderPage();
    await user.click(await screen.findByRole('button', { name: 'View Uplink storm' }));
    expect(await screen.findByText('Another user')).toBeInTheDocument();
    expect(usersApi.getById).not.toHaveBeenCalled();
  });
});

describe('an account that may only look', () => {
  it('is offered no change, but may mark all as read', async () => {
    signIn({ is_org_admin: false, permissions: ['alert:read', 'event:read'] });
    const user = renderPage();
    await screen.findByText('CPU above 90');
    expect(screen.queryAllByRole('checkbox')).toHaveLength(0);
    for (const name of ['Evaluate rules', 'Correlate']) expect(screen.getByRole('button', { name })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Mark all read' })).toBeEnabled();
    await user.click(screen.getByRole('button', { name: 'View CPU above 90' }));
    const dialog = await screen.findByRole('dialog');
    for (const name of ['Suppress', 'Acknowledge', 'Resolve']) expect(within(dialog).getByRole('button', { name })).toBeDisabled();
    expect(within(dialog).getByText('Your access does not let you change this one.')).toBeInTheDocument();
  });

  it('at incidents is still offered the alerts', async () => {
    signIn({ is_org_admin: false, permissions: ['alert:read', 'alert:update', 'event:read'] });
    const user = renderPage();
    await screen.findByText('Uplink storm');
    expect(screen.getByRole('button', { name: 'Evaluate rules' })).toBeEnabled();
    expect(screen.getByRole('button', { name: 'Correlate' })).toBeDisabled();
    const pick = (name: string) => user.click(within(screen.getByText(name).closest('tr') as HTMLElement).getByRole('checkbox'));
    await pick('CPU above 90');
    expect(await screen.findByRole('button', { name: 'Resolve' })).toBeEnabled();
    await pick('Uplink storm');
    expect(screen.getByRole('button', { name: 'Resolve' })).toBeDisabled();
  });
});

describe('several alerts at once', () => {
  const pick = (user: ReturnType<typeof renderPage>, name: string) => user.click(screen.getByRole('checkbox', { name: `Select ${name}` }));

  it('names each row, offers only what a chosen one can take, and says what it did', async () => {
    vi.mocked(alertRulesApi.listAlerts).mockResolvedValue({ data: { alerts: [alert({}), alert({ id: 'a-2', title: 'Old one', status: 'resolved' })], total: 2 } } as never);
    vi.mocked(alertRulesApi.acknowledgeAlert).mockResolvedValue({ data: {} } as never);
    const user = renderPage();
    await screen.findByText('Old one');
    await pick(user, 'Old one');
    // Neither did anything, and did not say so.
    expect(await screen.findByRole('button', { name: 'Acknowledge' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Resolve' })).toBeDisabled();
    expect(screen.getByText('None of the selected rows can take some of these actions.')).toBeInTheDocument();
    await pick(user, 'CPU above 90');
    expect(screen.getByRole('button', { name: 'Acknowledge' })).toBeEnabled();
    await user.click(screen.getByRole('button', { name: 'Acknowledge' }));
    expect((await screen.findAllByText('1 of 2 changed')).length).toBeGreaterThan(0);
    expect(screen.getAllByText('The others cannot take this action in their present state.').length).toBeGreaterThan(0);
    expect(vi.mocked(alertRulesApi.acknowledgeAlert).mock.calls).toEqual([['a-1']]);
  });
});

describe('a change that fails', () => {
  const refused = Object.assign(new Error('no'), { isAxiosError: true, response: { status: 503, data: { detail: 'Try later' } } });

  it('leaves the reason somebody typed for silencing an alert', async () => {
    vi.mocked(alertRulesApi.suppressAlert).mockRejectedValue(refused);
    const user = renderPage();
    await user.click(await screen.findByRole('button', { name: 'View CPU above 90' }));
    await user.click(await screen.findByRole('button', { name: 'Suppress' }));
    await user.type(screen.getByRole('textbox', { name: 'Reason (optional)' }), 'Core switch swap');
    await user.click(screen.getByRole('button', { name: 'Confirm suppress' }));
    await waitFor(() => expect(alertRulesApi.suppressAlert).toHaveBeenCalled());
    expect((await screen.findAllByText('Try later')).length).toBeGreaterThan(0);
    expect(screen.getByRole('textbox', { name: 'Reason (optional)' })).toHaveValue('Core switch swap');
  });

  it('does not take the new alerts off the badge when they could not be marked as read', async () => {
    useAlertBadgeStore.setState({ lastReviewedAt: null });
    vi.mocked(notificationApi.markAllAsRead).mockRejectedValue(refused);
    const user = renderPage();
    await screen.findByText('CPU above 90');
    await user.click(screen.getByRole('button', { name: 'Mark all read' }));
    expect((await screen.findAllByText('Try later')).length).toBeGreaterThan(0);
    expect(useAlertBadgeStore.getState().lastReviewedAt).toBeNull();
  });
});

describe('what an account may not do', () => {
  it('is said on the page when that is every change', async () => {
    signIn({ is_org_admin: false, permissions: ['alert:read', 'event:read'] });
    renderPage();
    await screen.findByText('CPU above 90');
    expect(screen.getByRole('button', { name: 'Evaluate rules' })).toBeDisabled();
    expect(screen.getByText(/^Your access lets you read alerts and mark them as read/)).toBeInTheDocument();
  });

  it('is said on the button when it is only the correlation', async () => {
    signIn({ is_org_admin: false, permissions: ['alert:*', 'event:read'] });
    const user = renderPage();
    await screen.findByText('CPU above 90');
    expect(screen.queryByText(/^Your access lets you read alerts/)).not.toBeInTheDocument();
    const correlate = screen.getByRole('button', { name: 'Correlate' });
    expect(correlate).toBeDisabled();
    await user.click(correlate.parentElement as HTMLElement);
    expect((await screen.findAllByText(/^Correlation runs over the whole organization/)).length).toBeGreaterThan(0);
  });
});

it('says why a list did not load, in the words of the server', async () => {
  const refused = Object.assign(new Error('503'), { isAxiosError: true, response: { status: 503, data: { detail: 'The database is starting' } } });
  vi.mocked(alertRulesApi.listAlerts).mockRejectedValue(refused);
  renderPage('/alerts/rules');
  expect(await screen.findByText('The database is starting')).toBeInTheDocument();
});

it('leaves no row ticked after a bulk action', async () => {
  vi.mocked(alertRulesApi.acknowledgeAlert).mockResolvedValue({ data: {} } as never);
  const user = renderPage('/alerts/rules');
  const row = await screen.findByRole('checkbox', { name: 'Select CPU above 90' });
  await user.click(row);
  await user.click(await screen.findByRole('button', { name: 'Acknowledge' }));
  await waitFor(() => expect(alertRulesApi.acknowledgeAlert).toHaveBeenCalled());
  expect(screen.getByRole('checkbox', { name: 'Select CPU above 90' })).not.toBeChecked();
});
