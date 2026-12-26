// SPDX-License-Identifier: AGPL-3.0-only
/**
 * What the page says while a list is still being read, and after a change on the server: deleting a rule ends its
 * open alerts there without an event, and an open alert ends by itself.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import AlertRulesPage, { RuleFormDialog } from '../AlertRulesPage';
import { alertRulesApi, notificationApi } from '@/lib/api';
import { useAuthStore } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { makeTestQueryClient, makeUser, renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  alertRulesApi: { getStats: vi.fn(), listRules: vi.fn(), listAlerts: vi.fn(), updateRule: vi.fn(), deleteRule: vi.fn() },
  notificationApi: { getProviders: vi.fn(), getProviderTypes: vi.fn() },
}));

const rule = (over: Record<string, unknown> = {}) => ({
  id: 'r-1', name: 'CPU high', description: null, rule_type: 'threshold', severity: 'warning', status: 'active', scope: 'organization',
  notification_channels: {}, conditions: {}, fire_count: 0, last_evaluated_at: null, tags: [], ...over,
});
const alert = (over: Record<string, unknown> = {}) => ({
  id: 'a-1', title: 'CPU above 90', message: 'cpu 95', severity: 'warning', status: 'firing', suppressed: false, occurrence_count: 1,
  notifications_sent: 0, fired_at: '2026-12-20T00:00:00Z', details: {}, tags: [], site_id: null, ...over,
});
const never = () => new Promise<never>(() => {});

beforeEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  sessionStorage.clear();
  useSiteStore.setState({ selectedSiteId: null });
  useAuthStore.setState({ user: makeUser(), isAuthenticated: true });
  vi.mocked(alertRulesApi.getStats).mockResolvedValue({ data: { active_rules: 1, firing_alerts: 1, alerts_last_24h: 1, critical_firing: 0 } } as never);
  vi.mocked(alertRulesApi.listRules).mockResolvedValue({ data: { rules: [rule()], total: 1 } } as never);
  vi.mocked(alertRulesApi.listAlerts).mockResolvedValue({ data: { alerts: [alert()], total: 1 } } as never);
  vi.mocked(alertRulesApi.updateRule).mockResolvedValue({ data: rule() } as never);
  vi.mocked(alertRulesApi.deleteRule).mockResolvedValue({ data: undefined } as never);
  vi.mocked(notificationApi.getProviders).mockResolvedValue({ data: [] } as never);
  vi.mocked(notificationApi.getProviderTypes).mockResolvedValue({ data: [] } as never);
});

function renderPage(path = '/alert-rules') {
  const user = userEvent.setup();
  const queryClient = makeTestQueryClient();
  renderWithProviders(<AlertRulesPage />, { initialPath: path, routePath: '/alert-rules/:tab?', queryClient });
  return { user, queryClient };
}

describe('after a rule was deleted', () => {
  // Its open alerts were resolved with it: the lists went on showing them as firing.
  it('reads the alerts again', async () => {
    const { user } = renderPage();
    await screen.findByText('CPU high');
    await waitFor(() => expect(alertRulesApi.listAlerts).toHaveBeenCalledTimes(1));
    await user.click(screen.getByRole('button', { name: 'Delete CPU high' }));
    await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: /^Delete/ }));
    await waitFor(() => expect(alertRulesApi.deleteRule).toHaveBeenCalledWith('r-1'));
    await waitFor(() => expect(alertRulesApi.listAlerts).toHaveBeenCalledTimes(2));
  });

  it('reads the alerts again after several were deleted at once', async () => {
    const { user } = renderPage();
    await screen.findByText('CPU high');
    await user.click(screen.getAllByRole('checkbox')[1]);
    await user.click(await screen.findByRole('button', { name: 'Delete' }));
    await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: /^Delete/ }));
    await waitFor(() => expect(alertRulesApi.deleteRule).toHaveBeenCalledWith('r-1'));
    await waitFor(() => expect(alertRulesApi.listAlerts).toHaveBeenCalledTimes(2));
  });
});

it('counts the active rules again after one was switched off', async () => {
  const { user } = renderPage();
  await screen.findByText('CPU high');
  await user.click(screen.getByRole('button', { name: 'Disable CPU high' }));
  await waitFor(() => expect(alertRulesApi.updateRule).toHaveBeenCalledWith('r-1', { status: 'disabled' }));
  await waitFor(() => expect(alertRulesApi.getStats).toHaveBeenCalledTimes(2));
});

describe('while a list is still being read', () => {
  it('does not say that there are no rules', async () => {
    vi.mocked(alertRulesApi.listRules).mockImplementation(never as never);
    renderPage();
    const tab = await screen.findByRole('tab', { name: /^Rules/ });
    expect(screen.queryByText('No rules found')).not.toBeInTheDocument();
    expect(screen.queryByText(/Create your first alert rule/)).not.toBeInTheDocument();
    expect(tab).not.toHaveTextContent('0');
  });

  it('does not say that all is clear', async () => {
    vi.mocked(alertRulesApi.listAlerts).mockImplementation(never as never);
    renderPage('/alert-rules/alerts');
    const tab = await screen.findByRole('tab', { name: /^Alerts/ });
    expect(screen.queryByText('All clear')).not.toBeInTheDocument();
    expect(tab).not.toHaveTextContent('0');
  });
});

it('shows as many rules as the page size says', async () => {
  vi.mocked(alertRulesApi.listRules).mockResolvedValue({
    data: { rules: Array.from({ length: 30 }, (_, i) => rule({ id: `r-${i}`, name: `Rule ${i}` })), total: 30 },
  } as never);
  renderPage();
  await screen.findByText('Rule 0');
  const size = screen.getByRole('combobox', { name: /rows per page/i });
  expect(screen.getAllByRole('row')).toHaveLength(Number((size as HTMLSelectElement).value) + 1);
});

it('follows an open alert that ends by itself', async () => {
  const { user, queryClient } = renderPage('/alert-rules/alerts');
  await user.click(await screen.findByRole('button', { name: 'View CPU above 90' }));
  const dialog = within(await screen.findByRole('dialog'));
  expect(dialog.getByRole('button', { name: 'Resolve' })).toBeInTheDocument();
  vi.mocked(alertRulesApi.listAlerts).mockResolvedValue({ data: { alerts: [alert({ status: 'resolved', resolved_at: '2026-12-20T01:00:00Z' })], total: 1 } } as never);
  await queryClient.invalidateQueries({ queryKey: ['alert-instances'] });
  await waitFor(() => expect(dialog.queryByRole('button', { name: 'Resolve' })).not.toBeInTheDocument());
  expect(dialog.getAllByText('Resolved').length).toBeGreaterThan(0);
});

it('names the provider types that can be set up as the providers above are named', async () => {
  vi.mocked(notificationApi.getProviderTypes).mockResolvedValue({ data: [{ type: 'generic_webhook', name: 'Generic Webhook', channel: 'webhook' }] } as never);
  renderPage('/alert-rules/channels');
  expect(await screen.findByText('Available provider types')).toBeInTheDocument();
  expect(screen.getByText('Generic webhook')).toBeInTheDocument();
});

it('finds a provider by the type and the channel it shows', async () => {
  const provider = (over: Record<string, unknown>) => ({ id: 'p-1', name: 'Ops', provider_type: 'smtp', channel: 'email', is_enabled: true, is_default: false, is_verified: true, ...over });
  vi.mocked(notificationApi.getProviders).mockResolvedValue({ data: [provider({}), provider({ id: 'p-2', name: 'Night shift', provider_type: 'teams_webhook', channel: 'teams' })] } as never);
  const { user } = renderPage('/alert-rules/channels');
  await screen.findByText('Ops');
  await user.type(screen.getByPlaceholderText('Search rules, alerts, providers…'), 'microsoft teams');
  await waitFor(() => expect(screen.queryByText('Ops')).not.toBeInTheDocument());
  expect(screen.getByText('Night shift')).toBeInTheDocument();
});

describe('a rule paused for what it says itself', () => {
  const open = (over: Record<string, unknown>) =>
    renderWithProviders(
      <RuleFormDialog open onOpenChange={() => {}} onSubmit={vi.fn()} isPending={false} providers={[]} title="Edit rule"
        initialData={rule({ conditions: { metric: 'cpu_usage', operator: '>', value: 90 }, paused_reason_code: null, paused_site_name: null, ...over }) as never} />,
    );

  // The server's text says what to do: "Change what it counts" is for a rule that counts events.
  it('says what the server says, and nothing about counting or about its alerts', async () => {
    const why = 'every site, device or group it names is deleted, so it raises no alert. Choose another one and save the rule, or delete it';
    open({ scope: 'device', scope_ids: ['d-1'], paused_reason: why });
    const banner = await screen.findByRole('status');
    expect(banner).toHaveTextContent(`Paused: ${why}.`);
    expect(banner).not.toHaveTextContent('Change what it counts');
    expect(banner).not.toHaveTextContent('Its alerts stay open');
    expect(banner).toHaveTextContent('Saving it unchanged does not run it again.');
  });
});
