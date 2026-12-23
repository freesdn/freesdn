// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The alert rules page says what is there: a severity under its own name and in order of severity, a filter only on
 * the list it filters, channels counted over all providers and not called "not configured" after a failed read, what
 * "Evaluate now" did, and in the form only the channel settings the server reads.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import AlertRulesPage from '../AlertRulesPage';
import { alertRulesApi, notificationApi } from '@/lib/api';
import { useAuthStore } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';

vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  alertRulesApi: { getStats: vi.fn(), listRules: vi.fn(), listAlerts: vi.fn(), triggerEvaluation: vi.fn(), createRule: vi.fn() },
  notificationApi: { getProviders: vi.fn(), getProviderTypes: vi.fn() },
}));

const rule = (over: Record<string, unknown>) => ({
  id: 'r-1', name: 'CPU high', description: null, rule_type: 'threshold', severity: 'warning', status: 'active', scope: 'organization',
  notification_channels: {}, conditions: {}, fire_count: 0, last_evaluated_at: null, tags: [], ...over,
});
const alert = (over: Record<string, unknown>) => ({
  id: 'a-1', title: 'CPU above 90', message: 'cpu 95', severity: 'warning', status: 'firing', suppressed: false, occurrence_count: 1,
  notifications_sent: 0, fired_at: '2026-12-20T00:00:00Z', context: {}, ...over,
});
const provider = (over: Record<string, unknown>) => ({
  id: 'p-1', name: 'Ops mailbox', provider_type: 'smtp', channel: 'email', is_enabled: true, is_default: false, is_verified: true, ...over,
});

beforeEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  sessionStorage.clear();
  useSiteStore.setState({ selectedSiteId: null });
  useAuthStore.setState({ user: makeUser(), isAuthenticated: true });
  vi.mocked(alertRulesApi.getStats).mockResolvedValue({ data: { active_rules: 1, firing_alerts: 0, alerts_last_24h: 0, critical_firing: 0 } } as never);
  vi.mocked(alertRulesApi.listRules).mockResolvedValue({ data: { rules: [rule({})], total: 1 } } as never);
  vi.mocked(alertRulesApi.listAlerts).mockResolvedValue({ data: { alerts: [], total: 0 } } as never);
  vi.mocked(notificationApi.getProviders).mockResolvedValue({ data: [provider({})] } as never);
  vi.mocked(notificationApi.getProviderTypes).mockResolvedValue({ data: [] } as never);
});

function renderPage(path = '/alert-rules') {
  const user = userEvent.setup();
  renderWithProviders(<AlertRulesPage />, { initialPath: path, routePath: '/alert-rules/:tab?' });
  return user;
}
const rows = async () => (await screen.findAllByRole('row')).slice(1);

describe('lists', () => {
  it('names a warning "Warning" and sorts by severity', async () => {
    vi.mocked(alertRulesApi.listRules).mockResolvedValue({
      data: { rules: [rule({}), rule({ id: 'r-2', name: 'Link down', severity: 'critical' }), rule({ id: 'r-3', name: 'New client', severity: 'info' })], total: 3 },
    } as never);
    const user = renderPage();
    await screen.findByText('CPU high');
    expect(within((await rows())[0]).getByText('Warning')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /Severity/ }));
    const names = (await rows()).map((row) => ['CPU high', 'Link down', 'New client'].find((name) => within(row).queryByText(name)));
    expect(names).toEqual(['New client', 'CPU high', 'Link down']);
  });

  it('says that no rule matches the status, not that there are none', async () => {
    const user = renderPage();
    await screen.findByText('CPU high');
    await user.click(screen.getByRole('combobox', { name: 'Status' }));
    await user.click(await screen.findByRole('option', { name: 'Disabled' }));
    expect(await screen.findByText('No rules match your filters.')).toBeInTheDocument();
    expect(screen.queryByText(/Create your first alert rule/)).not.toBeInTheDocument();
  });

  it('offers the rule status filter only on the rules, and shows the state of an alert in words', async () => {
    vi.mocked(alertRulesApi.listAlerts).mockResolvedValue({ data: { alerts: [alert({}), alert({ id: 'a-2', suppressed: true })], total: 2 } } as never);
    renderPage('/alert-rules/alerts');
    expect(within((await rows())[0]).getByText('Firing')).toBeInTheDocument();
    expect(within((await rows())[1]).getByText('Suppressed')).toBeInTheDocument();
    expect(screen.queryByRole('combobox', { name: 'Status' })).not.toBeInTheDocument();
  });

  it('counts the results of the tab that is open', async () => {
    vi.mocked(alertRulesApi.listAlerts).mockResolvedValue({ data: { alerts: [alert({}), alert({ id: 'a-2' })], total: 2 } } as never);
    const user = renderPage('/alert-rules/alerts');
    await rows();
    await user.type(screen.getByPlaceholderText('Search rules, alerts, providers…'), 'cpu above');
    expect(await screen.findByText('2 results')).toBeInTheDocument();
  });

  it('says what "Evaluate now" did', async () => {
    vi.mocked(alertRulesApi.triggerEvaluation).mockResolvedValue({ data: { rules_evaluated: 3, alerts_fired: 1 } } as never);
    const user = renderPage();
    await user.click(await screen.findByRole('button', { name: 'Evaluate now' }));
    expect(await screen.findByText('3 rules checked · 1 alert fired')).toBeInTheDocument();
  });
});

describe('channels', () => {
  const card = async () => (await screen.findAllByText('Email'))[0].parentElement;

  it('counts all providers, whatever the search', async () => {
    const user = renderPage('/alert-rules/channels');
    expect(await screen.findByText('Ops mailbox')).toBeInTheDocument();
    await user.type(screen.getByPlaceholderText('Search rules, alerts, providers…'), 'zzz');
    expect(await card()).toHaveTextContent('1/1 active');
  });

  it('does not call a channel "not configured" after a failed read', async () => {
    vi.mocked(notificationApi.getProviders).mockRejectedValue(new Error('503'));
    renderPage('/alert-rules/channels');
    expect(await screen.findByRole('button', { name: 'Try again' })).toBeInTheDocument();
    expect(screen.queryByText('Not configured')).not.toBeInTheDocument();
    expect(screen.queryByText('No notification providers')).not.toBeInTheDocument();
  });

  it('says that in-app notifications need no provider', async () => {
    renderPage('/alert-rules/channels');
    await screen.findByText('Ops mailbox');
    const inApp = screen.getByText('In-App').parentElement;
    expect(inApp).toHaveTextContent('No setup needed');
    expect(inApp).not.toHaveTextContent('Not configured');
  });

  it('names the type of a provider', async () => {
    vi.mocked(notificationApi.getProviders).mockResolvedValue({ data: [provider({ name: 'Hook', provider_type: 'generic_webhook', channel: 'webhook' })] } as never);
    renderPage('/alert-rules/channels');
    await screen.findByText('Hook');
    expect(screen.getByText('Generic webhook')).toBeInTheDocument();
  });
});

describe('rule form', () => {
  async function openNew() {
    const user = renderPage();
    await user.click(await screen.findByRole('button', { name: 'New rule' }));
    return { user, dialog: await screen.findByRole('dialog') };
  }

  it('offers only the channel settings the server reads', async () => {
    const { user, dialog } = await openNew();
    for (const name of ['Email', 'Slack', 'SMS', 'Webhook', 'Microsoft Teams']) {
      await user.click(within(dialog).getByRole('switch', { name: `Enable ${name}` }));
    }
    expect(within(dialog).getByRole('textbox', { name: /Recipients/ })).toBeInTheDocument();
    expect(within(dialog).getByRole('textbox', { name: 'Slack channel' })).toBeInTheDocument();
    expect(within(dialog).getByRole('textbox', { name: /Phone numbers/ })).toBeInTheDocument();
    for (const label of [/Minimum severity/, /Mention/, /URL/, /HTTP method/, /Secret header/, /Custom headers/]) {
      expect(within(dialog).queryByLabelText(label)).not.toBeInTheDocument();
    }
    expect(within(dialog).getAllByText(/address of the notification provider/)).toHaveLength(2);
  });

  it('refuses a dedupe window the server refuses, before it is sent', async () => {
    const { user, dialog } = await openNew();
    await user.type(within(dialog).getByRole('textbox', { name: /Rule name/ }), 'CPU');
    fireEvent.change(within(dialog).getByRole('spinbutton', { name: 'Threshold value' }), { target: { value: '90' } });
    const save = within(dialog).getByRole('button', { name: 'Create rule' });
    expect(save).toBeEnabled();
    const dedupe = within(dialog).getByRole('spinbutton', { name: 'Dedupe window (seconds)' });
    for (const bad of ['0', '59', '604801']) {
      fireEvent.change(dedupe, { target: { value: bad } });
      expect(save).toBeDisabled();
    }
    fireEvent.change(dedupe, { target: { value: '60' } });
    expect(save).toBeEnabled();
  });
});
