// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Incidents: a failed read is not "0" or an empty list, severities sort by how severe they are, a rule's scope reads
 * in words, and the form refuses a time window the server refuses (schemas/correlation.py: 30 to 86400 seconds).
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import IncidentsPage from '../IncidentsPage';
import { correlationApi, usersApi } from '@/lib/api';
import { formatDateTime } from '@/lib/formatLocale';
import { useAuthStore, type User } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { makeTestQueryClient, renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  correlationApi: {
    getStats: vi.fn(), listIncidents: vi.fn(), listRules: vi.fn(), getIncidentEvents: vi.fn(), createRule: vi.fn(), updateRule: vi.fn(), deleteRule: vi.fn(), updateIncident: vi.fn(), trigger: vi.fn(),
  },
  usersApi: { list: vi.fn(), getById: vi.fn() },
}));

const incident = (id: string, title: string, severity: string) => ({
  id, title, severity, status: 'open', event_count: 1, affected_devices: [], description: null, opened_at: '2026-12-20T00:00:00Z',
});

beforeEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  sessionStorage.clear();
  useAuthStore.setState({ user: null });
  useSiteStore.setState({ selectedSiteId: null });
  vi.mocked(correlationApi.getStats).mockResolvedValue({ data: { active_rules: 1, open_incidents: 3, incidents_last_24h: 3, total_rules: 1 } } as never);
  vi.mocked(correlationApi.listIncidents).mockResolvedValue({
    data: { incidents: [incident('i-1', 'Medium one', 'medium'), incident('i-2', 'Critical one', 'critical'), incident('i-3', 'Low one', 'low')], total: 3 },
  } as never);
  vi.mocked(correlationApi.listRules).mockResolvedValue({
    data: { rules: [{ id: 'r-1', name: 'Uplink storm', scope: 'device_group', status: 'active', severity: 'high', time_window_seconds: 300, fire_count: 0, event_patterns: [] }], total: 1 },
  } as never);
  vi.mocked(correlationApi.getIncidentEvents).mockResolvedValue({ data: [] } as never);
  vi.mocked(correlationApi.createRule).mockResolvedValue({ data: {} } as never);
});

function renderPage(path = '/incidents') {
  const user = userEvent.setup();
  renderWithProviders(<IncidentsPage />, { initialPath: path, routePath: '/incidents/:tab?' });
  return user;
}

it('sorts by severity, not by its word', async () => {
  const user = renderPage();
  await screen.findByText('Medium one');
  await user.click(screen.getByRole('button', { name: /Severity/ }));
  const names = screen.getAllByRole('row').slice(1).map((row) => ['Medium one', 'Critical one', 'Low one'].find((name) => within(row).queryByText(name)));
  expect(names).toEqual(['Low one', 'Medium one', 'Critical one']);
});

// On one line "Dec 30, 2026, 9:42:00 AM" pushed the column under the row buttons, and it read "Dec 30, 202".
it('writes the date and the time of an incident so that either may take a line of its own, whole', async () => {
  renderPage();
  const row = (await screen.findByText('Medium one')).closest('tr')!;
  const opened = new Date('2026-12-20T00:00:00Z');
  for (const part of ['date', 'time'] as const) expect(within(row).getByText(formatDateTime(opened, part))).toHaveClass('whitespace-nowrap');
});

it('filters by every severity the server has, info too', async () => {
  const user = renderPage();
  await screen.findByText('Medium one');
  await user.click(screen.getByRole('combobox', { name: /severity/i }));
  await user.click(await screen.findByRole('option', { name: 'Info' }));
  await waitFor(() => expect(correlationApi.listIncidents).toHaveBeenLastCalledWith(expect.objectContaining({ severity: 'info' })));
});

it('says that the list is not all of them', async () => {
  vi.mocked(correlationApi.listIncidents).mockResolvedValue({ data: { incidents: [incident('i-1', 'Medium one', 'medium')], total: 240 } } as never);
  renderPage();
  expect(await screen.findByText(/Showing 1 of 240/)).toBeInTheDocument();
});

it('shows the scope of a rule in words', async () => {
  renderPage('/incidents/rules');
  await screen.findByText('Uplink storm');
  expect(screen.getByText('Device group')).toBeInTheDocument();
});

it('marks a rule whose author lost access', async () => {
  const rule = { id: 'r-1', name: 'Uplink storm', scope: 'site', status: 'active', severity: 'high', time_window_seconds: 300, fire_count: 0, event_patterns: [] };
  vi.mocked(correlationApi.listRules).mockResolvedValue({ data: { rules: [{ ...rule, author_lost_access: true }, { ...rule, id: 'r-2', name: 'Flapping port' }], total: 2 } } as never);
  renderPage('/incidents/rules');
  const row = (await screen.findByText('Uplink storm')).closest('tr') as HTMLElement;
  expect(within(row).getByText('Author lost access')).toBeInTheDocument();
  expect(screen.getAllByText('Author lost access')).toHaveLength(1);
});

it('says who an incident is assigned to, by name', async () => {
  useAuthStore.setState({ user: { id: 'u-1', is_org_admin: true, permissions: ['event:*'] } as User, isAuthenticated: true });
  vi.mocked(correlationApi.listIncidents).mockResolvedValue({
    data: { incidents: [{ ...incident('i-1', 'Medium one', 'medium'), assigned_to: 'user-uuid-9' }], total: 1 },
  } as never);
  vi.mocked(usersApi.getById).mockResolvedValue({ data: { id: 'user-uuid-9', full_name: 'Rae Kim' } } as never);
  const user = renderPage();
  await user.click(await screen.findByRole('button', { name: 'View Medium one' }));
  const dialog = await screen.findByRole('dialog');
  expect(await within(dialog).findByText('Rae Kim')).toBeInTheDocument();
  expect(within(dialog).queryByText('user-uuid-9')).not.toBeInTheDocument();
});

it('counts again after a change, on this page and in the sidebar badge', async () => {
  // Only the list was read again: the cards above it and the badge kept the old count for up to a minute.
  useAuthStore.setState({ user: { id: 'u-1', is_org_admin: true, permissions: ['event:*'] } as User, isAuthenticated: true });
  vi.mocked(correlationApi.updateIncident).mockResolvedValue({ data: {} } as never);
  const user = userEvent.setup();
  const { queryClient } = renderWithProviders(<IncidentsPage />, { initialPath: '/incidents', routePath: '/incidents/:tab?' });
  for (const key of ['sidebar-incidents', 'incidents-all']) queryClient.setQueryDefaults([key], { gcTime: Infinity });
  queryClient.setQueryData(['sidebar-incidents'], { incidents: [] });
  queryClient.setQueryData(['incidents-all', { siteId: null }], { incidents: [] });
  await user.click(await screen.findByRole('button', { name: 'View Medium one' }));
  const reads = vi.mocked(correlationApi.getStats).mock.calls.length;
  await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: /Resolve/ }));
  await waitFor(() => expect(vi.mocked(correlationApi.getStats).mock.calls.length).toBe(reads + 1));
  expect(correlationApi.updateIncident).toHaveBeenCalledWith('i-1', { status: 'resolved' });
  expect(queryClient.getQueryState(['sidebar-incidents'])?.isInvalidated).toBe(true);
  expect(queryClient.getQueryState(['incidents-all', { siteId: null }])?.isInvalidated).toBe(true);
});

describe('a failed read', () => {
  it('leaves the cards and the tab without a number', async () => {
    vi.mocked(correlationApi.getStats).mockRejectedValue(new Error('503'));
    vi.mocked(correlationApi.listIncidents).mockRejectedValue(new Error('503'));
    renderPage();
    await screen.findAllByText('Failed to load incidents data');
    expect(screen.getByText('Open incidents').closest('[data-testid="stat-card-body"]')).not.toHaveTextContent('0');
    expect(screen.getByRole('tab', { name: /^Incidents/ })).not.toHaveTextContent('0');
  });

  it('of the linked events says so in the incident', async () => {
    vi.mocked(correlationApi.getIncidentEvents).mockRejectedValue(new Error('503'));
    const user = renderPage();
    await user.click(await screen.findByRole('button', { name: 'View Medium one' }));
    expect(await within(await screen.findByRole('dialog')).findByText('The linked events could not be loaded.')).toBeInTheDocument();
  });

  it('of the users says so in the assign dialog', async () => {
    vi.mocked(usersApi.list).mockRejectedValue({
      isAxiosError: true, response: { status: 403, data: { error: { code: 403, message: 'Administrator role required' } } },
    });
    const user = renderPage();
    await screen.findByText('Medium one');
    await user.click(screen.getAllByRole('checkbox')[1]);
    await user.click(screen.getByRole('button', { name: 'Assign' }));
    expect(await within(await screen.findByRole('dialog')).findByText('Administrator role required')).toBeInTheDocument();
  });
});

it('refuses a time window outside 30 to 86400 seconds', async () => {
  const user = renderPage();
  await user.click(await screen.findByRole('button', { name: 'New rule' }));
  const dialog = await screen.findByRole('dialog');
  await user.type(within(dialog).getByRole('textbox', { name: 'Name' }), 'Storm');
  fireEvent.change(within(dialog).getByRole('textbox', { name: /patterns/i }), { target: { value: '[{"event_type": "device.offline"}]' } });
  const windowField = within(dialog).getByRole('spinbutton');
  const save = within(dialog).getByRole('button', { name: /Create/ });
  for (const bad of ['10', '90000']) {
    fireEvent.change(windowField, { target: { value: bad } });
    await user.click(save);
    expect(await within(dialog).findByText('Enter 30 to 86400 seconds')).toBeInTheDocument();
  }
  expect(correlationApi.createRule).not.toHaveBeenCalled();
  fireEvent.change(windowField, { target: { value: '30' } });
  await user.click(save);
  await waitFor(() => expect(correlationApi.createRule).toHaveBeenCalledTimes(1));
});

it('names the device or camera of each linked event', async () => {
  const event = (id: string, event_type: string, event_payload: unknown) => ({
    id, event_id: id, matched_pattern: event_type, added_at: null, event_type, event_category: 'device', event_timestamp: '2026-12-20T00:00:00Z', event_payload,
  });
  vi.mocked(correlationApi.getIncidentEvents).mockResolvedValue({
    data: [
      event('e-1', 'device.status.changed', { device_id: 'd-1', data: { name: 'Core switch', old_status: 'online', new_status: 'offline' } }),
      event('e-2', 'camera.alert.intrusion', { camera_id: 'c-1', camera_name: 'Front door' }),
      event('e-3', 'device.status.changed', null),
    ],
  } as never);
  const user = renderPage();
  await user.click(within((await screen.findByText('Medium one')).closest('tr')!).getAllByRole('button')[0]);
  const dialog = await screen.findByRole('dialog');
  expect(await within(dialog).findByText('Core switch')).toBeInTheDocument();
  expect(within(dialog).getByText('Offline')).toBeInTheDocument();
  expect(within(dialog).getByText('Front door')).toBeInTheDocument();
  // The type is on the label already: the same words again as "pattern" said nothing.
  expect(within(dialog).getAllByText('device.status.changed')).toHaveLength(2);
  expect(within(dialog).queryByText(/^pattern:/)).not.toBeInTheDocument();
});

it('offers no change to an account that may only look', async () => {
  const before = useAuthStore.getState().user;
  useAuthStore.setState({ user: { id: 'u-1', email: 'viewer@example.com', is_superuser: false, permissions: ['event:read'] } as unknown as User });
  try {
    const user = renderPage();
    await screen.findByText('Medium one');
    expect(screen.getByText('Your access lets you view this page, but not change anything on it.')).toBeInTheDocument();
    expect(screen.queryAllByRole('checkbox')).toHaveLength(0);
    for (const button of [...screen.getAllByRole('button', { name: /^Investigate (Medium|Critical|Low) one$/ }), screen.getByRole('button', { name: /New rule/ })]) expect(button).toBeDisabled();
    await user.click(screen.getByRole('button', { name: 'View Medium one' }));
    expect(within(await screen.findByRole('dialog')).getByRole('button', { name: /Resolve/ })).toBeDisabled();
  } finally {
    useAuthStore.setState({ user: before });
  }
});

it('reads the alerts of an incident again each time it is opened', async () => {
  const user = userEvent.setup();
  const queryClient = makeTestQueryClient();
  // As in the app: what was read counts as fresh for 5 minutes.
  queryClient.setDefaultOptions({ queries: { retry: false, staleTime: 300_000, gcTime: Infinity } });
  renderWithProviders(<IncidentsPage />, { initialPath: '/incidents', routePath: '/incidents/:tab?', queryClient });
  for (const reads of [1, 2]) {
    await user.click(await screen.findByRole('button', { name: 'View Critical one' }));
    await screen.findByRole('dialog');
    await waitFor(() => expect(correlationApi.getIncidentEvents).toHaveBeenCalledTimes(reads));
    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  }
}, 20_000);

it('counts the active rules again after one was switched off or deleted', async () => {
  useAuthStore.setState({ user: { id: 'u-1', is_org_admin: true, permissions: ['event:*'] } as User, isAuthenticated: true });
  vi.mocked(correlationApi.updateRule).mockResolvedValue({ data: {} } as never);
  vi.mocked(correlationApi.deleteRule).mockResolvedValue({ data: undefined } as never);
  const user = renderPage('/incidents/rules');
  await user.click(await screen.findByRole('button', { name: 'Disable Uplink storm' }));
  await waitFor(() => expect(correlationApi.updateRule).toHaveBeenCalled());
  await waitFor(() => expect(correlationApi.getStats).toHaveBeenCalledTimes(2));
  await user.click(screen.getByRole('button', { name: 'Delete Uplink storm' }));
  await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: /^Delete/ }));
  await waitFor(() => expect(correlationApi.deleteRule).toHaveBeenCalledWith('r-1'));
  await waitFor(() => expect(correlationApi.getStats).toHaveBeenCalledTimes(3));
});

it('says why an account limited to some sites cannot change the rules', async () => {
  const permissions = ['event:read', 'event:write'];
  useAuthStore.setState({ user: { id: 'u-1', permissions, site_access: { 's-1': 'write' } } as unknown as User });
  renderPage('/incidents/rules');
  expect(await screen.findByText(/^Correlation rules cover the whole organization, so an account limited/)).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'New rule' })).toBeDisabled();
});

// The server answers such an account with no rules and a count of 0 (services/correlation.py list_rules, get_stats).
it('does not tell an account limited to some sites that there are no rules', async () => {
  useAuthStore.setState({ user: { id: 'u-1', permissions: ['event:read'], site_access: { 's-1': 'read' } } as unknown as User });
  vi.mocked(correlationApi.getStats).mockResolvedValue({ data: { active_rules: 0, open_incidents: 3, incidents_last_24h: 3, total_rules: 0 } } as never);
  vi.mocked(correlationApi.listRules).mockResolvedValue({ data: { rules: [], total: 0 } } as never);
  renderPage('/incidents/rules');
  expect(await screen.findByText('Correlation rules cover the whole organization. An account limited to some sites does not see them.')).toBeInTheDocument();
  await screen.findByText('Open incidents');
  expect(screen.queryByText('Active rules')).toBeNull();
  expect(screen.queryByText('Total rules')).toBeNull();
  expect(screen.getByRole('tab', { name: /^Correlation rules/ })).toHaveTextContent(/^Correlation rules$/);
  expect(screen.queryByRole('table')).toBeNull();
});

describe('the chosen incidents', () => {
  const choose = async (user: ReturnType<typeof userEvent.setup>, title: string) =>
    user.click(within((await screen.findByText(title)).closest('tr')!).getByRole('checkbox'));

  it('cannot be acknowledged when none of them is open', async () => {
    vi.mocked(correlationApi.listIncidents).mockResolvedValue({
      data: { incidents: [{ ...incident('i-1', 'Medium one', 'medium'), status: 'resolved' }, incident('i-2', 'Critical one', 'critical')], total: 2 },
    } as never);
    const user = renderPage();
    await choose(user, 'Medium one');
    expect(await screen.findByRole('button', { name: 'Acknowledge' })).toBeDisabled();
    await choose(user, 'Critical one');
    expect(screen.getByRole('button', { name: 'Acknowledge' })).toBeEnabled();
  });

  it('cannot be changed at a site where the account only reads', async () => {
    useAuthStore.setState({ user: { id: 'u-1', permissions: ['event:read', 'event:write'], site_access: { 's-1': 'write', 's-2': 'read' } } as unknown as User });
    vi.mocked(correlationApi.listIncidents).mockResolvedValue({
      data: { incidents: [{ ...incident('i-1', 'Medium one', 'medium'), site_id: 's-1' }, { ...incident('i-2', 'Critical one', 'critical'), site_id: 's-2' }], total: 2 },
    } as never);
    const user = renderPage();
    await choose(user, 'Medium one');
    expect(await screen.findByRole('button', { name: 'Close' })).toBeEnabled();
    await choose(user, 'Critical one');
    for (const name of ['Acknowledge', 'Assign', 'Close']) expect(screen.getByRole('button', { name })).toBeDisabled();
  });
});

it('follows the open incident: its state and count go on while the dialog is open', async () => {
  const user = userEvent.setup();
  const { queryClient } = renderWithProviders(<IncidentsPage />, { initialPath: '/incidents', routePath: '/incidents/:tab?' });
  await user.click(await screen.findByRole('button', { name: 'View Medium one' }));
  const dialog = await screen.findByRole('dialog');
  expect(within(dialog).getByText('Open')).toBeInTheDocument();
  vi.mocked(correlationApi.listIncidents).mockResolvedValue({ data: { incidents: [{ ...incident('i-1', 'Medium one', 'medium'), status: 'resolved', event_count: 9 }], total: 1 } } as never);
  await queryClient.refetchQueries({ queryKey: ['incidents'] });
  expect(await within(dialog).findByText('Resolved')).toBeInTheDocument();
  expect(dialog).toHaveTextContent(/Events:?\s*9/);
  expect(within(dialog).queryByRole('button', { name: /Resolve/ })).toBeNull();
});

describe('a run of the rules', () => {
  it.each([
    ['Dry run', true, 'Dry run finished: nothing was changed', '3 rules checked · 1 incident would be created · 2 incidents would be updated'],
    ['Run now', false, 'Correlation finished', '3 rules checked · 1 incident created · 2 incidents updated'],
  ])('%s says what it did', async (button, dry_run, title, text) => {
    vi.mocked(correlationApi.trigger).mockResolvedValue({ data: { rules_evaluated: 3, incidents_created: 1, incidents_updated: 2, dry_run } } as never);
    const user = renderPage();
    await user.click(await screen.findByRole('button', { name: 'Run correlation' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: button }));
    expect(await screen.findByText(text)).toBeInTheDocument();
    expect(screen.getByText(title)).toBeInTheDocument();
  });
});

it('names the rule that is edited', async () => {
  const user = renderPage('/incidents/rules');
  await user.click(await screen.findByRole('button', { name: 'Edit Uplink storm' }));
  expect(await screen.findByRole('dialog', { name: 'Edit Uplink storm' })).toBeInTheDocument();
});
