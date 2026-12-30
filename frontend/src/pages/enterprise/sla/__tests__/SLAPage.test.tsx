// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The policy form offers what the server measures (services/sla.py MEASURED_THRESHOLDS): a health score for an
 * organization or a site, uptime for a camera or a recorder. The rest it answers with 422. Also: a failed read is no
 * zero, a policy that meets its targets is not "worst performing", and a breach names its policy and severity.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import SLAPage from '../SLAPage';
import { camerasApi, slaApi, sitesApi } from '@/lib/api';
import { useAuthStore, type User } from '@/stores/authStore';
import { useModuleStore } from '@/stores/moduleStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  sitesApi: { getAll: vi.fn() },
  camerasApi: { getAll: vi.fn() },
  slaApi: {
    getSummary: vi.fn(), listPolicies: vi.fn(), listBreaches: vi.fn(), createPolicy: vi.fn(), updatePolicy: vi.fn(),
    deletePolicy: vi.fn(), acknowledgeBreach: vi.fn(), evaluate: vi.fn(),
  },
}));

const policy = (over: Record<string, unknown>) => ({
  id: 'p-1', organization_id: 'org-1', name: 'HQ health', description: null, status: 'active', scope: 'site', scope_id: 'site-1',
  scope_name: 'HQ Campus', thresholds: { health_score_min: 85 }, evaluation_window_minutes: 15, breach_after_consecutive: 3,
  warning_threshold_percent: 90, notification_channels: null, escalation_policy: null, current_compliance_percent: 100,
  last_evaluated_at: null, created_at: '2026-12-01T00:00:00Z', updated_at: '2026-12-01T00:00:00Z', ...over,
});
const breach = (over: Record<string, unknown>) => ({
  id: 'b-1', policy_id: 'p-1', organization_id: 'org-1', severity: 'warning', status: 'active', violated_metric: 'health_score_min',
  threshold_value: 85, actual_value: 40, deviation_percent: 52.9, started_at: '2026-12-20T00:00:00Z', resolved_at: null,
  acknowledged_at: null, acknowledged_by: null, duration_minutes: null, context: {}, notes: null, ...over,
});
const summary = (over: Record<string, unknown> = {}) => ({
  total_policies: 1, active_policies: 1, active_breaches: 0, breaches_last_24h: 0, avg_compliance_percent: 100, worst_policy: null, ...over,
});

beforeEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  sessionStorage.clear();
  useSiteStore.setState({ selectedSiteId: null });
  vi.mocked(slaApi.getSummary).mockResolvedValue({ data: summary() } as never);
  vi.mocked(slaApi.listPolicies).mockResolvedValue({ data: { policies: [policy({})], total: 1 } } as never);
  vi.mocked(slaApi.listBreaches).mockResolvedValue({ data: { breaches: [], total: 0 } } as never);
  vi.mocked(slaApi.createPolicy).mockResolvedValue({ data: {} } as never);
  vi.mocked(slaApi.updatePolicy).mockResolvedValue({ data: {} } as never);
  vi.mocked(sitesApi.getAll).mockResolvedValue({ data: { items: [{ id: 'site-1', name: 'HQ Campus' }], total: 1 } } as never);
  vi.mocked(camerasApi.getAll).mockResolvedValue({ data: { items: [{ id: 'cam-1', name: 'Lobby East' }], total: 1 } } as never);
});

function renderPage(path = '/sla') {
  const user = userEvent.setup();
  renderWithProviders(<SLAPage />, { initialPath: path, routePath: '/sla/:tab?' });
  return user;
}

it('names an organization policy by its scope only: it has no target', async () => {
  // Every organization policy read "Organization: -".
  const org = policy({ id: 'p-2', name: 'All sites', scope: 'organization', scope_id: null, scope_name: null, current_compliance_percent: 90 });
  vi.mocked(slaApi.listPolicies).mockResolvedValue({ data: { policies: [policy({}), org], total: 2 } } as never);
  vi.mocked(slaApi.getSummary).mockResolvedValue({ data: summary({ worst_policy: org }) } as never);
  renderPage();
  expect(await screen.findByText('Site: HQ Campus')).toBeInTheDocument();
  await waitFor(() => expect(screen.getAllByText('Organization')).toHaveLength(2));
  expect(screen.queryByText('Organization: -')).toBeNull();
});

it('says that a later refresh failed, and keeps what was read', async () => {
  const user = renderPage();
  await screen.findAllByText('HQ health');
  expect(screen.queryByText(/could not be refreshed|last read/i)).not.toBeInTheDocument();
  vi.mocked(slaApi.listPolicies).mockRejectedValue(new Error('502'));
  await user.click(screen.getByRole('button', { name: 'Refresh' }));
  expect(await screen.findByRole('button', { name: /Try again|Retry/ })).toBeInTheDocument();
  expect(screen.getAllByText('HQ health').length).toBeGreaterThan(0);
});

async function openNew() {
  const user = renderPage();
  await user.click(await screen.findByRole('button', { name: 'New policy' }));
  const dialog = await screen.findByRole('dialog');
  await user.type(within(dialog).getByRole('textbox', { name: 'Name' }), 'Uptime');
  return { user, dialog };
}

describe('SLAPage new policy', () => {
  it('offers no camera and no recorder while the camera module is off', async () => {
    const before = useModuleStore.getState();
    before.setOrgModules([{ module_id: 'network', is_enabled: true, settings: {} }, { module_id: 'cameras', is_enabled: false, settings: {} }]);
    before.markLoaded();
    const { user, dialog } = await openNew();
    await user.click(within(dialog).getByRole('combobox', { name: 'Scope' }));
    expect((await screen.findAllByRole('option')).map((o) => o.textContent)).toEqual(['Organization', 'Site']);
    useModuleStore.setState(before, true);
  });

  it('offers only the scopes the server measures', async () => {
    const { user, dialog } = await openNew();
    await user.click(within(dialog).getByRole('combobox', { name: 'Scope' }));
    const options = (await screen.findAllByRole('option')).map((o) => o.textContent);
    expect(options).toEqual(['Organization', 'Site', 'Camera', 'Recorder (NVR)']);
  });

  it('sends uptime only for a camera, picked by name', async () => {
    const { user, dialog } = await openNew();
    await user.click(within(dialog).getByRole('combobox', { name: 'Scope' }));
    await user.click(await screen.findByRole('option', { name: 'Camera' }));
    expect(within(dialog).queryByLabelText(/Health score/)).not.toBeInTheDocument();
    expect(within(dialog).queryByLabelText(/Latency/)).not.toBeInTheDocument();
    await user.click(await within(dialog).findByRole('combobox', { name: 'Camera' }));
    await user.click(await screen.findByRole('option', { name: 'Lobby East' }));
    await user.type(within(dialog).getByLabelText(/Uptime/), '99.5');
    await user.click(within(dialog).getByRole('button', { name: 'Create policy' }));
    await waitFor(() => expect(slaApi.createPolicy).toHaveBeenCalledTimes(1));
    expect(vi.mocked(slaApi.createPolicy).mock.calls[0][0]).toEqual({
      name: 'Uptime', scope: 'camera', scope_id: 'cam-1', scope_name: 'Lobby East', thresholds: { uptime_percent_min: 99.5 },
      evaluation_window_minutes: 15,
    });
  });

  it('sends no site left from before for an organization policy', async () => {
    const { user, dialog } = await openNew();
    await user.click(await within(dialog).findByRole('combobox', { name: 'Site' }));
    await user.click(await screen.findByRole('option', { name: 'HQ Campus' }));
    await user.click(within(dialog).getByRole('combobox', { name: 'Scope' }));
    await user.click(await screen.findByRole('option', { name: 'Organization' }));
    await user.click(within(dialog).getByRole('button', { name: 'Create policy' }));
    await waitFor(() => expect(slaApi.createPolicy).toHaveBeenCalledTimes(1));
    const sent = vi.mocked(slaApi.createPolicy).mock.calls[0][0] as Record<string, unknown>;
    expect(sent.scope_id).toBeUndefined();
    expect(sent.scope_name).toBeUndefined();
    expect(sent.thresholds).toEqual({ health_score_min: 80 });
  });
});

describe('SLAPage edit thresholds', () => {
  it('shows only what the policy measures, and drops a threshold the server refuses', async () => {
    vi.mocked(slaApi.listPolicies).mockResolvedValue({
      data: { policies: [policy({ thresholds: { health_score_min: 85, latency_ms_max: 60 } })], total: 1 },
    } as never);
    const user = renderPage('/sla/policies');
    await user.click(await screen.findByRole('button', { name: 'View HQ health' }));
    await user.click(await screen.findByRole('button', { name: 'Edit thresholds' }));
    const dialog = await screen.findByRole('dialog', { name: 'Edit thresholds' });
    expect(within(dialog).queryByLabelText(/Latency/)).not.toBeInTheDocument();
    expect(within(dialog).queryByLabelText(/Uptime/)).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: /Save/ }));
    await waitFor(() => expect(slaApi.updatePolicy).toHaveBeenCalledTimes(1));
    expect(vi.mocked(slaApi.updatePolicy).mock.calls[0][1]).toMatchObject({ thresholds: { health_score_min: 85 } });
  });

  it('renames an older policy of a scope nothing measures without sending thresholds', async () => {
    vi.mocked(slaApi.listPolicies).mockResolvedValue({
      data: { policies: [policy({ scope: 'site_group', thresholds: { latency_ms_max: 60 } })], total: 1 },
    } as never);
    const user = renderPage('/sla/policies');
    await user.click(await screen.findByRole('button', { name: 'View HQ health' }));
    await user.click(await screen.findByRole('button', { name: 'Edit thresholds' }));
    const dialog = await screen.findByRole('dialog', { name: 'Edit thresholds' });
    expect(within(dialog).getByText(/does not measure/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: /Save/ }));
    await waitFor(() => expect(slaApi.updatePolicy).toHaveBeenCalledTimes(1));
    expect(vi.mocked(slaApi.updatePolicy).mock.calls[0][1]).not.toHaveProperty('thresholds');
  });
});

describe('SLAPage reads', () => {
  it('does not turn a failed summary into zeros', async () => {
    vi.mocked(slaApi.getSummary).mockRejectedValue(new Error('503'));
    renderPage();
    await screen.findByText('HQ health');
    const card = (await screen.findByText('Active breaches')).closest('[data-testid="stat-card-body"]');
    expect(card).not.toHaveTextContent('0');
  });

  it('does not call a failed breach read "none"', async () => {
    vi.mocked(slaApi.listBreaches).mockRejectedValue(new Error('503'));
    renderPage('/sla/breaches');
    expect(await screen.findByRole('button', { name: 'Try again' })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: /Breaches/ })).not.toHaveTextContent('0');
  });

  it('names a worst policy only when it misses a target', async () => {
    const worst = { id: 'p-1', name: 'HQ health', scope: 'site', scope_name: 'HQ Campus', current_compliance_percent: 100 };
    vi.mocked(slaApi.getSummary).mockResolvedValue({ data: summary({ worst_policy: worst }) } as never);
    renderPage();
    await screen.findByText('HQ health');
    expect(screen.queryByText(/Worst/i)).not.toBeInTheDocument();
  });

  it('still names it when it does', async () => {
    const worst = { id: 'p-9', name: 'Branch health', scope: 'site', scope_name: 'Branch', current_compliance_percent: 0 };
    vi.mocked(slaApi.getSummary).mockResolvedValue({ data: summary({ worst_policy: worst }) } as never);
    renderPage();
    expect(await screen.findByText('Branch health')).toBeInTheDocument();
    expect(screen.getByText(/Worst/i)).toBeInTheDocument();
  });

  it('names the policy of a breach and its own severity, most severe first when sorted', async () => {
    vi.mocked(slaApi.listBreaches).mockResolvedValue({
      data: { breaches: [breach({}), breach({ id: 'b-2', policy_id: 'p-gone', severity: 'critical', violated_metric: 'uptime_percent_min' })], total: 2 },
    } as never);
    const user = renderPage('/sla/breaches');
    const rows = async () => (await screen.findAllByRole('row')).slice(1);
    expect(within((await rows())[0]).getByText('HQ health')).toBeInTheDocument();
    expect(within((await rows())[0]).getByText('Warning')).toBeInTheDocument();
    expect(within((await rows())[1]).getByText('Not in the list')).toBeInTheDocument();
    // Ascending first: critical ranks above warning, though "c" sorts before "w".
    await user.click(screen.getByRole('button', { name: /Severity/ }));
    expect(within((await rows())[1]).getByText('Critical')).toBeInTheDocument();
  });
});

it('marks a policy whose author lost access, and only that one', async () => {
  vi.mocked(slaApi.listPolicies).mockResolvedValue({
    data: { policies: [policy({ author_lost_access: true }), policy({ id: 'p-2', name: 'Branch health', author_lost_access: false })], total: 2 },
  } as never);
  const user = renderPage('/sla/policies');
  const row = (await screen.findByText('HQ health')).closest('tr') as HTMLElement;
  expect(screen.getAllByText('Author lost access')).toHaveLength(1);
  // It says why, and does not open the policy it stands in.
  await user.click(within(row).getByText('Author lost access'));
  expect((await screen.findAllByText(/It goes on running all the same/)).length).toBeGreaterThan(0);
  expect(screen.queryByRole('dialog')).toBeNull();
});

it('offers no policy change to an account that may only look', async () => {
  const before = useAuthStore.getState().user;
  useAuthStore.setState({ user: { id: 'u-1', email: 'viewer@example.com', is_superuser: false, permissions: ['config:read'] } as unknown as User });
  try {
    const user = renderPage('/sla/policies');
    await screen.findByText('HQ health');
    expect(screen.getByText('Your access lets you view this page, but not change anything on it.')).toBeInTheDocument();
    expect(screen.queryAllByRole('checkbox')).toHaveLength(0);
    for (const name of ['New policy', 'Evaluate now']) expect(screen.getByRole('button', { name })).toBeDisabled();
    await user.click(screen.getByRole('button', { name: 'View HQ health' }));
    const dialog = await screen.findByRole('dialog');
    for (const name of ['Delete', 'Edit thresholds']) expect(within(dialog).getByRole('button', { name })).toBeDisabled();
  } finally {
    useAuthStore.setState({ user: before });
  }
});

it('offers no breach change to an account that may only look', async () => {
  const before = useAuthStore.getState().user;
  useAuthStore.setState({ user: { id: 'u-1', email: 'viewer@example.com', is_superuser: false, permissions: ['config:read'] } as unknown as User });
  try {
    vi.mocked(slaApi.listBreaches).mockResolvedValue({ data: { breaches: [breach({})], total: 1 } } as never);
    renderPage('/sla/breaches');
    expect(await screen.findByRole('button', { name: /^Acknowledge HQ health/ })).toBeDisabled();
    expect(screen.queryAllByRole('checkbox')).toHaveLength(0);
  } finally {
    useAuthStore.setState({ user: before });
  }
});

describe('SLAPage after a change', () => {
  const before = useAuthStore.getState().user;
  beforeEach(() => {
    useAuthStore.setState({ user: { id: 'u-1', is_org_admin: true, permissions: ['config:*'] } as unknown as User });
    vi.mocked(slaApi.deletePolicy).mockResolvedValue({ data: undefined } as never);
  });
  afterEach(() => { useAuthStore.setState({ user: before }); });

  // The server deletes the breaches of a policy with it: they stayed in the list, without a name.
  it('reads the breaches again after a policy was deleted', async () => {
    const user = renderPage('/sla/policies');
    await screen.findAllByText('HQ health');
    await waitFor(() => expect(slaApi.listBreaches).toHaveBeenCalledTimes(1));
    await user.click(screen.getByRole('button', { name: 'View HQ health' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Delete' }));
    await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: /^Delete/ }));
    await waitFor(() => expect(slaApi.deletePolicy).toHaveBeenCalledWith('p-1'));
    await waitFor(() => expect(slaApi.listBreaches).toHaveBeenCalledTimes(2));
  });

  it('reads the breaches again after several policies were deleted at once', async () => {
    const user = renderPage('/sla/policies');
    await screen.findAllByText('HQ health');
    await waitFor(() => expect(slaApi.listBreaches).toHaveBeenCalledTimes(1));
    await user.click(screen.getAllByRole('checkbox')[1]);
    await user.click(await screen.findByRole('button', { name: 'Delete' }));
    await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: /^Delete/ }));
    await waitFor(() => expect(slaApi.listBreaches).toHaveBeenCalledTimes(2));
  });
});

describe('SLAPage says what it did', () => {
  const before = useAuthStore.getState().user;
  beforeEach(() => {
    useAuthStore.setState({ user: { id: 'u-1', is_org_admin: true, permissions: ['config:*'] } as unknown as User });
  });
  afterEach(() => { useAuthStore.setState({ user: before }); });

  // "Evaluate now" answered "Policies (4) · Active breaches: +1 / -2".
  it('tells the result of an evaluation in words', async () => {
    vi.mocked(slaApi.evaluate).mockResolvedValue({ data: { policies_evaluated: 4, breaches_created: 1, breaches_resolved: 2 } } as never);
    const user = renderPage();
    await screen.findAllByText('HQ health');
    await user.click(screen.getByRole('button', { name: 'Evaluate now' }));
    expect(await screen.findByText('Policies evaluated: 4. New breaches: 1. Resolved breaches: 2.')).toBeInTheDocument();
  });

  // Several deletions answered "1 ✓ / 1 ✗": which one is left, and why, was nowhere.
  it('names the policy that could not be deleted, and why', async () => {
    vi.mocked(slaApi.listPolicies).mockResolvedValue({ data: { policies: [policy({}), policy({ id: 'p-2', name: 'Branch health' })], total: 2 } } as never);
    vi.mocked(slaApi.deletePolicy).mockImplementation(async (id: string) => {
      if (id === 'p-2') throw { isAxiosError: true, response: { status: 409, data: { error: { code: 409, message: 'The policy is in use' } } } };
      return { data: undefined } as never;
    });
    const user = renderPage('/sla/policies');
    await screen.findByText('Branch health');
    await user.click(screen.getAllByRole('checkbox')[0]);
    await user.click(await screen.findByRole('button', { name: 'Delete' }));
    await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: /^Delete/ }));
    expect(await screen.findByText('Branch health: The policy is in use')).toBeInTheDocument();
  });

  // The server writes who acknowledged a breach, and when, over what is there.
  it('acknowledges only the breaches that nobody acknowledged yet, and names the breach on its button', async () => {
    vi.mocked(slaApi.acknowledgeBreach).mockResolvedValue({ data: {} } as never);
    vi.mocked(slaApi.listBreaches).mockResolvedValue({ data: { breaches: [breach({}), breach({ id: 'b-2', status: 'acknowledged' })], total: 2 } } as never);
    const user = renderPage('/sla/breaches');
    expect(await screen.findByRole('button', { name: /^Acknowledge HQ health \(.+\)$/ })).toBeEnabled();
    await user.click(screen.getAllByRole('checkbox')[0]);
    await user.click(await screen.findByRole('button', { name: 'Acknowledge' }));
    await waitFor(() => expect(slaApi.acknowledgeBreach).toHaveBeenCalled());
    expect(vi.mocked(slaApi.acknowledgeBreach).mock.calls.map((c) => c[0])).toEqual(['b-1']);
    // Nothing left to acknowledge: the button does not offer it.
    await user.click(screen.getAllByRole('checkbox')[2]);
    expect(await screen.findByRole('button', { name: 'Acknowledge' })).toBeDisabled();
  });
});
