// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What the bulk operations page claims against what the job does (tasks/bulk_operations.py): the switch stops the
 * job when too many devices fail and restores nothing, a config push changes no device, the devices are counted when
 * the job starts, a failed job says which devices failed and why, and the target is picked by name.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import BulkOperationsPage from '../BulkOperationsPage';
import { devicesApi, enterpriseApi, sitesApi } from '@/lib/api';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';

// A whole page with dialogs: a busy machine needs more than the usual 5 s.
vi.setConfig({ testTimeout: 20_000 });

vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  sitesApi: { getAll: vi.fn() },
  devicesApi: { getAll: vi.fn() },
  enterpriseApi: {
    listBulkOperations: vi.fn(), createBulkOperation: vi.fn(), getBulkOperation: vi.fn(), cancelBulkOperation: vi.fn(),
    listDeviceGroups: vi.fn(),
  },
}));

const job = (over: Record<string, unknown>) => ({
  job_id: '11111111-0000-0000-0000-000000000001', operation: 'reboot', status: 'completed', devices_total: 3,
  devices_completed: 3, devices_failed: 0, devices_skipped: 0, current_stage: 0, created_at: '2026-12-01T10:00:00Z',
  started_at: '2026-12-01T10:00:01Z', completed_at: '2026-12-01T10:01:00Z', error_message: null, device_results: null,
  ...over,
});

const jobs = [
  job({ job_id: 'aaaaaaaa-0000-0000-0000-000000000001', status: 'completed' }),
  job({ job_id: 'bbbbbbbb-0000-0000-0000-000000000002', status: 'failed', devices_completed: 1, devices_failed: 1, devices_skipped: 1 }),
  job({ job_id: 'cccccccc-0000-0000-0000-000000000003', status: 'running', completed_at: null, current_stage: 1 }),
];

beforeEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  sessionStorage.clear();
  vi.mocked(enterpriseApi.listBulkOperations).mockImplementation(async (params?: { status?: string }) =>
    ({ data: jobs.filter((j) => !params?.status || j.status === params.status) }) as never);
  vi.mocked(enterpriseApi.listDeviceGroups).mockResolvedValue({ data: [{ id: 'dg-1', name: 'Core switches' }] } as never);
  vi.mocked(sitesApi.getAll).mockResolvedValue({ data: { items: [{ id: 'site-1', name: 'HQ Campus' }], total: 1 } } as never);
  vi.mocked(devicesApi.getAll).mockResolvedValue({
    data: {
      items: [
        { id: 'd-1', name: 'Lobby switch', lifecycle_state: 'managed' },
        { id: 'd-2', name: 'Found printer', lifecycle_state: 'discovered', status: 'adopting' },
      ],
      total: 2,
    },
  } as never);
  vi.mocked(enterpriseApi.createBulkOperation).mockResolvedValue({ data: job({ status: 'pending', devices_total: 0 }) } as never);
});

function renderPage() {
  const user = userEvent.setup();
  renderWithProviders(<BulkOperationsPage />, { initialPath: '/bulk-operations', routePath: '/bulk-operations' });
  return user;
}

async function openNew() {
  const user = renderPage();
  await screen.findByText('aaaaaaaa…');
  await user.click(screen.getByRole('button', { name: 'New operation' }));
  return { user, dialog: await screen.findByRole('dialog') };
}

async function choose(user: ReturnType<typeof userEvent.setup>, dialog: HTMLElement, field: string, option: string) {
  await user.click(await within(dialog).findByRole('combobox', { name: field }));
  await user.click(await screen.findByRole('option', { name: option }));
}

describe('BulkOperationsPage new operation', () => {
  it('says the switch stops the job and restores nothing, and the limit counts only while it is on', async () => {
    const { user, dialog } = await openNew();
    const stop = within(dialog).getByRole('switch', { name: 'Stop when too many devices fail' });
    expect(within(dialog).getByText(/Devices already changed are not restored/)).toBeInTheDocument();
    expect(within(dialog).queryByText(/rollback/i)).not.toBeInTheDocument();
    const limit = within(dialog).getByLabelText('Failure threshold (%)');
    expect(limit).toBeEnabled();
    await user.click(stop);
    expect(limit).toBeDisabled();
  });

  it('says a config push changes no device and where to change firewalls, and says it for that operation only', async () => {
    const { user, dialog } = await openNew();
    expect(within(dialog).getByRole('note')).toHaveTextContent(/changes no device/);
    expect(within(dialog).getByRole('link', { name: /Orchestration/ })).toHaveAttribute('href', '/firewall/orchestration');
    await choose(user, dialog, 'Operation type', 'Reboot');
    expect(within(dialog).queryByRole('note')).not.toBeInTheDocument();
  });

  it('picks the site by name and does not count devices the job has not looked up yet', async () => {
    const { user, dialog } = await openNew();
    await choose(user, dialog, 'Operation type', 'Reboot');
    expect(within(dialog).getByRole('button', { name: 'Create & run' })).toBeDisabled();
    await choose(user, dialog, 'Site', 'HQ Campus');
    await user.click(within(dialog).getByRole('button', { name: 'Create & run' }));
    await waitFor(() => expect(enterpriseApi.createBulkOperation).toHaveBeenCalledTimes(1));
    expect(vi.mocked(enterpriseApi.createBulkOperation).mock.calls[0][0].target).toEqual({
      scope: 'site', scope_id: 'site-1', device_type: undefined, tag: undefined, device_ids: undefined,
    });
    expect(await screen.findByText(/The devices are counted when the job starts/)).toBeInTheDocument();
    expect(screen.queryByText(/0 devices/)).not.toBeInTheDocument();
  });

  it('offers no router for a whole site, which takes switches and access points only, and drops one chosen before', async () => {
    const { user, dialog } = await openNew();
    await choose(user, dialog, 'Operation type', 'Reboot');
    await choose(user, dialog, 'Target scope', 'Device list');
    expect(within(dialog).queryByText(/Takes only the switches and access points/)).not.toBeInTheDocument();
    await choose(user, dialog, 'Device type (optional)', 'Router');
    await choose(user, dialog, 'Target scope', 'Site');
    expect(within(dialog).getByText(/Takes only the switches and access points/)).toBeInTheDocument();
    expect(within(dialog).getByRole('combobox', { name: 'Device type (optional)' })).toHaveTextContent('All types');
    await choose(user, dialog, 'Site', 'HQ Campus');
    await user.click(within(dialog).getByRole('button', { name: 'Create & run' }));
    await waitFor(() => expect(enterpriseApi.createBulkOperation).toHaveBeenCalledTimes(1));
    expect(vi.mocked(enterpriseApi.createBulkOperation).mock.calls[0][0].target).toMatchObject({ scope: 'site', device_type: undefined });
  });

  it('picks managed devices by name for a device list, and sends no site id left from before', async () => {
    const { user, dialog } = await openNew();
    await choose(user, dialog, 'Operation type', 'Reboot');
    await choose(user, dialog, 'Site', 'HQ Campus');
    await choose(user, dialog, 'Target scope', 'Device list');
    await user.click(await within(dialog).findByRole('checkbox', { name: 'Lobby switch' }));
    expect(within(dialog).queryByRole('checkbox', { name: 'Found printer' })).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Create & run' }));
    await waitFor(() => expect(enterpriseApi.createBulkOperation).toHaveBeenCalledTimes(1));
    expect(vi.mocked(enterpriseApi.createBulkOperation).mock.calls[0][0].target).toEqual({
      scope: 'device_list', scope_id: undefined, device_type: undefined, tag: undefined, device_ids: ['d-1'],
    });
  });
});

describe('BulkOperationsPage list and details', () => {
  const card = (title: string) => screen.getAllByText(title)[0].closest('[data-testid="stat-card-body"]');

  it('counts every job on the cards while the table is filtered', async () => {
    const user = renderPage();
    await screen.findByText('aaaaaaaa…');
    await user.click(screen.getByRole('combobox', { name: /status/i }));
    await user.click(await screen.findByRole('option', { name: 'Failed' }));
    await waitFor(() => expect(screen.queryByText('aaaaaaaa…')).not.toBeInTheDocument());
    expect(await screen.findByText('bbbbbbbb…')).toBeInTheDocument();
    expect(card('Total jobs')).toHaveTextContent('3');
  });

  it('offers only the states a bulk job can be in', async () => {
    const user = renderPage();
    await screen.findByText('aaaaaaaa…');
    await user.click(screen.getByRole('combobox', { name: /status/i }));
    await screen.findByRole('option', { name: 'Failed' });
    expect(screen.queryByRole('option', { name: 'Rolled back' })).not.toBeInTheDocument();
    expect(screen.queryByRole('option', { name: 'Paused' })).not.toBeInTheDocument();
  });

  it('counts stages from one: current_stage starts at 0', async () => {
    renderPage();
    const row = (await screen.findByText('cccccccc…')).closest('tr') as HTMLElement;
    expect(await within(row).findByText('Stage 2')).toBeInTheDocument();
  });

  it('shows the stage as it is from a server that counts from one', async () => {
    vi.mocked(enterpriseApi.listBulkOperations).mockResolvedValue({ data: [
      job({ job_id: 'aaaaaaaa-0000-0000-0000-000000000001', current_stage: 1 }),
      job({ job_id: 'cccccccc-0000-0000-0000-000000000003', status: 'running', completed_at: null, current_stage: 2 }),
      job({ job_id: 'dddddddd-0000-0000-0000-000000000004', status: 'pending', started_at: null, completed_at: null, current_stage: 0 }),
    ] } as never);
    renderPage();
    const row = async (id: string) => (await screen.findByText(id)).closest('tr') as HTMLElement;
    expect(within(await row('aaaaaaaa…')).getByText('Stage 1')).toBeInTheDocument();
    expect(within(await row('cccccccc…')).getByText('Stage 2')).toBeInTheDocument();
    expect(within(await row('dddddddd…')).queryByText(/Stage/)).toBeNull();
  });

  it('names the devices that failed or were skipped, with the reason', async () => {
    vi.mocked(enterpriseApi.getBulkOperation).mockResolvedValue({
      data: {
        ...jobs[1],
        device_results: [
          { device_id: 'd-1', device_name: 'Lobby switch', status: 'failed', error: 'reboot refused: read-only mode is on', duration_ms: 12 },
          { device_id: 'd-2', device_name: 'Branch AP', status: 'skipped', error: 'permission_revoked', duration_ms: null },
          { device_id: 'd-3', device_name: 'Core switch', status: 'success', error: null, duration_ms: 900 },
        ],
      },
    } as never);
    const user = renderPage();
    const row = (await screen.findByText('bbbbbbbb…')).closest('tr') as HTMLElement;
    await user.click(within(row).getByRole('button', { name: 'Details: Reboot bbbbbbbb' }));
    const dialog = await screen.findByRole('dialog');
    expect(await within(dialog).findByText('Lobby switch')).toBeInTheDocument();
    expect(within(dialog).getByText('reboot refused: read-only mode is on')).toBeInTheDocument();
    expect(within(dialog).getByText('Branch AP')).toBeInTheDocument();
    expect(within(dialog).getByText(/no longer has the permission/)).toBeInTheDocument();
    expect(within(dialog).queryByText('Core switch')).not.toBeInTheDocument();
  });

  it('says when a running job can no longer be read', async () => {
    // The dialog went on saying "Running" with the numbers of the last read.
    vi.mocked(enterpriseApi.getBulkOperation).mockResolvedValueOnce({ data: jobs[2] } as never).mockRejectedValue(new Error('503'));
    const user = renderPage();
    const row = (await screen.findByText('cccccccc…')).closest('tr') as HTMLElement;
    await user.click(within(row).getByRole('button', { name: 'Details: Reboot cccccccc' }));
    const dialog = await screen.findByRole('dialog');
    expect(await within(dialog).findByRole('button', { name: /Try again|Retry/ }, { timeout: 8000 })).toBeInTheDocument();
  }, 15_000);
});

it('offers no change to an account that may only look', async () => {
  const before = useAuthStore.getState().user;
  useAuthStore.setState({ user: { id: 'u-1', email: 'viewer@example.com', is_superuser: false, permissions: ['config:read'] } as unknown as User });
  try {
    renderPage();
    await screen.findByText('aaaaaaaa…');
    expect(screen.getByText('Your access lets you view this page, but not change anything on it.')).toBeInTheDocument();
    expect(screen.queryAllByRole('checkbox')).toHaveLength(0);
    for (const name of ['New operation', 'Cancel: Reboot cccccccc']) expect(screen.getByRole('button', { name })).toBeDisabled();
    for (const button of screen.getAllByRole('button', { name: /^Details: / })) expect(button).toBeEnabled();
  } finally {
    useAuthStore.setState({ user: before });
  }
});

it('offers an operator the reboot only, to start and to cancel', async () => {
  const before = useAuthStore.getState().user;
  useAuthStore.setState({ user: { id: 'u-1', email: 'viewer@example.com', is_superuser: false, permissions: ['config:read', 'device:reboot'] } as unknown as User });
  try {
    vi.mocked(enterpriseApi.listBulkOperations).mockResolvedValue({
      data: [jobs[2], job({ job_id: 'dddddddd-0000-0000-0000-000000000004', operation: 'firmware_update', status: 'running', completed_at: null })],
    } as never);
    const user = renderPage();
    const cancel = async (id: string) => within((await screen.findByText(id)).closest('tr') as HTMLElement).getByRole('button', { name: /^Cancel: / });
    expect(await cancel('cccccccc…')).toBeEnabled();
    expect(await cancel('dddddddd…')).toBeDisabled();
    expect(screen.queryByText('Your access lets you view this page, but not change anything on it.')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'New operation' }));
    const dialog = await screen.findByRole('dialog');
    const operation = within(dialog).getByRole('combobox', { name: 'Operation type' });
    expect(operation).toHaveTextContent('Reboot');
    await user.click(operation);
    const options = await screen.findAllByRole('option');
    expect(options.filter((o) => !o.hasAttribute('data-disabled')).map((o) => o.textContent)).toEqual(['Reboot']);
  } finally {
    useAuthStore.setState({ user: before });
  }
});

it('finds an operation by the words it shows', async () => {
  vi.mocked(enterpriseApi.listBulkOperations).mockResolvedValue({
    data: [job({ job_id: 'aaaaaaaa-0000-0000-0000-000000000001' }), job({ job_id: 'dddddddd-0000-0000-0000-000000000004', operation: 'push_config' })],
  } as never);
  const user = renderPage();
  await screen.findByText('aaaaaaaa…');
  await user.type(screen.getByPlaceholderText('Search bulk operations…'), 'push config');
  await waitFor(() => expect(screen.queryByText('aaaaaaaa…')).not.toBeInTheDocument());
  expect(screen.getByText('dddddddd…')).toBeInTheDocument();
});

it('names the job that could not be cancelled, and why', async () => {
  vi.mocked(enterpriseApi.listBulkOperations).mockResolvedValue({
    data: [jobs[2], job({ job_id: 'dddddddd-0000-0000-0000-000000000004', status: 'pending', started_at: null, completed_at: null })],
  } as never);
  vi.mocked(enterpriseApi.cancelBulkOperation).mockImplementation(async (id: string) => {
    if (id.startsWith('d')) throw { isAxiosError: true, response: { status: 409, data: { error: { code: 409, message: 'The job has already ended' } } } };
    return { data: {} } as never;
  });
  const user = renderPage();
  await screen.findByText('dddddddd…');
  await user.click(screen.getAllByRole('checkbox')[0]);
  await user.click(await screen.findByRole('button', { name: 'Cancel running' }));
  expect(await screen.findByText(/Reboot dddddddd: The job has already ended/)).toBeInTheDocument();
});
