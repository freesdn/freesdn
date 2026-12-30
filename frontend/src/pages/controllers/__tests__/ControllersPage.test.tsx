// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The controllers list says what really happened: a bulk sync or bulk delete counts the requests that failed, an
 * unreachable controller is counted as disconnected, and the type filter offers every type in the list.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import ControllersPage from '../ControllersPage';
import { controllersApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import { useAuthStore } from '@/stores/authStore';

const notify = vi.hoisted(() => ({ toast: vi.fn() }));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: notify.toast }) }));
vi.mock('@/lib/api/controllers', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api/controllers')>('@/lib/api/controllers');
  return {
    ...actual,
    controllersApi: { ...actual.controllersApi, getAll: vi.fn(), sync: vi.fn(), delete: vi.fn(), test: vi.fn() },
  };
});

const row = (id: string, name: string, type: string, status: string) => ({
  id, name, description: null, controller_type: type, host: `${id}.example.test`, port: 443, status,
  last_sync: null, last_error: null, is_active: true, use_ssl: true, verify_ssl: true, sync_enabled: true,
  sync_interval_seconds: 300, site_id: 's-1', device_count: 3, online_device_count: 2,
  created_at: '2026-11-01T00:00:00Z', updated_at: '2026-11-01T00:00:00Z',
});
const refused = (detail: string) => Object.assign(new Error('refused'), {
  isAxiosError: true, response: { status: 503, data: { detail } },
});

function mount(rows = [row('a', 'HQ Omada', 'omada', 'connected'), row('b', 'Voice', 'freepbx', 'unreachable')]) {
  vi.mocked(controllersApi.getAll).mockResolvedValue({ data: { items: rows, total: rows.length } } as never);
  return renderWithProviders(<ControllersPage />, { initialPath: '/controllers', routePath: '/controllers' });
}
async function selectAll(user: ReturnType<typeof userEvent.setup>) {
  await screen.findByRole('button', { name: 'HQ Omada' });
  await user.click(screen.getAllByRole('checkbox')[0]);
}
const lastToast = () => notify.toast.mock.lastCall?.[0] as { title: string; description?: string; variant?: string };

beforeEach(() => {
  vi.clearAllMocks();
  window.localStorage.clear();
  window.sessionStorage.clear();
});

describe('ControllersPage bulk sync', () => {
  it('reports a failure when every controller refuses the sync', async () => {
    const user = userEvent.setup();
    vi.mocked(controllersApi.sync).mockRejectedValue(refused('Sync worker is not running'));
    mount();
    await selectAll(user);
    await user.click(screen.getByRole('button', { name: 'Sync all' }));

    await waitFor(() => expect(notify.toast).toHaveBeenCalled());
    expect(lastToast().variant).toBe('destructive');
    expect(lastToast().title).toBe('Bulk sync failed');
    expect(lastToast().description).toMatch(/Sync worker is not running/);
  });

  it('counts both when some start and some fail, and keeps the failed ones selected', async () => {
    const user = userEvent.setup();
    vi.mocked(controllersApi.sync).mockImplementation(((id: string) =>
      id === 'a' ? Promise.resolve({ data: {} }) : Promise.reject(refused('no'))) as never);
    mount();
    await selectAll(user);
    await user.click(screen.getByRole('button', { name: 'Sync all' }));

    await waitFor(() => expect(notify.toast).toHaveBeenCalled());
    expect(lastToast().variant).toBe('destructive');
    expect(lastToast().description).toMatch(/Started: 1\. Not started: 1\./);
    expect(await screen.findByText('1 selected')).toBeInTheDocument();
  });

  it('says it started when all start', async () => {
    const user = userEvent.setup();
    vi.mocked(controllersApi.sync).mockResolvedValue({ data: {} } as never);
    mount();
    await selectAll(user);
    await user.click(screen.getByRole('button', { name: 'Sync all' }));
    await waitFor(() => expect(lastToast()?.description).toBe('Sync initiated for 2 controllers.'));
    expect(lastToast().variant).toBeUndefined();
  });

  // The server refuses to sync a disabled one, which read as a failure of the run.
  it('leaves a disabled controller out, and says so', async () => {
    const user = userEvent.setup();
    vi.mocked(controllersApi.sync).mockResolvedValue({ data: {} } as never);
    mount([row('a', 'HQ Omada', 'omada', 'connected'), { ...row('b', 'Voice', 'freepbx', 'disconnected'), is_active: false }]);
    await selectAll(user);
    await user.click(screen.getByRole('button', { name: 'Sync all' }));
    await waitFor(() => expect(lastToast()?.description).toBe('Sync initiated for 1 controller. Left out because disabled: 1.'));
    expect(vi.mocked(controllersApi.sync).mock.calls.map(([id]) => id)).toEqual(['a']);
  });

  // Kept from before phones were refused as controllers. The server answers a sync with 409, so every run ended "partial".
  it('leaves a Grandstream entry out, and says where phones belong', async () => {
    const user = userEvent.setup();
    vi.mocked(controllersApi.sync).mockResolvedValue({ data: {} } as never);
    mount([row('a', 'HQ Omada', 'omada', 'connected'), row('b', 'Desk phone', 'grandstream', 'disconnected')]);
    await selectAll(user);
    await user.click(screen.getByRole('button', { name: 'Sync all' }));
    await waitFor(() => expect(lastToast()?.description).toBe('Sync initiated for 1 controller. Left out because managed under VoIP: 1.'));
    expect(vi.mocked(controllersApi.sync).mock.calls.map(([id]) => id)).toEqual(['a']);
  });

  // The row that ties a PBX's pending changes to it has no login; the server refuses to sync or test it (409).
  it('leaves the row of a PBX out, and offers it neither a sync nor a test', async () => {
    const user = userEvent.setup();
    vi.mocked(controllersApi.sync).mockResolvedValue({ data: {} } as never);
    mount([row('a', 'HQ Omada', 'omada', 'connected'), { ...row('b', 'Voice', 'freepbx', 'unknown'), config: { paired_from: 'voip.pbx' } } as never]);
    await selectAll(user);
    expect(screen.getByText('Managed under VoIP')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Sync HQ Omada' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Sync Voice' })).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Actions for Voice' }));
    expect(await screen.findByRole('menuitem', { name: 'Edit settings' })).toBeInTheDocument();
    expect(screen.queryByRole('menuitem', { name: 'Sync now' })).toBeNull();
    expect(screen.queryByRole('menuitem', { name: 'Test connection' })).toBeNull();
    await user.keyboard('{Escape}');
    await user.click(await screen.findByRole('button', { name: 'Sync all' }));
    await waitFor(() => expect(lastToast()?.description).toBe('Sync initiated for 1 controller. Left out because managed under VoIP: 1.'));
    expect(vi.mocked(controllersApi.sync).mock.calls.map(([id]) => id)).toEqual(['a']);
  });
});

describe('ControllersPage bulk delete', () => {
  it('says how many and what goes with them, in a whole sentence', async () => {
    const user = userEvent.setup();
    mount();
    await selectAll(user);
    await user.click(screen.getByRole('button', { name: 'Delete' }));
    const dialog = await screen.findByRole('alertdialog');
    expect(within(dialog).getByRole('heading', { name: 'Delete 2 controllers?' })).toBeInTheDocument();
    expect(within(dialog).getByText(/every device they manage/)).toBeInTheDocument();
    expect(within(dialog).getAllByRole('listitem').map((li) => li.textContent)).toEqual(['HQ Omada', 'Voice']);
  });

  it('says of each controller that stayed why it did', async () => {
    const user = userEvent.setup();
    vi.mocked(controllersApi.delete).mockImplementation(((id: string) => Promise.reject(refused(id === 'a' ? 'It is being read' : 'Access denied'))) as never);
    mount();
    await selectAll(user);
    await user.click(screen.getByRole('button', { name: 'Delete' }));
    await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Delete' }));
    await waitFor(() => expect(notify.toast).toHaveBeenCalled());
    expect(lastToast().title).toBe('No controller was deleted');
    expect(lastToast().description).toBe('Deleted: 0. Not deleted: 2.\nHQ Omada: It is being read\nVoice: Access denied');
  });

  it('never says "successfully removed" when nothing was deleted', async () => {
    const user = userEvent.setup();
    vi.mocked(controllersApi.delete).mockRejectedValue(refused('Access denied'));
    mount();
    await selectAll(user);
    await user.click(screen.getByRole('button', { name: 'Delete' }));
    await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Delete' }));
    await waitFor(() => expect(notify.toast).toHaveBeenCalled());
    expect(lastToast().variant).toBe('destructive');
    expect(lastToast().description).not.toMatch(/successfully/);
    expect(lastToast().description).toMatch(/Deleted: 0\. Not deleted: 2\./);
  });

  it('has the lists read again that showed what went with the controllers', async () => {
    const user = userEvent.setup();
    vi.mocked(controllersApi.delete).mockResolvedValue({ data: {} } as never);
    const { queryClient } = mount();
    const kept = ['devices', 'switches', 'access-points', 'vlans', 'wifi-networks', 'port-profiles'].map((key) => [key, { siteId: null }]);
    for (const key of kept) {
      queryClient.setQueryDefaults(key, { gcTime: Infinity });
      queryClient.setQueryData(key, {});
    }
    await selectAll(user);
    await user.click(screen.getByRole('button', { name: 'Delete' }));
    await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Delete' }));
    await waitFor(() => expect(notify.toast).toHaveBeenCalled());
    expect(kept.filter((key) => !queryClient.getQueryState(key)?.isInvalidated)).toEqual([]);
  });
});

describe('ControllersPage counts and filters', () => {
  const card = (title: string) => screen.getAllByText(title).map((el) => el.closest('[class*="card"], .rounded-lg') as HTMLElement).find((el) => el && /\d/.test(el.textContent ?? ''))!;

  it('counts an unreachable controller as disconnected', async () => {
    mount();
    await screen.findByRole('button', { name: 'HQ Omada' });
    expect(card('Disconnected').textContent).toMatch(/^1Disconnected/);
    expect(card('Disconnected').textContent).toContain('Needs attention');
  });

  it('does not count a device nobody has asked yet as not online', async () => {
    mount([{ ...row('a', 'HQ Omada', 'omada', 'connected'), device_count: 5, unknown_device_count: 2 } as never]);
    expect((await screen.findAllByText('2 online, 1 not online, 2 unknown')).length).toBeGreaterThan(0);
  });

  it('takes no share of the row of a PBX, which is never connected here', async () => {
    mount([
      row('a', 'HQ Omada', 'omada', 'connected'),
      { ...row('p', 'PBX', 'freepbx', 'unknown'), config: { paired_from: 'voip.pbx' } } as ReturnType<typeof row>,
    ]);
    await screen.findByRole('button', { name: 'HQ Omada' });
    expect(screen.getByText('100% online')).toBeInTheDocument();
    // As the dashboard counts them: 1, not 2 of which 1 is connected and none is disconnected.
    expect(card('Total controllers')).toHaveTextContent(/^1Total controllers/);
  });

  it('finds a controller by the type its row shows', async () => {
    const user = userEvent.setup();
    mount();
    await screen.findByRole('button', { name: 'HQ Omada' });
    await user.type(screen.getByPlaceholderText('Search controllers by name, host, or type…'), 'tp-link omada ');
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Voice' })).not.toBeInTheDocument());
    expect(screen.getByRole('button', { name: 'HQ Omada' })).toBeInTheDocument();
  });

  it('says what a connected controller did not tell, and still counts it as connected', async () => {
    const said = 'The devices were read, but not their ports, networks, Wi-Fi and clients. The next sync asks again.';
    mount([{ ...row('a', 'HQ Omada', 'omada', 'connected'), last_error: said } as unknown as ReturnType<typeof row>]);
    const line = (await screen.findByText(said)).closest('tr') as HTMLElement;
    expect(within(line).getByText('Connected')).toBeInTheDocument();
    expect(card('Disconnected')).toHaveTextContent('0');
  });

  it('asks for no attention when nothing is down', async () => {
    mount([row('a', 'HQ Omada', 'omada', 'connected')]);
    await screen.findByRole('button', { name: 'HQ Omada' });
    expect(screen.queryByText('Needs attention')).not.toBeInTheDocument();
  });

  it('offers the types in the list, by the name the table uses', async () => {
    const user = userEvent.setup();
    mount();
    await screen.findByRole('button', { name: 'HQ Omada' });
    await user.click(screen.getByRole('combobox', { name: 'Type' }));
    const options = (await screen.findAllByRole('option')).map((o) => o.textContent);
    expect(options).toEqual(['All types', 'FreePBX', 'TP-Link Omada']);
  });
});

it('offers no change to an account that may only look', async () => {
  const before = useAuthStore.getState().user;
  const user = userEvent.setup();
  useAuthStore.setState({ user: makeUser({ role: 'operator', is_org_admin: false, permissions: ['controller:read'] }) });
  try {
    mount();
    await screen.findByRole('button', { name: 'HQ Omada' });
    expect(screen.getByText('Your access lets you view this page, but not change anything on it.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Add controller' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Sync HQ Omada' })).toBeDisabled();
    expect(screen.queryAllByRole('checkbox')).toHaveLength(0);
    await user.click(screen.getByRole('button', { name: 'Actions for HQ Omada' }));
    for (const name of ['Edit settings', 'Sync now', 'Test connection', 'Delete']) {
      expect(await screen.findByRole('menuitem', { name })).toHaveAttribute('data-disabled');
    }
    expect(screen.getByRole('menuitem', { name: 'View details' })).not.toHaveAttribute('data-disabled');
  } finally {
    act(() => useAuthStore.setState({ user: before }));
  }
});

it('goes by the access to each site, row by row', async () => {
  const before = useAuthStore.getState().user;
  const user = userEvent.setup();
  useAuthStore.setState({ user: {
    ...makeUser({ role: 'site_admin', is_org_admin: false, permissions: ['controller:*'] }),
    site_access: { 's-1': 'write', 's-2': 'read' },
  } });
  try {
    mount([row('a', 'HQ Omada', 'omada', 'connected'), { ...row('b', 'Voice', 'freepbx', 'connected'), site_id: 's-2' }]);
    await screen.findByRole('button', { name: 'HQ Omada' });
    expect(screen.queryByText('Your access lets you view this page, but not change anything on it.')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Sync HQ Omada' })).toBeEnabled();
    expect(screen.getByRole('button', { name: 'Sync Voice' })).toBeDisabled();
    await user.click(screen.getByRole('button', { name: 'Actions for HQ Omada' }));
    expect(await screen.findByRole('menuitem', { name: 'Edit settings' })).not.toHaveAttribute('data-disabled');
    // Deleting it takes an "admin" level at the site.
    expect(screen.getByRole('menuitem', { name: 'Delete' })).toHaveAttribute('data-disabled');
    await user.keyboard('{Escape}');
    await user.click(screen.getByRole('checkbox', { name: 'Select HQ Omada' }));
    await user.click(screen.getByRole('checkbox', { name: 'Select Voice' }));
    expect(screen.getByText('Your access does not cover every selected controller.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Sync all' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Delete' })).toBeDisabled();
  } finally {
    act(() => useAuthStore.setState({ user: before }));
  }
});
