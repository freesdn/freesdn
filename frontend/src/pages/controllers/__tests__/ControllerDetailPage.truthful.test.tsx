// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The controller page says only what the server knows: a failed metadata read is not "0 clients" or an old controller
 * version, a firmware version nobody compared is not "current", and a list of the first 50 devices says so.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import ControllerDetailPage from '../ControllerDetailPage';
import { controllersApi, gatewayApi } from '@/lib/api';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { useModuleStore } from '@/stores/moduleStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';

const notify = vi.hoisted(() => ({ toast: vi.fn() }));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: notify.toast }) }));
vi.mock('@/lib/api/controllers', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api/controllers')>('@/lib/api/controllers');
  return {
    ...actual,
    controllersApi: { ...actual.controllersApi, getById: vi.fn(), getMetadata: vi.fn(), sync: vi.fn(), test: vi.fn(), getRemoteSites: vi.fn() },
  };
});

const controller = (type: string) => ({
  id: 'c-1', name: 'Voice', description: null, controller_type: type, host: 'pbx.example.invalid', port: 443,
  status: 'connected', last_sync: null, last_error: null, is_active: true, use_ssl: true, verify_ssl: true,
  sync_enabled: true, sync_interval_seconds: 300, site_id: 's-1', connection_mode: 'local',
  created_at: '2026-11-01T00:00:00Z', updated_at: '2026-11-01T00:00:00Z',
});
const device = (i: number) => ({ id: `d-${i}`, name: `Device ${i}`, type: 'switch', status: 'online', mac: `aa:${i}`, ip: null, model: null });
const fwRow = (name: string, needs: boolean | null, latest: string | null = null) => ({
  mac: `mac-of-${name}`, name, current: '1.0', latest, needs_upgrade: needs,
});
const metadata = (over: Record<string, unknown> = {}) => ({
  device_counts: { total: 1, online: 1, offline: 0, switches: 1, access_points: 0, gateways: 0 },
  client_count: 0, runtime_status: {}, devices: [device(1)],
  sync: { last_sync: null, last_sync_duration_seconds: null, last_error: null, error_history: [] },
  poe_budget: { total_budget_watts: 0, total_consumed_watts: 0, total_remaining_watts: 0, switches_with_poe: 0 },
  firmware: { total_devices: 0, up_to_date: 0, needs_upgrade: 0, devices: [] },
  ...over,
});

function mount(type: string, meta: unknown, tab = 'overview', over: Record<string, unknown> = {}) {
  vi.mocked(controllersApi.getById).mockResolvedValue({ data: { ...controller(type), ...over } } as never);
  if (meta instanceof Error) vi.mocked(controllersApi.getMetadata).mockRejectedValue(meta);
  else vi.mocked(controllersApi.getMetadata).mockResolvedValue({ data: meta } as never);
  return renderWithProviders(<ControllerDetailPage />, {
    initialPath: `/controllers/c-1/${tab}`, routePath: '/controllers/:id/:tab',
  });
}
const statCard = (label: string) => screen.getAllByText(label)[0].closest('.rounded-lg, [class*="card"]') as HTMLElement;

beforeEach(() => vi.clearAllMocks());

describe('ControllerDetailPage after a failed metadata read', () => {
  it('shows no client count and does not blame the controller version', async () => {
    mount('omada', new Error('503'));
    await screen.findByRole('heading', { name: 'Voice' });
    await waitFor(() => expect(screen.getAllByText('Failed to load device data.').length).toBeGreaterThan(0));
    expect(statCard('Clients').textContent).not.toMatch(/0/);
    expect(screen.queryByText(/unavailable for this controller version/)).not.toBeInTheDocument();
  });
});

describe('ControllerDetailPage of a PBX', () => {
  it('says where the PBX is managed, and offers no sync and no test', async () => {
    mount('freepbx', metadata({ devices: [] }), 'devices', { config: { paired_from: 'voip.pbx' } });
    expect(await screen.findByText(/This PBX is managed under VoIP/)).toBeInTheDocument();
    await waitFor(() => expect(controllersApi.getMetadata).toHaveBeenCalled());
    expect(screen.queryByRole('button', { name: /sync/i })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Test connection' })).toBeNull();
  });

  it('says nothing of the health or the version of an entry that nobody asks', async () => {
    mount('freepbx', metadata({ devices: [] }), 'overview', { config: { paired_from: 'voip.pbx' }, status: 'unknown' });
    expect(await screen.findByText('Device breakdown')).toBeInTheDocument();
    await waitFor(() => expect(controllersApi.getMetadata).toHaveBeenCalled());
    expect(screen.queryByText(/for this controller version/)).toBeNull();
    expect(screen.queryByText('Controller health')).toBeNull();
    // Nothing syncs it: "Auto-sync: Enabled, 600 s" was not true.
    expect(screen.queryByText(/^Auto-sync$/i)).toBeNull();
    // Not known is no warning, as in the list.
    expect(screen.getByText('Unknown')).not.toHaveClass('text-warning');
  });

  it('keeps both for any other controller', async () => {
    mount('omada', metadata(), 'overview', { config: {} });
    expect(await screen.findByRole('button', { name: 'Sync now' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Test connection' })).toBeInTheDocument();
    expect(screen.queryByText(/managed under VoIP/)).toBeNull();
  });
});

describe('ControllerDetailPage and the UniFi page', () => {
  const link = () => screen.queryByRole('link', { name: 'Open UniFi page' });
  beforeEach(() => useModuleStore.setState({ enabledModules: ['firewall'] }));

  it('leads to the UniFi page, which no menu item opens', async () => {
    mount('unifi', metadata());
    await screen.findByRole('heading', { name: 'Voice' });
    expect(link()).toHaveAttribute('href', '/firewall/unifi/c-1');
  });

  it('offers it for no other controller, nor while the firewall module is off', async () => {
    const omada = mount('omada', metadata());
    await screen.findByRole('heading', { name: 'Voice' });
    expect(link()).toBeNull();
    omada.unmount();
    useModuleStore.setState({ enabledModules: [] });
    mount('unifi', metadata());
    await screen.findByRole('heading', { name: 'Voice' });
    expect(link()).toBeNull();
  });
});

describe('ControllerDetailPage of a firewall without devices', () => {
  const open = () => screen.queryByRole('button', { name: "Open the firewall's page" });
  const gateway = (answer: () => Promise<unknown>) => vi.spyOn(gatewayApi, 'getById').mockImplementation(answer as never);
  beforeEach(() => useModuleStore.setState({ enabledModules: ['firewall'] }));

  it('leads to the page of the gateway that has the same id', async () => {
    const get = gateway(async () => ({ data: { id: 'c-1', name: 'Voice' } }));
    mount('opnsense', metadata({ devices: [] }), 'devices');
    await waitFor(() => expect(open()).toBeInTheDocument());
    expect(screen.getByText(/The firewall itself has its own page/)).toBeInTheDocument();
    get.mockRestore();
  });

  it('names no page for one that was added as a controller: the gateway page answers 404 for it', async () => {
    const get = gateway(() => Promise.reject(
      Object.assign(new Error('404'), { isAxiosError: true, response: { status: 404, data: { detail: 'Gateway not found' } } }),
    ));
    mount('opnsense', metadata({ devices: [] }), 'devices');
    expect(await screen.findByRole('button', { name: 'Run discovery' })).toBeInTheDocument();
    expect(open()).toBeNull();
    expect(screen.queryByText(/The firewall itself has its own page/)).toBeNull();
    get.mockRestore();
  });
});

describe('ControllerDetailPage firmware', () => {
  const unknownRow = { total_devices: 1, up_to_date: 1, needs_upgrade: 0, devices: [fwRow('PBX', false)] };

  it('does not call a version current when nobody compared it (every type but Omada today)', async () => {
    mount('freepbx', metadata({ firmware: unknownRow }), 'firmware');
    expect(await screen.findByText('PBX')).toBeInTheDocument();
    expect(screen.queryByText('Current')).not.toBeInTheDocument();
    expect(screen.queryByText('1/1')).not.toBeInTheDocument();
    expect(screen.getAllByText('Unknown').length).toBeGreaterThan(0);
  });

  it('reads a null verdict as unknown on Omada, and keeps the ones the controller confirmed', async () => {
    mount('omada', metadata({
      firmware: { total_devices: 3, up_to_date: 1, needs_upgrade: 1, devices: [fwRow('SW1', false), fwRow('SW2', null), fwRow('SW3', true, '2.0')] },
    }), 'firmware');
    expect(await screen.findByText('SW1')).toBeInTheDocument();
    expect(screen.getAllByText('Current')).toHaveLength(1);
    expect(screen.getAllByText('Upgrade')).toHaveLength(1);
    expect(screen.getAllByText('Unknown')).toHaveLength(1);
    expect(screen.getByText('1/3')).toBeInTheDocument();
  });
});

describe('ControllerDetailPage site mapping', () => {
  const S1 = '11111111-1111-4111-8111-111111111111';
  const S2 = '22222222-2222-4222-8222-222222222222';
  const remote = (mappings: Record<string, string>) => vi.mocked(controllersApi.getRemoteSites).mockResolvedValue({
    data: {
      controller_id: 'c-1', current_mappings: mappings,
      remote_sites: [{ id: 'om-1', name: 'Head office' }, { id: 'om-2', name: 'Warehouse' }],
      freesdn_sites: [{ id: S1, name: 'HQ' }, { id: S2, name: 'Depot' }],
    },
  } as never);
  const as = (admin: boolean) => useAuthStore.setState({ user: { id: 'u', is_org_admin: admin, is_superuser: false, permissions: ['controller:*'] } as never });
  const open = async (user: ReturnType<typeof userEvent.setup>) => {
    await user.click(await screen.findByRole('button', { name: 'Edit mapping' }));
    await screen.findByText('Head office');
  };
  const pick = async (user: ReturnType<typeof userEvent.setup>, row: RegExp, option: string) => {
    await user.click(screen.getByRole('combobox', { name: row }));
    await user.click(await screen.findByRole('option', { name: option }));
  };
  beforeEach(() => as(true));

  it('names the FreeSDN site in the list, and shows the id only of one it cannot name', async () => {
    const get = vi.spyOn(api, 'get').mockImplementation(async (url: string) => (
      url === '/sites' ? { data: { items: [{ id: S1, name: 'HQ' }], total: 1 } } : { data: {} }
    ) as never);
    mount('omada', metadata({ site_mappings: { 'om-1': S1, 'om-2': S2 } }), 'settings');
    expect(await screen.findByText('HQ')).toBeInTheDocument();
    expect(screen.queryByText(S1)).toBeNull();
    expect(screen.getByText(S2)).toBeInTheDocument();
    get.mockRestore();
  });

  it('maps a site, and sends the whole map without a wrapper', async () => {
    const user = userEvent.setup();
    const put = vi.spyOn(api, 'put').mockResolvedValue({ data: { success: true } } as never);
    remote({ 'om-1': S1, 'om-gone': S2 });
    mount('omada', metadata({ site_mappings: {} }), 'settings');
    expect(await screen.findByText('No site is mapped yet.')).toBeInTheDocument();
    await open(user);
    expect(screen.getByRole('combobox', { name: /Head office/ })).toHaveTextContent('HQ');
    expect(screen.getByText('The controller did not list this site.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
    await pick(user, /Warehouse/, 'Depot');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(put).toHaveBeenCalledWith(
      '/controllers/c-1/site-mappings', { 'om-1': S1, 'om-2': S2, 'om-gone': S2 },
    ));
    await waitFor(() => expect(notify.toast).toHaveBeenCalledWith(expect.objectContaining({ title: 'Site mapping saved' })));
    put.mockRestore();
  });

  it('keeps the dialog open with the reason when the server refuses', async () => {
    const user = userEvent.setup();
    const put = vi.spyOn(api, 'put').mockRejectedValue(
      Object.assign(new Error('400'), { isAxiosError: true, response: { status: 400, data: { detail: 'FreeSdn site(s) not found' } } }),
    );
    remote({ 'om-1': S1 });
    mount('omada', metadata(), 'settings');
    await open(user);
    await pick(user, /Head office/, 'Not mapped');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('FreeSdn site(s) not found');
    expect(put).toHaveBeenCalledWith('/controllers/c-1/site-mappings', {});
    expect(notify.toast).not.toHaveBeenCalled();
    put.mockRestore();
  });

  it('says that the controller did not answer instead of listing no sites', async () => {
    const user = userEvent.setup();
    vi.mocked(controllersApi.getRemoteSites).mockRejectedValue(
      Object.assign(new Error('502'), { isAxiosError: true, response: { status: 502, data: { detail: 'Failed to fetch sites' } } }),
    );
    mount('omada', metadata(), 'settings');
    await user.click(await screen.findByRole('button', { name: 'Edit mapping' }));
    expect(await screen.findByText('Failed to fetch sites')).toBeInTheDocument();
    expect(screen.queryByText('The controller listed no sites.')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
  });

  it('is not offered to somebody who may not see every site, nor for another controller type', async () => {
    as(false);
    const omada = mount('omada', metadata(), 'settings');
    expect(await screen.findByRole('button', { name: 'Edit mapping' })).toBeDisabled();
    omada.unmount();
    as(true);
    mount('unifi', metadata(), 'settings');
    await screen.findByRole('heading', { name: 'Voice' });
    expect(screen.queryByRole('button', { name: 'Edit mapping' })).toBeNull();
  });
});

describe('ControllerDetailPage devices and names', () => {
  it('counts every device in the title and says that only the first 50 are listed', async () => {
    mount('omada', metadata({
      device_counts: { total: 120, online: 100, offline: 20, switches: 120, access_points: 0, gateways: 0 },
      devices: Array.from({ length: 50 }, (_, i) => device(i)),
    }), 'devices');
    expect(await screen.findByText('Managed devices (120)')).toBeInTheDocument();
    expect(screen.getByRole('note')).toHaveTextContent('50');
    expect(screen.getByRole('note')).toHaveTextContent('120');
  });

  it('names the type as the rest of the app does, and the connection mode in words', async () => {
    mount('freepbx', metadata(), 'settings');
    expect(await screen.findByText(/FreePBX · pbx\.example\.invalid/)).toBeInTheDocument();
    expect(screen.queryByText('freepbx')).not.toBeInTheDocument();
    expect(screen.getByText('Local controller')).toBeInTheDocument();
  });

  it('says that a sync was started', async () => {
    const user = userEvent.setup();
    vi.mocked(controllersApi.sync).mockResolvedValue({ data: {} } as never);
    mount('omada', metadata());
    await user.click(await screen.findByRole('button', { name: 'Sync now' }));
    await waitFor(() => expect(notify.toast).toHaveBeenCalledWith(expect.objectContaining({ title: 'Sync started' })));
  });
});

it('keeps a connected controller connected when its last sync did not read everything', async () => {
  const said = 'The devices were read, but not their ports, networks, Wi-Fi and clients. The next sync asks again.';
  mount('omada', metadata(), 'overview', { last_error: said });
  expect(await screen.findByText(said)).not.toHaveClass('text-destructive');
  expect(screen.getAllByText('Connected').length).toBeGreaterThan(0);
});

it('shows the status a connection test left on the server', async () => {
  const user = userEvent.setup();
  mount('omada', metadata());
  expect((await screen.findAllByText('Connected')).length).toBeGreaterThan(0);
  vi.mocked(controllersApi.test).mockResolvedValue({ data: { success: false, message: 'No answer', error: 'No answer' } } as never);
  vi.mocked(controllersApi.getById).mockResolvedValue({ data: { ...controller('omada'), status: 'disconnected' } } as never);
  await user.click(screen.getByRole('button', { name: 'Test connection' }));
  expect((await screen.findAllByText('Disconnected')).length).toBeGreaterThan(0);
  expect(screen.queryByText('Connected')).toBeNull();
});

it('counts the devices nobody has asked yet apart from the ones that are not online', async () => {
  mount('omada', metadata({ device_counts: { total: 5, online: 2, offline: 3, switches: 5, access_points: 0, gateways: 0 } }), 'overview', { unknown_device_count: 2 });
  expect(await screen.findByText('2 online, 1 not online, 2 unknown')).toBeInTheDocument();
  expect(screen.getByText('Not online').parentElement).toHaveTextContent('1Not online');
  expect(screen.getByText('Unknown').parentElement).toHaveTextContent('2Unknown');
});

it('offers no change to an account that may only look', async () => {
  const before = useAuthStore.getState().user;
  useAuthStore.setState({ user: makeUser({ role: 'operator', is_org_admin: false, permissions: ['controller:read'] }) });
  try {
    mount('omada', metadata(), 'settings');
    await screen.findByRole('heading', { name: 'Voice' });
    expect(screen.getByText('Your access lets you view this page, but not change anything on it.')).toBeInTheDocument();
    for (const name of ['Sync now', 'Test connection', /^Delete/]) expect(screen.getByRole('button', { name })).toBeDisabled();
  } finally {
    act(() => useAuthStore.setState({ user: before }));
  }
});

it('shows the uptime of a controller that gives no CPU or memory figures', async () => {
  mount('omada', metadata({ runtime_status: { uptime: 90_061 } }));
  await screen.findByRole('heading', { name: 'Voice' });
  expect(await screen.findByText('Uptime')).toBeInTheDocument();
  expect(screen.queryByText(/unavailable for this controller version/)).not.toBeInTheDocument();
  expect(screen.queryByText('CPU')).not.toBeInTheDocument();
});

it('draws no PoE bar when a switch does not say what it draws', async () => {
  const poe = { total_budget_watts: 370, total_consumed_watts: null, total_remaining_watts: null, switches_with_poe: 2 };
  const { container } = mount('omada', metadata({ poe_budget: poe, client_count: null }));
  expect(await screen.findByText('Not every PoE switch says how much it draws, so there is no total.')).toBeInTheDocument();
  expect(screen.getByText('N/A / 370.0 W')).toBeInTheDocument();
  expect(container.querySelector('.bg-success[style*="width"]')).toBeNull();
  expect(statCard('Clients').textContent).not.toMatch(/0/);
});

it('reads the devices and the firmware as tables, with a head for every column', async () => {
  const fw = { total_devices: 1, up_to_date: 1, needs_upgrade: 0, devices: [fwRow('Attic switch', false)] };
  const { unmount } = mount('omada', metadata(), 'devices');
  const devices = await screen.findByRole('table', { name: /Devices/ });
  expect(within(devices).getByRole('columnheader', { name: 'IP address' })).toBeInTheDocument();
  expect(within(devices).getByRole('cell', { name: /Device 1/ }).closest('[role="row"]')).toHaveAttribute('tabindex', '0');
  unmount();
  mount('omada', metadata({ firmware: fw }), 'firmware');
  const table = await screen.findByRole('table', { name: /Firmware/ });
  expect(within(table).getAllByRole('columnheader')).toHaveLength(4);
  expect(within(table).getByRole('cell', { name: 'Current' })).toBeInTheDocument();
});

it('tells the result of a connection test to somebody who does not see it', async () => {
  const user = userEvent.setup();
  vi.mocked(controllersApi.test).mockResolvedValueOnce({ data: { success: true, message: 'ok', details: { latency_ms: 1200 } } } as never);
  mount('omada', metadata());
  await user.click(await screen.findByRole('button', { name: 'Test connection' }));
  expect(await screen.findByRole('status', { name: 'Connection test' })).toHaveTextContent('1,200 ms');
  vi.mocked(controllersApi.test).mockRejectedValueOnce(new Error('No route to the host'));
  await user.click(screen.getByRole('button', { name: 'Test connection' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('No route to the host');
});

it('says why the delete is off for an account that may change a controller and not delete it', async () => {
  const user = userEvent.setup();
  const before = useAuthStore.getState().user;
  useAuthStore.setState({ user: makeUser({ role: 'operator', is_org_admin: false, permissions: ['controller:read', 'controller:update'] }) });
  try {
    mount('omada', metadata(), 'settings');
    const off = await screen.findByRole('button', { name: /^Delete/ });
    expect(off).toBeDisabled();
    await user.click(off.parentElement as HTMLElement);
    expect((await screen.findAllByText('Your role does not include deleting controllers.')).length).toBeGreaterThan(0);
  } finally {
    act(() => useAuthStore.setState({ user: before }));
  }
});

it('has a heading and a way back when the controller could not be read', async () => {
  vi.mocked(controllersApi.getById).mockRejectedValue(new Error('boom'));
  vi.mocked(controllersApi.getMetadata).mockRejectedValue(new Error('boom'));
  renderWithProviders(<ControllerDetailPage />, { initialPath: '/controllers/c-1/overview', routePath: '/controllers/:id/:tab' });
  expect(await screen.findByRole('heading', { level: 1 })).toHaveTextContent('This page could not be loaded');
  expect(screen.getByRole('link', { name: 'Back to controllers' })).toHaveAttribute('href', '/controllers');
});

it('keeps the main heading on the page of a controller that is gone', async () => {
  vi.mocked(controllersApi.getById).mockRejectedValue(Object.assign(new Error('gone'), { isAxiosError: true, response: { status: 404, data: { detail: 'Controller not found' } } }));
  vi.mocked(controllersApi.getMetadata).mockRejectedValue(new Error('404'));
  renderWithProviders(<ControllerDetailPage />, { initialPath: '/controllers/c-1/overview', routePath: '/controllers/:id/:tab' });
  expect(await screen.findByRole('heading', { level: 1, name: 'Controller not found' })).toBeInTheDocument();
});
