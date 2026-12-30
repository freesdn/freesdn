// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The discovery page says what the server knows. "Fill from site" glued the subnets into one word; the number cards
 * counted this visit only, with "Failed" fixed at 0, above a history that said otherwise; the driver cards printed
 * raw ids and an invented "v1"; and pressing Scan in the demo crashed the page.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { sitesApi } from '@/lib/api';
import { api } from '@/lib/api/client';
import { discoveryApi } from '@/lib/api/discovery';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import { demoIds } from '@/demo/fixtures';
import { useAuthStore } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import DiscoveryPage from '../DiscoveryPage';

vi.mock('@/hooks/useWebSocket', () => ({ useWebSocket: () => ({}) }));

const oldAdapter = api.defaults.adapter;
let answer: (path: string, method: string) => unknown;

const scan = (id: string, status: string, found: number) => ({
  scan_id: id, status, started_at: new Date().toISOString(), targets: ['10.0.0.0/24'], total_discovered: found, progress: 0,
});

beforeEach(() => {
  answer = () => undefined;
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const own = await answer(String(config.url), String(config.method).toLowerCase());
    const res = (await demoAxiosAdapter(config)) as AxiosResponse;
    return own === undefined ? res : { ...res, status: 200, data: own };
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
});

const render = (path = '/discovery') =>
  renderWithProviders(<DiscoveryPage />, { initialPath: path, routePath: '/discovery/:tab?' });
const card = (label: string) => screen.getByText(label).parentElement as HTMLElement;

it('keeps the subnets of a site apart', async () => {
  const user = userEvent.setup();
  render();
  await user.click(await screen.findByRole('combobox', { name: 'Fill from site…' }));
  await user.click(await screen.findByRole('option', { name: 'HQ Campus' }));
  expect(screen.getByPlaceholderText(/^e\.g\. 192/)).toHaveValue('10.10.0.0/16, 10.10.40.0/24');
}, 15_000);

it('counts the recent scans of the server, not those of this visit', async () => {
  answer = (path) => (path.endsWith('/scans/history')
    ? [scan('s4', 'running', 3), scan('s3', 'completed', 12), scan('s2', 'failed', 0), scan('s1', 'completed', 9)]
    : undefined);
  render();
  await waitFor(() => expect(card('Recent scans')).toHaveTextContent('Recent scans4'));
  expect(card('Found by the latest scan')).toHaveTextContent('Found by the latest scan12');
  expect(card('Failed scans')).toHaveTextContent('Failed scans1');
  // Not in that list, so there is no number for them.
  expect(screen.queryByText('Adopted')).not.toBeInTheDocument();
}, 15_000);

it('has no numbers after a failed read of the history', async () => {
  answer = (path) => (path.endsWith('/scans/history') ? Promise.reject(new Error('boom')) : undefined);
  render();
  expect(await screen.findByText('Scan history')).toBeInTheDocument();
  await screen.findByRole('button', { name: 'Try again' }, { timeout: 5000 });
  expect(card('Recent scans')).toHaveTextContent('Recent scans-');
  expect(card('Failed scans')).toHaveTextContent('Failed scans-');
  expect(screen.queryByText('No scans yet')).not.toBeInTheDocument();
}, 15_000);

it('names the device types of a driver and invents no version', async () => {
  render('/discovery/controllers');
  const generic = (await screen.findByText('Generic Tracked Device')).closest('.rounded-lg') as HTMLElement;
  expect(within(generic).getByText(/VoIP phone/)).toBeInTheDocument();
  expect(within(generic).queryByText('v1')).not.toBeInTheDocument();
}, 15_000);

it('shows the progress of the scan, not of its first short phase', async () => {
  answer = (path, method) => {
    if (method === 'post' && path.endsWith('/discovery/scan')) return { scan_id: 's9', status: 'running', message: '' };
    if (path.endsWith('/s9/progress')) {
      return { scan_id: 's9', status: 'running', current_phase: 'port_scanning', progress_pct: 40, phase_progress: 100, total_hosts: 254, scanned_hosts: 100, discovered_hosts: 3 };
    }
    return undefined;
  };
  const user = userEvent.setup();
  render();
  await user.type(await screen.findByPlaceholderText(/^e\.g\. 192/), '10.20.0.0/24');
  await user.click(screen.getByRole('button', { name: 'Scan' }));
  expect(await screen.findByText('Discovery scan', undefined, { timeout: 8000 })).toBeInTheDocument();
  expect(screen.getByText('40%')).toBeInTheDocument();
}, 20_000);

it('runs a scan in the demo to its result', async () => {
  const user = userEvent.setup();
  render();
  await user.type(await screen.findByPlaceholderText(/^e\.g\. 192/), '10.20.0.0/24');
  await user.click(screen.getByRole('button', { name: 'Scan' }));
  expect(await screen.findByText('Discovery scan', undefined, { timeout: 8000 })).toBeInTheDocument();
  expect(await screen.findByText(/^Discovered devices/, undefined, { timeout: 12_000 })).toBeInTheDocument();
}, 30_000);

it('shows what a cancelled scan had found, and finds it by the type on its card', async () => {
  let cancelled = false;
  const found = (ip: string, device_type: string) => ({ ip_address: ip, hostname: null, vendor: null, device_type, open_ports: [], adopted: false, is_manageable: false });
  answer = (path, method) => {
    if (method === 'post' && path.endsWith('/discovery/scan')) return { scan_id: 's9', status: 'running', message: '' };
    if (path.endsWith('/s9/cancel')) { cancelled = true; return { message: '' }; }
    if (path.endsWith('/s9/progress')) return { scan_id: 's9', status: cancelled ? 'cancelled' : 'running', progress_pct: 40, total_hosts: 254, scanned_hosts: 100, discovered_hosts: 2 };
    if (path.endsWith('/s9/results')) return { scan_id: 's9', status: 'cancelled', total_discovered: 2, devices: [found('192.0.2.10', 'access_point'), found('192.0.2.11', 'camera')] };
    return undefined;
  };
  vi.spyOn(discoveryApi, 'cancelScan').mockImplementation(async () => { cancelled = true; return { data: { message: '' } } as never; });
  const user = userEvent.setup();
  render();
  await user.type(await screen.findByPlaceholderText(/^e\.g\. 192/), '192.0.2.0/24');
  await user.click(screen.getByRole('button', { name: 'Scan' }));
  await screen.findByText('Discovery scan', undefined, { timeout: 8000 });
  await user.click(screen.getByRole('button', { name: 'Cancel scan' }));
  expect(await screen.findByText('Discovered devices (2)', undefined, { timeout: 8000 })).toBeInTheDocument();
  await user.type(screen.getByPlaceholderText('Search results…'), 'access point');
  expect(await screen.findByText('Discovered devices (1)')).toBeInTheDocument();
  expect(screen.getByText('192.0.2.10')).toBeInTheDocument();
}, 30_000);

it('adopts only the ticked devices the search leaves showing', async () => {
  const found = (ip: string) => ({ ip_address: ip, hostname: null, vendor: null, open_ports: [], adopted: false, is_manageable: false });
  answer = (path) => (path.endsWith('/results')
    ? { scan_id: 's9', status: 'completed', total_discovered: 2, devices: [found('192.0.2.10'), found('198.51.100.20')] }
    : undefined);
  const bulk = vi.spyOn(discoveryApi, 'bulkAdoptDevices').mockResolvedValue({ data: { succeeded: 1, failed: 0, results: [] } } as never);
  useSiteStore.setState({ selectedSiteId: demoIds.hq });
  const user = userEvent.setup();
  const { queryClient } = render();
  const before = [['devices', { siteId: null }], ['discovered-hosts', 'site-1', false]];
  before.forEach((key) => { queryClient.setQueryDefaults(key, { gcTime: Infinity }); queryClient.setQueryData(key, []); });
  await user.type(await screen.findByPlaceholderText(/^e\.g\. 192/), '10.20.0.0/24');
  await user.click(screen.getByRole('button', { name: 'Scan' }));
  await screen.findByText('Discovered devices (2)', undefined, { timeout: 15_000 });
  await user.click(screen.getByRole('button', { name: 'Select' }));
  await user.click(screen.getByRole('checkbox', { name: 'Select 192.0.2.10' }));
  await user.click(screen.getByRole('checkbox', { name: 'Select 198.51.100.20' }));
  expect(screen.getByText('2 devices selected')).toBeInTheDocument();
  await user.type(screen.getByPlaceholderText('Search results…'), '198.51');
  expect(await screen.findByText('1 device selected')).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Bulk adopt' }));
  await waitFor(() => expect(bulk).toHaveBeenCalledTimes(1));
  expect(bulk.mock.calls[0][0].map((d) => d.ip_address)).toEqual(['198.51.100.20']);
  await waitFor(() => expect(before.map((key) => queryClient.getQueryState(key)?.isInvalidated)).toEqual([true, true]));
  bulk.mockRestore();
  useSiteStore.setState({ selectedSiteId: null });
}, 40_000);

it('offers no device that FreeSDN has already', async () => {
  const site = demoIds.hq;
  const found = (ip: string, mac: string | null) => ({ ip_address: ip, mac_address: mac, hostname: null, vendor: null, vendor_confidence: 0, device_type_confidence: 0, open_ports: [], is_manageable: false });
  const device = (id: string, ip: string, mac: string | null, site_id = site) => ({ id, site_id, ip_address: ip, mac_address: mac });
  answer = (path) => {
    if (path.endsWith('/results')) {
      return { scan_id: 's9', status: 'completed', total_discovered: 5, devices: [
        found('192.0.2.10', '02:00:00:00:00:10'), // in FreeSDN
        found('192.0.2.11', null), // its MAC address was not seen: the address decides
        found('192.0.2.12', '02:00:00:00:00:12'), // another device had this address
        found('192.0.2.13', null), // the same address at another site
        found('192.0.2.14', '02:00:00:00:00:14'),
      ] };
    }
    if (path === '/devices/') {
      const items = [
        device('d1', '192.0.2.10', '02-00-00-00-00-10', 'elsewhere'), device('d2', '192.0.2.11', '02:00:00:00:00:11'),
        device('d3', '192.0.2.12', '02:00:00:00:00:99'), device('d4', '192.0.2.13', null, 'elsewhere'),
      ];
      return { items, total: items.length };
    }
    return undefined;
  };
  useSiteStore.setState({ selectedSiteId: site });
  const user = userEvent.setup();
  render();
  await user.type(await screen.findByPlaceholderText(/^e\.g\. 192/), '192.0.2.0/24');
  await user.click(screen.getByRole('button', { name: 'Scan' }));
  await screen.findByText('Discovered devices (5)', undefined, { timeout: 15_000 });
  await waitFor(() => expect(screen.getAllByText('Device adopted')).toHaveLength(2));
  expect(screen.getAllByRole('button', { name: 'Adopt device' })).toHaveLength(3);
  // 0 is what the scan sends for a vendor it did not judge.
  expect(screen.queryByText('Low match')).toBeNull();
  // Nor can it be ticked for a bulk adoption, which the server refuses for it.
  await user.click(screen.getByRole('button', { name: 'Select' }));
  expect(screen.getAllByRole('checkbox', { name: /^Select 192/ }).map((box) => box.getAttribute('aria-label'))).toEqual(['Select 192.0.2.12', 'Select 192.0.2.13', 'Select 192.0.2.14']);
  useSiteStore.setState({ selectedSiteId: null });
}, 40_000);

it('asks the agent for the full scan, by the name the agent knows', async () => {
  // agent/src/freesdn_agent/services/async_scan_manager.py: an unknown name ("deep") ran as a quick ping scan.
  const user = userEvent.setup();
  let sent: Record<string, unknown> | undefined;
  answer = (path, method) => (method === 'post' && path.includes('agent') ? { task_id: 't1' } : undefined);
  const inner = api.defaults.adapter as (c: InternalAxiosRequestConfig) => Promise<AxiosResponse>;
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if (config.method === 'post') {
      sent = JSON.parse(String(config.data));
      return { config, data: { task_id: 't1' }, status: 200, statusText: '', headers: {} } as AxiosResponse;
    }
    return inner(config);
  };
  render('/discovery/agent');
  await user.click(await screen.findByRole('combobox', { name: 'Agent' }));
  await user.click((await screen.findAllByRole('option'))[0]);
  const target = screen.getByPlaceholderText('e.g. 192.168.1.0/24');
  await user.type(target, '192.0.2.0/24');
  await user.click(screen.getByRole('button', { name: 'Start agent scan' }));
  await waitFor(() => expect(sent).toMatchObject({ scan_type: 'full', targets: ['192.0.2.0/24'] }));
}, 15_000);

it('says that an older agent did a quick scan instead', async () => {
  const user = userEvent.setup();
  const note = 'Agent version 1.0.4 may lose all it found in a full scan, so this is a quick scan.';
  answer = (path) => (path.endsWith('/agent-scan/t1')
    ? { task_id: 't1', status: 'completed', progress: 100, result: { note }, error_message: null }
    : undefined);
  const inner = api.defaults.adapter as (c: InternalAxiosRequestConfig) => Promise<AxiosResponse>;
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => (config.method === 'post'
    ? { config, data: { task_id: 't1', status: 'running', message: `Scan dispatched to agent 'HQ'. ${note}` }, status: 200, statusText: '', headers: {} } as AxiosResponse
    : inner(config));
  render('/discovery/agent');
  await user.click(await screen.findByRole('combobox', { name: 'Agent' }));
  await user.click((await screen.findAllByRole('option'))[0]);
  await user.type(screen.getByPlaceholderText('e.g. 192.168.1.0/24'), '192.0.2.0/24');
  await user.click(screen.getByRole('button', { name: 'Start agent scan' }));
  expect(await screen.findByText(/Discovered tab.*this is a quick scan/, undefined, { timeout: 8000 })).toBeInTheDocument();
}, 20_000);

const NOTE = 'Your access lets you view this page, but not change anything on it.';

it('offers no scan to an account without the permission for it', async () => {
  const before = useAuthStore.getState().user;
  useAuthStore.setState({ user: makeUser({ role: 'viewer', is_org_admin: false, permissions: ['device:read', 'network:read'] }) });
  try {
    render();
    expect(await screen.findByRole('button', { name: 'Scan' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Wizard' })).toBeDisabled();
    expect(screen.getByText(NOTE)).toBeInTheDocument();
  } finally {
    act(() => useAuthStore.setState({ user: before }));
  }
}, 15_000);

it('lets an operator scan', async () => {
  const before = useAuthStore.getState().user;
  useAuthStore.setState({ user: makeUser({ role: 'operator', is_org_admin: false, permissions: ['device:read', 'discovery:run'] }) });
  try {
    render();
    expect(await screen.findByRole('button', { name: 'Scan' })).toBeEnabled();
    expect(screen.queryByText(NOTE)).not.toBeInTheDocument();
  } finally {
    act(() => useAuthStore.setState({ user: before }));
  }
}, 15_000);

/** Scans Branch Office from the wizard while the page is on HQ, and waits for what it found. */
async function scanBranchFromTheWizard(user: ReturnType<typeof userEvent.setup>) {
  await user.click(await screen.findByRole('button', { name: 'Wizard' }));
  await user.click(screen.getByRole('button', { name: 'Next' }));
  await user.click(screen.getByRole('combobox', { name: 'Site' }));
  await user.click(await screen.findByRole('option', { name: 'Branch Office' }));
  await user.click(screen.getByRole('button', { name: 'Next' }));
  await user.click(screen.getByRole('button', { name: 'Next' }));
  await user.click(screen.getByRole('button', { name: 'Start scan' }));
  await screen.findByText(/^Discovered devices/, undefined, { timeout: 12_000 });
}

it('says why what a scan found cannot be adopted', async () => {
  const user = userEvent.setup();
  const before = useAuthStore.getState().user;
  useSiteStore.setState({ selectedSiteId: demoIds.hq });
  useAuthStore.setState({ user: makeUser({ role: 'site_admin', is_org_admin: false, permissions: ['device:read', 'site:read', 'discovery:run'] }) });
  try {
    render();
    await scanBranchFromTheWizard(user);
    expect(screen.getByRole('button', { name: 'Select' })).toBeDisabled();
    expect(screen.getByText('Your access lets you see what a scan finds here, but not adopt it.')).toBeInTheDocument();
    expect(screen.queryByText('Adopted devices are added to Branch Office')).toBeNull();
  } finally {
    act(() => {
      useAuthStore.setState({ user: before });
      useSiteStore.setState({ selectedSiteId: null });
    });
  }
}, 30_000);

it('adds what a scan found to the site it was started for, and says which', async () => {
  const user = userEvent.setup();
  useSiteStore.setState({ selectedSiteId: demoIds.hq });
  const sent: string[] = [];
  const spy = vi.spyOn(discoveryApi, 'bulkAdoptDevices').mockImplementation(async (devices) => {
    sent.push(...devices.map((d) => d.site_id));
    return { data: { successful: devices.length, failed: 0, errors: [], results: [] } } as never;
  });
  try {
    render();
    await scanBranchFromTheWizard(user);
    expect(screen.getByText('Adopted devices are added to Branch Office')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Select' }));
    await user.click(screen.getAllByRole('checkbox')[2]);
    await user.click(await screen.findByRole('button', { name: 'Bulk adopt' }));
    await waitFor(() => expect(sent).toEqual([demoIds.branch]));
  } finally {
    spy.mockRestore();
    act(() => useSiteStore.setState({ selectedSiteId: null }));
  }
}, 30_000);

it('asks for every site, not the first page of them, and scans only for sites the account may change', async () => {
  const user = userEvent.setup();
  const before = useAuthStore.getState().user;
  const asked: unknown[] = [];
  const spy = vi.spyOn(sitesApi, 'getAll').mockImplementation(async (params) => {
    asked.push(params);
    return { data: { items: [{ id: demoIds.hq, name: 'HQ Campus' }, { id: demoIds.branch, name: 'Branch Office' }], total: 2 } } as never;
  });
  useSiteStore.setState({ selectedSiteId: demoIds.hq });
  useAuthStore.setState({
    user: makeUser({
      role: 'operator', is_org_admin: false, permissions: ['device:read', 'site:read', 'discovery:run', 'discovery:write'],
      site_access: { [demoIds.hq]: 'write', [demoIds.branch]: 'read' },
    }),
  });
  try {
    render();
    await user.click(await screen.findByRole('button', { name: 'Wizard' }));
    await user.click(screen.getByRole('button', { name: 'Next' }));
    await user.click(screen.getByRole('combobox', { name: 'Site' }));
    expect(await screen.findByRole('option', { name: 'HQ Campus' })).toBeInTheDocument();
    expect(screen.queryByRole('option', { name: 'Branch Office' })).not.toBeInTheDocument();
    expect(asked).toContainEqual({ page: 1, per_page: 100 });
    expect(asked).not.toContain(undefined);
  } finally {
    spy.mockRestore();
    act(() => {
      useAuthStore.setState({ user: before });
      useSiteStore.setState({ selectedSiteId: null });
    });
  }
}, 15_000);

const scanTo = (results: () => unknown, status = 'completed') => (path: string, method: string) => {
  if (method === 'post' && path.endsWith('/discovery/scan')) return { scan_id: 's9', status: 'running', total_targets: 254, message: 'Scan started for 254 targets' };
  if (path.endsWith('/s9/progress')) return { scan_id: 's9', status, progress_pct: 100, total_hosts: 254, scanned_hosts: 254, discovered_hosts: 1 };
  if (path.endsWith('/s9/results')) return results();
  return undefined;
};
const oneHost = { ip_address: '192.0.2.10', hostname: 'lobby-tv', vendor: null, open_ports: [], adopted: false, is_manageable: false };
async function quickScan(user: ReturnType<typeof userEvent.setup>) {
  await user.type(await screen.findByPlaceholderText(/^e\.g\. 192/), '192.0.2.0/24');
  await user.click(screen.getByRole('button', { name: 'Scan' }));
}

it('asks for the site before it offers to adopt what a scan of no site found', async () => {
  // The server takes no device without its site.
  answer = scanTo(() => ({ scan_id: 's9', status: 'completed', total_discovered: 1, devices: [oneHost] }));
  const user = userEvent.setup();
  render();
  await quickScan(user);
  expect(await screen.findByText('Scan started for 254 addresses', undefined, { timeout: 8000 })).toBeInTheDocument();
  await screen.findByText('Discovered devices (1)', undefined, { timeout: 8000 });
  expect(screen.getByText('Choose a site at the top of the page: an adopted device is added to it.')).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Adopt device' })).toBeDisabled();
  expect(screen.getByRole('button', { name: 'Select' })).toBeDisabled();
  try {
    act(() => useSiteStore.setState({ selectedSiteId: demoIds.hq }));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Adopt device' })).toBeEnabled());
    expect(screen.getByText('Adopted devices are added to HQ Campus')).toBeInTheDocument();
  } finally {
    act(() => useSiteStore.setState({ selectedSiteId: null }));
  }
}, 30_000);

it('says that a scan failed, and why', async () => {
  answer = scanTo(() => ({ scan_id: 's9', status: 'failed', total_discovered: 0, devices: [], errors: ['no route to host'] }), 'failed');
  const user = userEvent.setup();
  render();
  await quickScan(user);
  expect(await screen.findByText('Scan failed', undefined, { timeout: 8000 })).toBeInTheDocument();
  expect(screen.getAllByText('no route to host').length).toBeGreaterThan(1);
}, 20_000);

it('asks again for the hosts of a finished scan when their read failed', async () => {
  let reads = 0;
  answer = scanTo(() => {
    reads += 1;
    return reads === 1 ? Promise.reject(new Error('boom')) : { scan_id: 's9', status: 'completed', total_discovered: 1, devices: [oneHost] };
  });
  const user = userEvent.setup();
  render();
  await quickScan(user);
  expect(await screen.findByText('Discovered devices (1)', undefined, { timeout: 12_000 })).toBeInTheDocument();
}, 20_000);

it('says that a site has no subnets to fill in', async () => {
  const spy = vi.spyOn(sitesApi, 'getAll').mockResolvedValue({ data: { items: [{ id: demoIds.hq, name: 'HQ Campus', subnets: [] }], total: 1 } } as never);
  const user = userEvent.setup();
  try {
    render();
    await user.click(await screen.findByRole('combobox', { name: 'Fill from site…' }));
    await user.click(await screen.findByRole('option', { name: 'HQ Campus' }));
    expect(await screen.findByText('HQ Campus has no subnets. Add them on the page of the site, or enter the addresses here.')).toBeInTheDocument();
  } finally {
    spy.mockRestore();
  }
}, 15_000);

it('names the controller whose discovery a button starts', async () => {
  render('/discovery/controllers');
  expect((await screen.findAllByRole('button', { name: /^Start discovery: .+/ })).length).toBeGreaterThan(1);
}, 15_000);
