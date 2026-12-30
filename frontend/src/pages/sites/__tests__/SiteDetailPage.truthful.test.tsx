// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The site page keeps what the person typed and says only what is true: a cleared VPN field is sent as cleared and a
 * value the server kept is named, a failed read is not "none", a refused subnet stays in its form, and settings typed
 * on one tab survive a look at another.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import { useAuthStore } from '@/stores/authStore';
import SiteDetailPage from '../SiteDetailPage';

// A whole page with dialogs: a busy machine needs more than the usual 5 s.
vi.setConfig({ testTimeout: 20_000 });

const notify = vi.hoisted(() => ({ toast: vi.fn() }));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: notify.toast }) }));

const SITE = '11111111-2222-4333-8444-555555555555';
const oldAdapter = api.defaults.adapter;

let site: Record<string, unknown>;
let vpn: Record<string, unknown>;
let devices: { items: Record<string, unknown>[]; total: number };
/** What the server does with a write: its reply, or a refusal. */
let onWrite: (url: string, body: Record<string, unknown>) => unknown;
let writes: { url: string; body: Record<string, unknown> }[];
let failing: RegExp | null;
let byStatus: Record<string, number>;

beforeEach(() => {
  notify.toast.mockClear();
  writes = [];
  failing = null;
  byStatus = { online: 2, offline: 1 };
  site = {
    id: SITE, name: 'HQ Campus', slug: 'hq', description: '', address: '', city: 'Austin', country: '', timezone: 'UTC',
    time_format: '24h', date_format: 'YYYY-MM-DD', is_active: true, gateway_ip: '10.0.0.1', settings: {},
    subnets: [{ cidr: '10.0.0.0/24', name: 'LAN', vlan_id: null, description: '' }],
    device_count: 3, online_device_count: 2, controller_count: 1, organization_id: 'o-1',
    created_at: '2026-11-01T00:00:00Z', updated_at: '2026-11-01T00:00:00Z',
  };
  vpn = {
    id: 'v-1', site_id: SITE, vpn_type: 'tailscale', enabled: true, status: 'connected',
    tailscale_node: 'site-router', tailscale_hostname: '100.64.0.5', health_check_ip: '10.0.0.1',
    remote_subnets: ['10.0.0.0/24'], local_subnets: [],
  };
  devices = { items: [], total: 0 };
  onWrite = (_url, body) => ({ ...site, ...body });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const url = String(config.url);
    const make = (data: unknown, status = 200) => ({ config, data, status, statusText: '', headers: {} }) as AxiosResponse;
    const refuse = (status: number, detail: string) =>
      Object.assign(new Error(detail), { isAxiosError: true, config, response: make({ detail }, status) });
    if (failing?.test(url)) throw refuse(500, 'The server failed');
    if (config.method !== 'get') {
      if (/preflight/.test(url)) return demoAxiosAdapter(config);
      const body = JSON.parse(String(config.data ?? '{}')) as Record<string, unknown>;
      writes.push({ url, body });
      const reply = onWrite(url, body);
      if (reply instanceof Error) throw refuse(422, reply.message);
      return make(reply);
    }
    if (url === `/sites/${SITE}`) return make(site);
    if (/\/vpn\/sites\/[^/]+\/config$/.test(url)) return make(vpn);
    if (/^\/agents\/site\//.test(url)) return make([]);
    if (/^\/devices\/?$/.test(url)) return make(devices);
    if (url === '/devices/stats/summary') return make({ total_devices: 3, online_devices: 2, offline_devices: 1, by_type: {}, by_status: byStatus });
    return demoAxiosAdapter(config);
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

const open = (tab = '') => renderWithProviders(<SiteDetailPage />, {
  initialPath: `/sites/${SITE}${tab && `/${tab}`}`, routePath: '/sites/:siteId/:tab?',
});
const lastToast = () => notify.toast.mock.lastCall?.[0] as { title: string; description?: string; variant?: string };

describe('clearing a VPN field', () => {
  const clearHealthCheck = async () => {
    const user = userEvent.setup();
    open('vpn');
    await user.click((await screen.findAllByRole('button', { name: 'Edit' })).slice(-1)[0]);
    await user.clear(await screen.findByRole('textbox', { name: 'Health check IP' }));
    await user.click(screen.getByRole('button', { name: 'Save VPN config' }));
    await waitFor(() => expect(notify.toast).toHaveBeenCalled());
  };

  it('sends it as cleared, and only the plain fields', async () => {
    onWrite = (_url, body) => ({ ...vpn, ...body });
    await clearHealthCheck();
    expect(writes).toHaveLength(1);
    expect(writes[0].body).toMatchObject({ health_check_ip: null, vpn_type: 'tailscale', enabled: true, tailscale_node: 'site-router' });
    expect(lastToast()).toMatchObject({ title: 'VPN configuration saved' });
  });

  it('names the field when the server kept its old value', async () => {
    onWrite = () => vpn;
    await clearHealthCheck();
    expect(lastToast()).toMatchObject({ variant: 'destructive' });
    expect(lastToast().title).not.toMatch(/VPN configuration saved/);
    expect(lastToast().description).toMatch(/Health check IP/);
  });
});

describe('a failed read is not "none"', () => {
  it('on the Devices tab', async () => {
    failing = /^\/devices\/?$/;
    open('devices');
    expect(await screen.findByRole('button', { name: 'Try again' })).toBeInTheDocument();
  });

  it('on the Agent tab', async () => {
    failing = /^\/agents\/site\//;
    open('agent');
    expect((await screen.findAllByText('The server failed')).length).toBeGreaterThan(0);
    expect(screen.queryByText('No agents deployed')).not.toBeInTheDocument();
    expect(screen.getByText('Site agents')).toHaveTextContent(/^Site agents$/);
  });

  it('on the agent card of the overview', async () => {
    failing = /^\/agents\/site\//;
    open();
    await screen.findByText('Agent status');
    await waitFor(() => expect(screen.getAllByRole('alert').length).toBeGreaterThan(0));
    expect(screen.queryByText('No agents deployed')).not.toBeInTheDocument();
  });
});

describe('the network tab', () => {
  it('keeps the subnet form open when the server refuses it', async () => {
    const user = userEvent.setup();
    onWrite = () => new Error('Overlaps with LAN');
    open('network');
    await user.click(await screen.findByRole('button', { name: 'Add subnet' }));
    const dialog = await screen.findByRole('dialog');
    await user.type(within(dialog).getByPlaceholderText('192.168.1.0/24'), '10.0.0.0/25');
    await user.click(within(dialog).getByRole('button', { name: 'Add subnet' }));
    expect(await within(dialog).findByText('Overlaps with LAN')).toBeInTheDocument();
    expect(within(dialog).getByPlaceholderText('192.168.1.0/24')).toHaveValue('10.0.0.0/25');
  });

  it('keeps the typed gateway when the server refuses it', async () => {
    const user = userEvent.setup();
    onWrite = () => new Error('Not reachable');
    open('network');
    await user.click((await screen.findAllByRole('button', { name: 'Edit' })).slice(-1)[0]);
    const input = await screen.findByRole('textbox', { name: 'Gateway IP' });
    await user.clear(input);
    await user.type(input, '10.0.0.254');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(notify.toast).toHaveBeenCalled());
    expect(screen.getByRole('textbox', { name: 'Gateway IP' })).toHaveValue('10.0.0.254');
  });
});

describe('the settings form', () => {
  it('keeps what was typed while another tab is open, and does not undo a gateway saved there', async () => {
    const user = userEvent.setup();
    onWrite = (_url, body) => { site = { ...site, ...body }; return site; };
    open('settings');
    await user.click((await screen.findAllByRole('button', { name: 'Edit' })).slice(-1)[0]);
    const name = screen.getByRole('textbox', { name: 'Name' });
    await user.clear(name);
    await user.type(name, 'North Campus');

    await user.click(screen.getByRole('tab', { name: /Network/ }));
    await user.click((await screen.findAllByRole('button', { name: 'Edit' })).slice(-1)[0]);
    const gateway = await screen.findByRole('textbox', { name: 'Gateway IP' });
    await user.clear(gateway);
    await user.type(gateway, '10.0.0.254');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('10.0.0.254')).toBeInTheDocument();

    await user.click(screen.getByRole('tab', { name: /Settings/ }));
    expect(await screen.findByRole('textbox', { name: 'Name' })).toHaveValue('North Campus');
    await user.click(screen.getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(writes).toHaveLength(2));
    expect(writes[1].body).toMatchObject({ name: 'North Campus', gateway_ip: '10.0.0.254' });
  });

  it('offers the formats the server accepts instead of free text', async () => {
    open('settings');
    expect(await screen.findByRole('combobox', { name: 'Time format' })).toBeInTheDocument();
    expect(screen.getByRole('combobox', { name: 'Date format' })).toHaveTextContent('YYYY-MM-DD');
  });
});

describe('devices that only a scan found', () => {
  const count = (label: string) => screen.getAllByText(label).map((el) => el.parentElement?.textContent);

  it('are counted as unknown, not as not online, and do not lower the health', async () => {
    Object.assign(site, { device_count: 5, online_device_count: 2 });
    byStatus = { online: 2, offline: 1, unknown: 2 };
    open();
    expect(await screen.findByText(/1 device not online · 2 devices unknown/)).toBeInTheDocument();
    expect(count('Unknown')).toContain('2Unknown');
    expect(count('Not online')).toContain('1Not online');
    expect(screen.getAllByText(/^67\s?%$/).length).toBeGreaterThan(0);
  });

  it('have no colour of a warning in the list', async () => {
    devices = { items: [{ id: 'd-1', name: 'found', device_type: 'switch', status: 'unknown', site_id: SITE }], total: 1 };
    open('devices');
    const link = await screen.findByRole('link', { name: /found/ });
    expect(link.querySelector('.rounded-full')).toHaveClass('bg-muted-foreground');
  });

  it('give no health when no other device is there', async () => {
    Object.assign(site, { device_count: 2, online_device_count: 0 });
    byStatus = { unknown: 2 };
    open();
    expect(await screen.findByText('2 devices unknown')).toBeInTheDocument();
    expect(screen.queryByText(/^0\s?%$/)).not.toBeInTheDocument();
  });
});

describe('the devices table', () => {
  it('says that it lists only a part, and "Never" for a device that was never seen', async () => {
    devices = {
      items: [{ id: 'd-1', name: 'Core', device_type: 'switch', status: 'offline', ip_address: null, model: null, last_seen: null, updated_at: new Date().toISOString() }],
      total: 240,
    };
    open('devices');
    expect(await screen.findByText('Core')).toBeInTheDocument();
    expect(screen.getByRole('note')).toHaveTextContent('240');
    expect(screen.getByText('Never')).toBeInTheDocument();
  });
});

it('lets a site admin change the site and not delete it (E661)', async () => {
  const before = useAuthStore.getState().user;
  const user = userEvent.setup();
  const as = (permissions: string[]) => useAuthStore.setState({ user: makeUser({ role: 'site_admin', is_org_admin: false, permissions }) });
  const deleteOffered = async () => {
    const page = renderWithProviders(<SiteDetailPage />, { initialPath: `/sites/${SITE}/settings`, routePath: '/sites/:siteId/:tab' });
    await screen.findByRole('textbox', { name: 'Name' });
    for (const button of screen.getAllByRole('button', { name: 'Edit' })) expect(button).toBeEnabled();
    await user.click(screen.getByRole('button', { name: 'More actions' }));
    const offered = !(await screen.findByRole('menuitem', { name: 'Delete site' })).hasAttribute('data-disabled');
    page.unmount();
    return offered;
  };
  try {
    as(['site:read', 'site:update']);
    expect(await deleteOffered()).toBe(false);
    as(['site:*']);
    expect(await deleteOffered()).toBe(true);
  } finally {
    act(() => useAuthStore.setState({ user: before }));
  }
});

it('says why an account that may change the VPN cannot change the site', async () => {
  const before = useAuthStore.getState().user;
  useAuthStore.setState({ user: {
    ...makeUser({ role: 'site_admin', is_org_admin: false, permissions: ['site:read', 'site:update', 'vpn:read', 'vpn:write'] }),
    site_access: { [SITE]: 'write' },
  } });
  try {
    renderWithProviders(<SiteDetailPage />, { initialPath: `/sites/${SITE}/network`, routePath: '/sites/:siteId/:tab' });
    expect(await screen.findByRole('button', { name: 'Add subnet' })).toBeDisabled();
    expect(screen.getByText('Your access does not let you change the site itself: its details, gateway and subnets.')).toBeInTheDocument();
  } finally {
    act(() => useAuthStore.setState({ user: before }));
  }
});

it('offers no change to an account that may only look', async () => {
  const before = useAuthStore.getState().user;
  useAuthStore.setState({ user: makeUser({ role: 'operator', is_org_admin: false, permissions: ['site:read', 'vpn:read', 'agent:read', 'device:read', 'controller:read'] }) });
  const at = (tab: string) => renderWithProviders(<SiteDetailPage />, { initialPath: `/sites/${SITE}/${tab}`, routePath: '/sites/:siteId/:tab' });
  try {
    let page = at('network');
    expect(await screen.findByText('Your access lets you view this page, but not change anything on it.')).toBeInTheDocument();
    for (const button of screen.getAllByRole('button', { name: 'Edit' })) expect(button).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Add subnet' })).toBeDisabled();
    expect(screen.getByRole('button', { name: /^Remove subnet/ })).toBeDisabled();
    page.unmount();
    page = at('vpn');
    expect(await screen.findByRole('button', { name: 'Test' })).toBeEnabled();
    expect(screen.getByRole('button', { name: /Import .*ovpn/i })).toBeDisabled();
    for (const button of screen.getAllByRole('button', { name: 'Edit' })) expect(button).toBeDisabled();
    page.unmount();
    page = at('settings');
    await screen.findByRole('textbox', { name: 'Name' });
    for (const button of screen.getAllByRole('button', { name: 'Edit' })) expect(button).toBeDisabled();
  } finally {
    act(() => useAuthStore.setState({ user: before }));
  }
});
