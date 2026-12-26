// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Bug hunt for 27.01. The VPN check of a site can answer that it looked at nothing (`checked: false` with the reason);
 * the page called that a failed test, and the banner called a tunnel nobody can see "Direct access (no VPN)". The add
 * form offered "Auto-connect", which nothing reads. The auto-adopt setting did not say that it does nothing yet.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { demoIds } from '@/demo/fixtures';
import { vpnApi } from '@/lib/api';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import SiteDetailPage from '../SiteDetailPage';

const notify = vi.hoisted(() => ({ toast: vi.fn() }));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: notify.toast }) }));

const REASON = 'Not checked: FreeSDN cannot see the state of this ipsec tunnel. Set a health check IP to have it pinged.';
const oldAdapter = api.defaults.adapter;
let testReply: Record<string, unknown>;
let preflight: Record<string, unknown> | null;
let created: Record<string, unknown>[];
let stored: Record<string, unknown> | undefined;

beforeEach(() => {
  notify.toast.mockClear();
  preflight = null;
  created = [];
  stored = undefined;
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const url = String(config.url);
    const make = (data: unknown) => ({ config, data, status: 200, statusText: '', headers: {} }) as AxiosResponse;
    if (/\/vpn\/sites\/[^/]+\/test$/.test(url)) return make({ site_id: demoIds.hq, vpn_type: 'ipsec', ...testReply });
    if (/\/vpn\/preflight\/site\//.test(url) && preflight) return make(preflight);
    if (/\/vpn\/sites\/[^/]+\/config$/.test(url) && stored) return make(stored);
    if (/\/vpn\/sites\/[^/]+\/configs$/.test(url) && config.method === 'get' && stored) return make({ configs: stored.configs, total: (stored.configs as unknown[]).length });
    if (/\/vpn\/sites\/[^/]+\/reachability$/.test(url)) return make({ devices: [{ device_id: 'd1', device_name: 'Old printer', device_type: 'other', ip: null, reachable: false, latency_ms: null, error: 'No management IP' }] });
    if (/\/vpn\/sites\/[^/]+\/configs$/.test(url) && config.method === 'post') {
      created.push(JSON.parse(String(config.data)));
      return make({});
    }
    return demoAxiosAdapter(config);
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

const open = (tab: string) => renderWithProviders(<SiteDetailPage />, {
  initialPath: `/sites/${demoIds.hq}/${tab}`, routePath: '/sites/:siteId/:tab?',
});
const test = async () => {
  const user = userEvent.setup();
  open('vpn');
  await user.click(await screen.findByRole('button', { name: 'Test' }));
  await waitFor(() => expect(notify.toast).toHaveBeenCalled());
  return notify.toast.mock.lastCall?.[0] as { title: string; description?: string; variant?: string };
};

it('says that the tunnel was not checked, and why, instead of a failed test', async () => {
  testReply = { checked: false, vpn_connected: false, latency_ms: null, error: REASON };
  expect(await test()).toEqual({ title: 'VPN not checked', description: REASON });
});

it.each([
  ['the coming reply', { checked: true, vpn_connected: false, latency_ms: null, error: null }],
  ["today's reply, which does not say", { vpn_connected: false, latency_ms: null }],
])('a check that found the tunnel down is still a failed test: %s', async (_name, reply) => {
  testReply = reply;
  expect(await test()).toMatchObject({ title: 'VPN test failed', variant: 'destructive' });
});

it('gives no latency when none was measured', async () => {
  testReply = { checked: true, vpn_connected: true, latency_ms: null, error: null };
  expect(await test()).toEqual({ title: 'VPN test passed', description: undefined });
});

it('the banner says why a tunnel was not checked, not that there is no VPN', async () => {
  preflight = { reachable: true, vpn_type: 'ipsec', latency_ms: null, vpn_status: 'disconnected', error: REASON, skipped: true };
  open('vpn');
  expect(await screen.findByText(REASON)).toBeInTheDocument();
  expect(screen.queryByText('Direct access (no VPN)')).toBeNull();
});

it('a site without a VPN still reads as direct access', async () => {
  preflight = { reachable: true, vpn_type: null, latency_ms: null, vpn_status: null, error: null, skipped: true };
  open('vpn');
  expect(await screen.findByText('Direct access (no VPN)')).toBeInTheDocument();
  expect(screen.queryByText('VPN not checked')).toBeNull();
});

it('does not offer Auto-connect, and does not let an older server switch it on', async () => {
  const user = userEvent.setup();
  open('vpn');
  await user.click((await screen.findAllByRole('button', { name: /^Add VPN/ }))[0]);
  expect(await screen.findByRole('checkbox', { name: 'Enabled' })).toBeInTheDocument();
  expect(screen.queryByRole('checkbox', { name: 'Auto-connect' })).toBeNull();
  await user.click(screen.getByRole('button', { name: 'Create config' }));
  await waitFor(() => expect(created).toEqual([{ vpn_type: 'tailscale', enabled: true, auto_connect: false }]));
});

it('says that auto-adopt does nothing yet', async () => {
  open('settings');
  expect(await screen.findByText(/No scanner reports a confidence yet/)).toBeInTheDocument();
});

const savedByHand = {
  id: 'v-1', site_id: demoIds.hq, vpn_type: 'wireguard', enabled: true, is_primary: true, priority: 0, vpn_endpoint: 'vpn.example.test',
  status: 'not_configured', last_health_check: null, remote_subnets: [], local_subnets: [],
};

it('a VPN saved by hand is configured, though nobody has tested it yet', async () => {
  stored = { ...savedByHand, configs: [] };
  const { container } = open('vpn');
  expect(await screen.findByRole('button', { name: 'Test' })).toBeInTheDocument();
  expect(screen.getByText('Not checked yet')).toBeInTheDocument();
  expect(screen.queryByText('No VPN configured')).not.toBeInTheDocument();
  // `total && ...` printed the number itself.
  expect(Array.from(container.querySelectorAll('*')).some((e) => Array.from(e.childNodes).some((n) => n.nodeType === 3 && n.textContent === '0'))).toBe(false);
});

it('says when the state of a VPN in the list was looked at', async () => {
  stored = { ...savedByHand, configs: [{ ...savedByHand, status: 'connected', last_health_check: new Date(Date.now() - 3_600_000).toISOString() }] };
  open('vpn');
  expect(await screen.findByText(/vpn\.example\.test · Last check: 1h ago/)).toBeInTheDocument();
});

it('does not call a device without an address unreachable', async () => {
  const user = userEvent.setup();
  open('vpn');
  await user.click(await screen.findByRole('button', { name: /Device reachability/ }));
  await user.click(await screen.findByRole('button', { name: 'Check reachability' }));
  const row = (await screen.findByText('Old printer')).closest('tr') as HTMLElement;
  expect(row).toHaveTextContent('Not tested: no IP address');
  expect(within(row).queryByRole('button', { name: 'Unreachable' })).not.toBeInTheDocument();
});

it('tests any configuration of the site, and reads the list again', async () => {
  // Only the primary one could be tested: any other kept its first state.
  const user = userEvent.setup();
  testReply = { checked: true, vpn_connected: true, latency_ms: 4, error: null };
  const config = { site_id: demoIds.hq, enabled: true, status: 'not_configured', vpn_source: 'manual' };
  stored = {
    ...config, id: 'cfg-1', vpn_type: 'tailscale', is_primary: true,
    configs: [{ ...config, id: 'cfg-1', vpn_type: 'tailscale', is_primary: true }, { ...config, id: 'cfg-2', vpn_type: 'ipsec', is_primary: false }],
  };
  const get = vi.spyOn(api, 'get');
  const post = vi.spyOn(api, 'post');
  open('vpn');
  await user.click(await screen.findByRole('button', { name: 'Test IPsec' }));
  await waitFor(() => expect(notify.toast).toHaveBeenCalled());
  expect(post).toHaveBeenCalledWith(`/vpn/sites/${demoIds.hq}/test`, undefined, { params: { config_id: 'cfg-2' } });
  const reads = () => get.mock.calls.filter(([url]) => url === `/vpn/sites/${demoIds.hq}/configs`).length;
  await waitFor(() => expect(reads()).toBe(2));
  await user.click(screen.getByRole('button', { name: 'Test' }));
  await waitFor(() => expect(post).toHaveBeenLastCalledWith(`/vpn/sites/${demoIds.hq}/test`, undefined, undefined));
  vi.restoreAllMocks();
});

it('shows the saved endpoint in the list of configurations too', async () => {
  const user = userEvent.setup();
  stored = { ...savedByHand, configs: [savedByHand] };
  const save = vi.spyOn(vpnApi, 'updateSiteConfig').mockImplementation(async (_site, data) => {
    const now = { ...savedByHand, vpn_endpoint: data.vpn_endpoint };
    stored = { ...now, configs: [now] };
    return { data: now } as never;
  });
  open('vpn');
  const line = async (text: RegExp) => expect(await screen.findByText(text)).toBeInTheDocument();
  await line(/^vpn\.example\.test/);
  await user.click(screen.getAllByRole('button', { name: 'Edit' }).slice(-1)[0]);
  const endpoint = await screen.findByRole('textbox', { name: 'Endpoint' });
  await user.clear(endpoint);
  await user.type(endpoint, 'new.example.test');
  await user.click(screen.getByRole('button', { name: 'Save VPN config' }));
  await waitFor(() => expect(save).toHaveBeenCalled());
  await waitFor(() => expect(screen.queryByText(/^vpn\.example\.test/)).not.toBeInTheDocument());
  expect(screen.getAllByText(/^new\.example\.test/)).toHaveLength(2);
  save.mockRestore();
});
