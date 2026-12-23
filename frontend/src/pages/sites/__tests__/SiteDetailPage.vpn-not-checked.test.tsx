// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Bug hunt for 27.01. The VPN check of a site can answer that it looked at nothing (`checked: false` with the reason);
 * the page called that a failed test, and the banner called a tunnel nobody can see "Direct access (no VPN)". The add
 * form offered "Auto-connect", which nothing reads. The auto-adopt setting did not say that it does nothing yet.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { demoIds } from '@/demo/fixtures';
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

beforeEach(() => {
  notify.toast.mockClear();
  preflight = null;
  created = [];
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const url = String(config.url);
    const make = (data: unknown) => ({ config, data, status: 200, statusText: '', headers: {} }) as AxiosResponse;
    if (/\/vpn\/sites\/[^/]+\/test$/.test(url)) return make({ site_id: demoIds.hq, vpn_type: 'ipsec', ...testReply });
    if (/\/vpn\/preflight\/site\//.test(url) && preflight) return make(preflight);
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
