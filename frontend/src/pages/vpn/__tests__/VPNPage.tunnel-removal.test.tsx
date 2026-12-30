// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Removing a tunnel a gateway does not let go: the server keeps the tunnel and answers 200 with success: false. The
 * page said "Tunnel removed" all the same. And a MikroTik that FreeSDN reaches through the tunnel is asked about.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import VPNPage from '../VPNPage';

const KEPT = 'The tunnel was not removed from every gateway, so FreeSDN kept it: edge-b did not answer. To remove only '
  + "FreeSDN's record, delete again with local_only=true.";
const ASKS = 'This could cut FreeSDN off from the router edge-a: it comes in by wg-hq. Nothing was changed; send it '
  + 'again with confirmed=true to proceed';

const oldAdapter = api.defaults.adapter;
let sent: Array<{ method: string; params: unknown }>;
let answer: (params: Record<string, unknown>) => { status: number; data: unknown };

beforeEach(() => {
  sent = [];
  useSiteStore.setState({ selectedSiteId: null });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const url = String(config.url);
    const method = String(config.method).toLowerCase();
    const write = (method === 'delete' && /^\/vpn\/tunnels\/[^/]+$/.test(url)) || (method === 'post' && /\/action$/.test(url));
    if (!write) return demoAxiosAdapter(config);
    sent.push({ method, params: config.params });
    const { status, data } = answer((config.params ?? {}) as Record<string, unknown>);
    const response = { config, data, status, statusText: '', headers: {} } as AxiosResponse;
    if (status >= 400) throw Object.assign(new Error('refused'), { isAxiosError: true, config, response });
    return response;
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

const page = () => renderWithProviders(<VPNPage />, { initialPath: '/vpn/tunnels', routePath: '/vpn/:tab' });

async function remove(user: ReturnType<typeof userEvent.setup>) {
  await user.click((await screen.findAllByRole('button', { name: /tear ?down|remove tunnel|delete tunnel/i }, { timeout: 10_000 }))[0]);
  const dialog = await screen.findByRole('alertdialog');
  expect(dialog).toHaveTextContent('If a gateway does not remove it, FreeSDN keeps the tunnel and says why.');
  await user.click(within(dialog).getByRole('button', { name: 'Tear down tunnel' }));
}

it('says why a tunnel was kept, and can remove the record alone', async () => {
  answer = (params) => (params.local_only ? { status: 204, data: '' } : { status: 200, data: { success: false, record_kept: true, reason: KEPT } });
  const user = userEvent.setup();
  page();
  await remove(user);
  const dialog = await screen.findByRole('alertdialog', { name: /Not deleted/ });
  expect(dialog).toHaveTextContent('FreeSDN kept it: edge-b did not answer. You can remove only');
  expect(dialog).not.toHaveTextContent('local_only');
  expect(screen.queryByText('Tunnel removed')).toBeNull();
  await user.click(within(dialog).getByRole('button', { name: 'Remove only the record' }));
  await waitFor(() => expect(sent).toEqual([{ method: 'delete', params: undefined }, { method: 'delete', params: { local_only: true } }]));
  expect(await screen.findByText("Only FreeSDN's record was removed")).toBeInTheDocument();
}, 30_000);

it('asks before a removal that may cut FreeSDN off, and says removed only then', async () => {
  answer = (params) => (params.confirmed ? { status: 204, data: '' } : { status: 409, data: { detail: { type: 'confirmation_required', message: ASKS } } });
  const user = userEvent.setup();
  page();
  await remove(user);
  const dialog = await screen.findByRole('alertdialog', { name: /Continue anyway/ });
  expect(dialog).toHaveTextContent('This could cut FreeSDN off from the router edge-a: it comes in by wg-hq.');
  expect(screen.queryByText('Tunnel removed')).toBeNull();
  await user.click(within(dialog).getByRole('button', { name: 'Continue' }));
  expect(await screen.findByText('Tunnel removed')).toBeInTheDocument();
  expect(sent.map((s) => s.params)).toEqual([undefined, { confirmed: true }]);
}, 30_000);

// "Enable" pushes a tunnel that is not on its gateways. A push that worked can leave something to do by hand; the page
// showed that as a plain success for five seconds.
it.each([
  ['Tunnel pushed to its gateways and enabled. Side A: its peer was made new, so a preshared key set on it by hand has to be entered again', 'alert'],
  ['Tunnel pushed to its gateways and enabled', 'status'],
])('an answer "%s" is shown as %s', async (message, role) => {
  answer = () => ({ status: 200, data: { success: true, message, tunnel_id: 't', new_status: 'active', error_message: null } });
  const list = api.defaults.adapter as (c: InternalAxiosRequestConfig) => Promise<AxiosResponse>;
  api.defaults.adapter = async (config) => {
    const res = await list(config);
    if (!/^\/vpn\/tunnels\/?$/.test(String(config.url))) return res;
    return { ...res, data: { ...res.data, tunnels: res.data.tunnels.map((row: object) => ({ ...row, status: 'disabled' })) } };
  };
  const user = userEvent.setup();
  page();
  await user.click((await screen.findAllByRole('button', { name: /^Enable: / }, { timeout: 10_000 }))[0]);
  expect((await screen.findByText(message)).closest('[role]')).toHaveAttribute('role', role);
}, 30_000);
