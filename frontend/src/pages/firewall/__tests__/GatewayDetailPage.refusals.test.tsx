// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What the gateway refuses reaches the person in the server's own words, whole, and the list behind it is read again:
 * an OpenWrt entry that changed on the router since the list was loaded (404), a second reservation or WireGuard peer
 * that is the same (409), and an OPNsense port forward while somebody else's rules wait there to be loaded (409, without
 * a question). For the other OPNsense changes that is a question: it shows whole, and the answer goes with the change.
 */
import { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent, { type UserEvent } from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoIds, firewallDemoIds } from '@/demo/fixtures';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import GatewayDetailPage from '../GatewayDetailPage';

const oldAdapter = api.defaults.adapter;
const reads: string[] = [];
const writes: string[] = [];
let refusal: { status: number; type: string; message: string; confirm_with?: string };

const part = (config: InternalAxiosRequestConfig) => String(config.url).replace(/^.*\/gateways\/[^/]+\//, '');

beforeEach(() => {
  reads.length = 0;
  writes.length = 0;
  useAuthStore.setState({ user: makeUser({ is_superuser: true }), isAuthenticated: true });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if ((config.method ?? 'get') === 'get') {
      reads.push(part(config));
      return demoAxiosAdapter(config);
    }
    const agreed = config.params?.confirm_cut_off === true;
    writes.push(`${config.method} ${part(config).replace(/\/.*$/, '')}${agreed ? ' agreed' : ''}`);
    const answer = (status: number, data: unknown) => ({ config, data, status, statusText: '', headers: {} }) as AxiosResponse;
    if (agreed) return answer(200, { success: true, message: 'Done' });
    const { status, ...error } = refusal;
    throw new AxiosError(String(status), 'ERR_BAD_REQUEST', config, null, answer(status, { error: { code: status, ...error } }));
  };
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
});

const show = (gateway: string, tab: string) =>
  renderWithProviders(<GatewayDetailPage />, { initialPath: `/firewall/gateways/${gateway}/${tab}`, routePath: '/firewall/gateways/:id/:tab' });
const readsOf = (what: string) => reads.filter((r) => r === what).length;
const add = async (user: UserEvent, button: RegExp, fields: [string | RegExp, string][]) => {
  await user.click((await screen.findAllByRole('button', { name: button }))[0]);
  const dialog = await screen.findByRole('dialog');
  for (const [name, value] of fields) {
    const box = within(dialog).getAllByLabelText(name)[0];
    await user.clear(box);
    await user.type(box, value);
  }
  await user.click(within(dialog).getByRole('button', { name: /^(Create|Push rule)$/ }));
  return dialog;
};

it('OpenWrt: an entry that changed on the router says so, and the list is read again', async () => {
  refusal = { status: 404, type: 'not_found', message: 'This alias was changed or deleted on the router since the list was loaded; nothing was deleted. Load the list again, and delete it there if it is still in it' };
  const user = userEvent.setup();
  show(firewallDemoIds.gwOpenwrt, 'overview');
  await user.click(await screen.findByRole('tab', { name: /Aliases/ }));
  await user.click((await screen.findAllByRole('button', { name: /^Delete/ }))[0]);
  const before = readsOf('aliases');
  await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Delete' }));
  expect(await screen.findByText(refusal.message)).toBeInTheDocument();
  await waitFor(() => expect(readsOf('aliases')).toBeGreaterThan(before));
  // The gateway itself is still there: its page does not turn into "not found".
  expect(screen.getByRole('tab', { name: /Aliases/, hidden: true })).toBeInTheDocument();
}, 30_000);

const SAME = [
  ['a DHCP reservation', 'dhcp', 'dhcp/static-mappings', /^Add mapping$/, [[/MAC address/, '02:00:00:00:10:44'], [/IP address/, '10.10.10.44']],
    '02:00:00:00:10:44 already has a reservation (printer, 10.10.10.40): change that one instead. Nothing was changed'],
  ['a WireGuard peer', 'vpn', 'wireguard', /^Peer$/, [[/^Name/, 'laptop'], [/Public key/, 'MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA='], [/Allowed/, '10.99.0.9/32']],
    'wg0 already has a peer with this public key (laptop-old): WireGuard would take the two for one. Change that peer instead. Nothing was changed'],
  ['a port forward', 'nat', 'port-forwards', /^Add forward$/, [[/^External port/, '8443'], [/^Target IP/, '10.10.10.20'], [/^Target port/, '443']],
    "Saved in OPNsense and not loaded yet: alias office_servers; rule changes (/api/firewall/filter/set_rule/7d0c8f3e-51f1-4f0a-9f3b-1f1b1f0f7a10 by root from 192.0.2.10 at 2026-12-28 10:11). This change loads its firewall rules, and they start with it. FreeSDN cannot ask about that for a port forward: apply or remove them in OPNsense under Firewall first"],
] as [string, string, string, RegExp, [RegExp, string][], string][];

it.each(SAME)('%s that is refused: the whole reason is shown, nothing is asked, and what was typed stays', async (_name, tab, list, button, fields, message) => {
  refusal = { status: 409, type: 'conflict', message };
  const user = userEvent.setup();
  show(demoIds.opnsense, tab);
  const dialog = await add(user, button, fields);
  expect(await screen.findByText(message)).toBeInTheDocument();
  expect(writes).toHaveLength(1);
  expect(readsOf(list)).toBeGreaterThan(0);
  expect(screen.queryByRole('alertdialog')).toBeNull();
  expect(within(dialog).getAllByLabelText(fields[0][0])[0]).toHaveValue(fields[0][1]);
}, 30_000);

const QUESTION = 'Saved in OPNsense and not loaded yet: alias office_servers, branch_networks, cameras and 4 more; rule changes (/api/firewall/filter/set_rule/7d0c8f3e-51f1-4f0a-9f3b-1f1b1f0f7a10 by root from 192.0.2.10 at 2026-12-28 10:11, /firewall_nat.php by root from 192.0.2.10 at 2026-12-28 10:14). This change loads them too. Check them in OPNsense under Firewall. Go on only if you have another way to reach the firewall.';
const remove = async (user: UserEvent) => {
  await user.click((await screen.findAllByRole('button', { name: /^Delete/ })).find((b) => !(b as HTMLButtonElement).disabled)!);
  await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Delete' }));
};
const ASKED: [string, string, string, (user: UserEvent) => Promise<unknown>][] = [
  ['a new alias', 'aliases', 'post aliases', (user) => add(user, /^Add alias|^Alias$|^New alias/i, [[/^Name/, 'my_servers'], [/^Entry 1$/, '10.10.10.9']])],
  ['a removed alias', 'aliases', 'delete aliases', remove],
  ['a removed rule', 'rules', 'delete firewall-rules', remove],
];

it.each(ASKED)('%s: the question about what others saved shows whole, and the answer goes with it', async (_name, tab, request, start) => {
  refusal = { status: 409, type: 'confirmation_required', confirm_with: 'confirm_cut_off', message: QUESTION };
  const user = userEvent.setup();
  show(demoIds.opnsense, tab);
  await start(user);
  const question = await screen.findByText(QUESTION);
  await user.click(within(question.closest('[role="alertdialog"]') as HTMLElement).getByRole('button', { name: 'Continue' }));
  await waitFor(() => expect(writes).toEqual([request, `${request} agreed`]));
}, 30_000);
