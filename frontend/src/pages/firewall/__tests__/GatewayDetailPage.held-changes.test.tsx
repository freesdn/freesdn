// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * An OPNsense can hold saved changes that cut FreeSDN off. A change that makes it reload its firewall rules would start
 * them, so the server asks first (409 "confirmation_required") and takes the answer as confirm_cut_off. For a route, a
 * WireGuard peer, a DHCP reservation, a service and the IPsec apply the page showed the question and then sent the same
 * request without the answer: the operator said "Continue" and was refused again.
 *
 * The delete questions name the row in the vendor's own fields: OPNsense's were asked as "undefined → undefined".
 */
import { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent, { type UserEvent } from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoIds } from '@/demo/fixtures';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import GatewayDetailPage from '../GatewayDetailPage';

const QUESTION = 'Nothing was sent: saved changes on this firewall cut FreeSDN off. Remove them, or confirm that this change may start them.';
const oldAdapter = api.defaults.adapter;
const sent: string[] = [];
/** As the OPNsense adapter answers them (NormalizedDHCPStaticMapping, NormalizedDNSOverride). */
const ROWS: Record<string, unknown> = {
  'dhcp/static-mappings': { static_mappings: [{ uuid: 'map-1', mac_address: '02:00:00:00:10:44', ip_address: '10.10.10.44', hostname: 'printer', description: '', interface: '', raw: {} }], count: 1 },
  'dns/overrides': { overrides: [{ uuid: 'dns-1', hostname: 'nas', domain: 'example.test', server: '10.10.10.9', enabled: true, raw: {} }], count: 1 },
};

beforeEach(() => {
  sent.length = 0;
  useAuthStore.setState({ user: makeUser({ is_superuser: true }), isAuthenticated: true });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const rows = ROWS[String(config.url).replace(/^.*\/gateways\/[^/]+\//, '')];
    if ((config.method ?? 'get') === 'get') return rows ? ({ config, data: rows, status: 200, statusText: '', headers: {} } as AxiosResponse) : demoAxiosAdapter(config);
    const agreed = config.params?.confirm_cut_off === true;
    sent.push(`${config.method} ${String(config.url).replace(/^.*\/gateways\/[^/]+\//, '').replace(/[^/]*\d[^/]*$/, '<id>')}${agreed ? ' agreed' : ''}`);
    const answer = (status: number, data: unknown) => ({ config, data, status, statusText: '', headers: {} }) as AxiosResponse;
    if (agreed) return answer(200, { success: true, message: 'Done' });
    throw new AxiosError('409', 'ERR_BAD_REQUEST', config, null, answer(409, { error: { code: 409, type: 'confirmation_required', message: QUESTION } }));
  };
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
});

const deleteFirst = (region: RegExp) => async (user: UserEvent) => {
  const row = (await screen.findAllByRole('row')).find((r) => region.test(r.textContent ?? '') && within(r).queryByRole('button', { name: /^Delete / }));
  await user.click(within(row!).getByRole('button', { name: /^Delete / }));
  await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Delete' }));
};

it.each([
  ['dhcp', /10\.10\.10\.44/, '02:00:00:00:10:44 → 10.10.10.44'],
  ['dns', /nas/, 'nas.example.test'],
])('%s: the delete question names the row', async (tab, row, name) => {
  const user = userEvent.setup();
  renderWithProviders(<GatewayDetailPage />, { initialPath: `/firewall/gateways/${demoIds.opnsense}/${tab}`, routePath: '/firewall/gateways/:id/:tab' });
  const line = (await screen.findAllByRole('row')).find((r) => row.test(r.textContent ?? '') && within(r).queryByRole('button', { name: /^Delete / }));
  await user.click(within(line!).getByRole('button', { name: /^Delete / }));
  const dialog = await screen.findByRole('dialog');
  expect(dialog).toHaveTextContent(name);
  expect(dialog).not.toHaveTextContent('undefined');
}, 30_000);

const CASES: [string, string, RegExp, (user: UserEvent) => Promise<void>][] = [
  ['a static route', 'routing', /^delete routes\/static\//, deleteFirst(/\/\d+/)],
  ['a DHCP reservation', 'dhcp', /^delete dhcp\/static-mappings\//, deleteFirst(/02:00/)],
  ['a service', 'services', /^post services\/.*control/, async (user) => {
    await user.click((await screen.findAllByRole('button', { name: /^Restart/ }))[0]);
    await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: /Restart/ }));
  }],
  ['the IPsec apply', 'vpn', /^post ipsec\/apply/, async (user) => {
    await user.click(await screen.findByRole('button', { name: /Apply changes/ }));
  }],
];

it.each(CASES)('%s: the answer to the question is sent with the change', async (_name, tab, request, start) => {
  const user = userEvent.setup();
  renderWithProviders(<GatewayDetailPage />, { initialPath: `/firewall/gateways/${demoIds.opnsense}/${tab}`, routePath: '/firewall/gateways/:id/:tab' });
  await start(user);
  const question = await screen.findByText(/saved changes on this firewall cut FreeSDN off/);
  expect(sent).toEqual([expect.stringMatching(request)]);
  expect(sent[0]).not.toMatch(/agreed/);
  await user.click(within(question.closest('[role="alertdialog"]') as HTMLElement).getByRole('button', { name: 'Continue' }));
  await waitFor(() => expect(sent).toHaveLength(2));
  expect(sent[1]).toBe(`${sent[0]} agreed`);
  await waitFor(() => expect(screen.queryByText(/saved changes on this firewall cut FreeSDN off/)).toBeNull());
}, 30_000);
