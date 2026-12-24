// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Values RouterOS really sends, which these tabs left out or misread: DNS entries that are no A, AAAA, CNAME or TXT
 * (shown without a value, and opened as "A" for editing), entries for a pattern, the byte counters of an Ethernet
 * port, a DHCP server that is authoritative after a delay, and lists of more than 200 rows.
 */
import type { AxiosResponse } from 'axios';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import { MikroTikDhcpTab } from '../MikroTikDhcpTab';
import { MikroTikDnsTab } from '../MikroTikDnsTab';
import { MikroTikInterfacesTab } from '../MikroTikInterfacesTab';

const oldAdapter = api.defaults.adapter;
const oldAuth = useAuthStore.getState();
let answers: Record<string, unknown[]>;
let totals: Record<string, number>;
let asked: { path: string; params: Record<string, unknown> }[];
let staged: { payload: unknown; target_id?: string }[];

beforeEach(() => {
  answers = {};
  totals = {};
  asked = [];
  staged = [];
  useAuthStore.setState({ user: makeUser({ permissions: ['*'] }), isAuthenticated: true });
  api.defaults.adapter = async (config) => {
    const path = String(config.url).split('/c1/')[1] ?? '';
    const make = (data: unknown) => ({ config, data, status: 200, statusText: '', headers: {} }) as AxiosResponse;
    if (config.method === 'post') { staged.push(JSON.parse(String(config.data))); return make({ id: 'ch' }); }
    asked.push({ path, params: (config.params ?? {}) as Record<string, unknown> });
    const items = answers[path] ?? [];
    return make({ controller_id: 'c1', items, fetched_at: '', limit: 200, offset: 0, total: totals[path] ?? items.length });
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; useAuthStore.setState(oldAuth); });

const rowOf = async (text: string) => (await screen.findByText(text)).closest('tr') as HTMLElement;

it.each([
  [{ type: 'MX', 'mx-preference': '10', 'mx-exchange': 'mail.example.test' }, '10 mail.example.test'],
  [{ type: 'NS', ns: 'ns1.example.test' }, 'ns1.example.test'],
  [{ type: 'SRV', 'srv-target': 'sip.example.test', 'srv-port': '5061' }, 'sip.example.test:5061'],
  [{ type: 'FWD', 'forward-to': '192.0.2.53' }, '192.0.2.53'],
])('shows what a DNS entry of another type answers with: %o', async (fields, value) => {
  answers.static = [{ '.id': '*1', name: 'example.test', ttl: '1d', ...fields }];
  renderWithProviders(<MikroTikDnsTab controllerId="c1" isActive />);
  expect(await rowOf('example.test')).toHaveTextContent(value);
});

it('keeps the type and the value of such an entry in an edit', async () => {
  const user = userEvent.setup();
  answers.static = [{ '.id': '*1', name: 'example.test', type: 'MX', 'mx-preference': '10', 'mx-exchange': 'mail.example.test', ttl: '1d' }];
  renderWithProviders(<MikroTikDnsTab controllerId="c1" isActive />);
  await user.click(await screen.findByRole('button', { name: /Edit .*example\.test/ }));
  const type = await screen.findByLabelText('Type');
  expect(type).toBeDisabled();
  expect(type).toHaveValue('MX');
  expect(screen.getByText(/stays as it is: 10 mail\.example\.test/)).toBeInTheDocument();
  await user.clear(screen.getByLabelText('TTL (optional)'));
  await user.type(screen.getByLabelText('TTL (optional)'), '2h');
  await user.click(screen.getByRole('button', { name: 'Stage update' }));
  await waitFor(() => expect(staged).toHaveLength(1));
  expect(staged[0]).toMatchObject({ payload: { ttl: '2h' }, target_id: '*1' });
});

it('names an entry by its pattern, and lets its comment be changed', async () => {
  const user = userEvent.setup();
  answers.static = [{ '.id': '*2', regexp: '.*\\.lab', type: 'FWD', 'forward-to': '192.0.2.53', ttl: '1d' }];
  renderWithProviders(<MikroTikDnsTab controllerId="c1" isActive />);
  expect(await rowOf('.*\\.lab')).toHaveTextContent('Pattern (regexp)');
  await user.click(screen.getByRole('button', { name: /Edit .*\.lab/ }));
  await user.type(await screen.findByLabelText('Comment'), 'lab names');
  await user.click(screen.getByRole('button', { name: 'Stage update' }));
  await waitFor(() => expect(staged).toHaveLength(1));
  expect(staged[0]).toMatchObject({ payload: { comment: 'lab names' }, target_id: '*2' });
});

it('asks for the whole list, and says when the router has still more', async () => {
  answers.cache = [{ '.id': '*1', name: 'a.example.test', type: 'A', data: '192.0.2.1' }];
  totals.cache = 2345;
  renderWithProviders(<MikroTikDnsTab controllerId="c1" isActive />);
  expect(await screen.findByText('The list is cut at 1 rows: the router has 2,345.')).toBeInTheDocument();
  expect(asked.map((a) => a.params.limit)).toEqual([2000, 2000]);
});

it.each([['rx-bytes', 'tx-bytes'], ['driver-rx-byte', 'driver-tx-byte']])('reads the byte counters of a port (%s)', async (rx, tx) => {
  answers.ethernet = [{ '.id': '*1', name: 'ether1', running: 'true', [rx]: '123456', [tx]: '654321' }];
  renderWithProviders(<MikroTikInterfacesTab controllerId="c1" isActive />);
  const row = (await screen.findByText('123,456')).closest('tr') as HTMLElement;
  expect(within(row).getByText('654,321')).toBeInTheDocument();
});

it.each([['after-2sec-delay', 'After 2s'], ['yes', 'Yes'], ['no', 'No']])('a DHCP server with authoritative=%s reads "%s"', async (value, shown) => {
  answers.servers = [{ '.id': '*1', name: 'dhcp-lan', interface: 'bridge', disabled: 'true', authoritative: value }];
  renderWithProviders(<MikroTikDhcpTab controllerId="c1" isActive />);
  const cells = within(await rowOf('dhcp-lan')).getAllByRole('cell');
  expect(cells[4]).toHaveTextContent(shown);
});
