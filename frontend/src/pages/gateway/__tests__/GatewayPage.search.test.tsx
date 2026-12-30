// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The search of the orchestration lists finds what the rows show. A run names its VLAN and site, and an imported row
 * its gateway, by an id in the reply, and a label is the reader's word for the server's code: typing what is on screen
 * said that nothing matches.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import i18n from 'i18next';
import { I18nextProvider } from 'react-i18next';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import es from '../../../../public/locales/es/gateway.json';
import GatewayPage from '../GatewayPage';

const oldAdapter = api.defaults.adapter;
const page = (items: unknown[]) => ({ items, total: items.length, limit: 500, offset: 0 });
const vlan = (id: string, tag: number, name: string) => ({
  id, organization_id: 'o', site_id: 's1', vlan_id: tag, name, description: null, subnet: `10.0.${tag}.0/24`, gateway_ip: `10.0.${tag}.1`,
  dhcp_enabled: false, purpose: 'general', management_state: 'managed',
});
const run = (id: string, site_id: string, resource_id: string, status = 'completed') => ({
  id, organization_id: 'o', site_id, resource_type: 'vlan', resource_id, action: 'create', status, error_message: null,
  started_at: '2026-12-20T10:00:00Z', completed_at: '2026-12-20T10:01:00Z', plan: {},
});
const nat = (id: string, name: string, nat_type: string, device_id: string) => ({
  id, external_id: id, name, nat_type, is_enabled: true, device_id, last_synced_at: null,
});
const rule = (id: string, action: string) => ({
  id, external_id: id, name: id, action, direction: 'in', protocol: 'any', rule_index: 1, is_enabled: true, device_id: 'gw-1',
  hit_count: 0, last_synced_at: null,
});
const event = (id: string, drift_type: string, resolution = 'pending') => ({
  id, organization_id: 'o', site_id: 's1', drift_type, severity: 'info', resource_type: 'vlan', message: `message ${id}`,
  resolution, created_at: '2026-12-20T10:00:00Z',
});
const REPLIES: Array<[RegExp, unknown]> = [
  [/^\/sites\/?$/, { items: [{ id: 's1', name: 'North depot' }, { id: 's2', name: 'South depot' }], total: 2 }],
  [/^\/firewall\/vlans$/, page([vlan('v1', 30, 'Voice'), vlan('v2', 40, 'Cameras')])],
  [/^\/firewall\/distribution\/?$/, page([run('r1', 's1', 'v1'), run('r2', 's2', 'v2', 'rolled_back')])],
  [/^\/firewall\/gateways$/, page([{ id: 'gw-1', name: 'North router' }, { id: 'gw-2', name: 'South router' }])],
  [/nat-rules$/, page([nat('n1', 'web', 'dnat', 'gw-1'), nat('n2', 'outbound', 'snat', 'gw-2')])],
  [/^\/firewall\/drift\/events$/, page([event('d1', 'resource_missing'), event('d2', 'resource_added', 'auto_fixed')])],
  [/firewall-rules$/, page([rule('a', 'pass'), rule('b', 'block')])],
];

const demoReplies = [...REPLIES];

beforeEach(() => {
  REPLIES.splice(0, REPLIES.length, ...demoReplies);
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const hit = config.method === 'get' && REPLIES.find(([path]) => path.test(String(config.url).split('?')[0]));
    return hit
      ? { config, status: 200, statusText: 'OK', headers: {}, data: hit[1] } as AxiosResponse
      : (await demoAxiosAdapter(config)) as AxiosResponse;
  };
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
});

it.each([
  ['distribution', 'voice', '30 Voice', '40 Cameras'],
  ['distribution', 'south dep', 'South depot', 'North depot'],
  ['nat', 'north router', 'North router', 'South router'],
  ['nat', 'destination', 'Destination NAT', 'Source NAT'],
  ['drift', 'resource missing', 'Resource missing', 'Resource added'],
  ['distribution', 'rolled back', 'Rolled back', '30 Voice'],
  ['drift', 'later check', 'Cleared by a later check', 'Resource missing'],
])('%s: "%s" leaves the row that shows it', async (tab, typed, stays, goes) => {
  const user = userEvent.setup();
  renderWithProviders(<GatewayPage />, { initialPath: `/firewall/orchestration/${tab}`, routePath: '/firewall/orchestration/*' });
  const table = await screen.findByRole('table');
  expect(await within(table).findByText(stays)).toBeInTheDocument();
  expect(await within(table).findByText(goes)).toBeInTheDocument();
  await user.type(screen.getByRole('textbox'), typed);
  await waitFor(() => expect(screen.queryByText(goes)).not.toBeInTheDocument());
  expect(screen.getByText(stays)).toBeInTheDocument();
});

it('names what a drift event is about in the language on screen', async () => {
  // drift_service.py: vlan, dhcp_scope, dns_record and dhcp (a suppression).
  const kinds = [['vlan', 'VLAN'], ['dhcp_scope', 'Ámbito DHCP'], ['dns_record', 'Registro DNS'], ['dhcp', 'DHCP']];
  REPLIES.unshift([/^\/firewall\/drift\/events$/, page(kinds.map(([kind], i) => ({ ...event(`k${i}`, 'resource_missing'), resource_type: kind })))]);
  i18n.addResourceBundle('es', 'gateway', es);
  await i18n.changeLanguage('es');
  try {
    renderWithProviders(<I18nextProvider i18n={i18n}><GatewayPage /></I18nextProvider>, { initialPath: '/firewall/orchestration/drift', routePath: '/firewall/orchestration/*' });
    for (const [i, [, name]] of kinds.entries()) {
      const row = (await screen.findByText(`message k${i}`)).closest('tr')!;
      expect(within(row).getByText(name)).toBeInTheDocument();
    }
  } finally {
    await i18n.changeLanguage('en');
  }
});

it('reads the labels of the language on screen', async () => {
  const user = userEvent.setup();
  i18n.addResourceBundle('es', 'gateway', es);
  await i18n.changeLanguage('es');
  try {
    renderWithProviders(<I18nextProvider i18n={i18n}><GatewayPage /></I18nextProvider>, { initialPath: '/firewall/orchestration/firewall-rules', routePath: '/firewall/orchestration/*' });
    expect(await screen.findByText('Permitir')).toBeInTheDocument();
    await user.type(screen.getByRole('textbox'), 'bloquear');
    await waitFor(() => expect(screen.queryByText('Permitir')).not.toBeInTheDocument());
    expect(screen.getByText('Bloquear')).toBeInTheDocument();
  } finally {
    await i18n.changeLanguage('en');
  }
});
