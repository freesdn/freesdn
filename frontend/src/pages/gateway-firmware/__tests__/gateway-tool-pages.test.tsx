// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The /gateway/* tool pages say what the controller answered (UI review 27.01, group gateway):
 *
 * - The nine "Pending" tabs: a failed read is an error, not "No pending changes"; a row names its operation and its
 *   time; and the tab leads to the page where a change is applied (it has no Apply of its own).
 * - A failed read of the controller's admins is not "No admins", and a profile list counts only what it read.
 * - A firmware upgrade in progress is not drawn as a failure, and "fail" is.
 * - Times and sizes are formatted when they are times and sizes, and printed as sent when they are not.
 * - VPN protocols carry their own names.
 */
import type { ComponentType } from 'react';
import { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { act, screen, waitFor, within } from '@testing-library/react';
import i18n from 'i18next';
import { I18nextProvider } from 'react-i18next';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { demoIds } from '@/demo/identity';
import { api } from '@/lib/api/client';
import { formatDateTime } from '@/lib/formatLocale';
import { renderWithProviders } from '@/test-utils';
import esCommon from '../../../../public/locales/es/common.json';
import GatewayBulkPage from '@/pages/gateway-bulk/GatewayBulkPage';
import GatewayDiagnosticsPage from '@/pages/gateway-diagnostics/GatewayDiagnosticsPage';
import GatewayFirewallPage from '@/pages/gateway-firewall/GatewayFirewallPage';
import GatewayHotspotPage from '@/pages/gateway-hotspot/GatewayHotspotPage';
import GatewayInsightsPage from '@/pages/gateway-insights/GatewayInsightsPage';
import GatewayProfilesPage from '@/pages/gateway-profiles/GatewayProfilesPage';
import GatewayRoutingPage from '@/pages/gateway-routing/GatewayRoutingPage';
import GatewaySystemPage from '@/pages/gateway-system/GatewaySystemPage';
import GatewayVPNPage from '@/pages/gateway-vpn/GatewayVPNPage';
import GatewayFirmwarePage from '../GatewayFirmwarePage';

const CONTROLLER = '55555555-5555-4555-8555-555555555555';
const oldAdapter = api.defaults.adapter;
let answers: Array<{ path: RegExp; data?: unknown; status?: number }> = [];

const refuse = (path: RegExp) => answers.unshift({ path, status: 500 });
const reply = (path: RegExp, data: unknown) => answers.unshift({ path, data });

beforeEach(() => {
  answers = [];
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const hit = answers.find((a) => a.path.test(String(config.url)));
    if (!hit) return (await demoAxiosAdapter(config)) as AxiosResponse;
    const response = { config, status: hit.status ?? 200, statusText: '', headers: {}, data: hit.status ? { detail: 'boom' } : hit.data } as AxiosResponse;
    if (hit.status) throw new AxiosError('Request failed', 'ERR', config, null, response);
    return response;
  };
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
});

const open = (Page: ComponentType, tab: string, more = '') =>
  renderWithProviders(<Page />, { initialPath: `/gateway/x?controller=${CONTROLLER}&site=${demoIds.hq}&tab=${tab}${more}`, routePath: '/gateway/x' });

const PENDING_LIST = /\/changes(\/by-gateway\/|$)/;
const change = {
  id: 'c-1', organization_id: 'o', controller_id: CONTROLLER, gateway_id: null, site_id: demoIds.hq,
  feature: 'bulk.device.reboot', operation: 'create', target_id: 'sw-1', payload: {}, status: 'pending', notes: null,
  failure_reason: null, created_by: null, created_at: '2026-12-20T10:30:00Z', applied_at: null,
};

describe.each([
  ['bulk', GatewayBulkPage],
  ['firewall', GatewayFirewallPage],
  ['firmware', GatewayFirmwarePage],
  ['hotspot', GatewayHotspotPage],
  ['profiles', GatewayProfilesPage],
  ['routing', GatewayRoutingPage],
  ['system', GatewaySystemPage],
  ['VPN', GatewayVPNPage],
] as Array<[string, ComponentType]>)('the Pending tab of %s', (_name, Page) => {
  it('says a failed read failed', async () => {
    refuse(PENDING_LIST);
    open(Page, 'pending', '&device=AA-BB-CC-DD-EE-FF');
    expect(await screen.findByRole('alert')).toBeInTheDocument();
    expect(screen.queryByText(/^No pending/)).not.toBeInTheDocument();
  });

  it('names the operation and the time, and leads to where it is applied', async () => {
    reply(PENDING_LIST, [change]);
    open(Page, 'pending', '&device=AA-BB-CC-DD-EE-FF');
    const row = (await screen.findByText('bulk.device.reboot')).closest('tr')!;
    expect(within(row).getByText(/^run$/i)).toBeInTheDocument();
    expect(within(row).getByText(formatDateTime(new Date(change.created_at)))).toBeInTheDocument();
    expect(within(row).getByText('Pending')).toBeInTheDocument();
    const link = screen.getByRole('link', { name: /Open pending changes/i });
    expect(link.getAttribute('href')).toContain(`/gateway/pending?controller=${CONTROLLER}`);
  });
});

describe('failed reads', () => {
  it('system: the admins could not be read', async () => {
    refuse(/\/admins$/);
    open(GatewaySystemPage, 'admins');
    expect(await screen.findByRole('alert')).toBeInTheDocument();
    expect(screen.queryByText('No admins')).not.toBeInTheDocument();
  });

  it('profiles: no count when the list could not be read', async () => {
    refuse(/\/gateway-profiles\/(?!.*changes)/);
    open(GatewayProfilesPage, 'radius');
    expect(await screen.findByRole('alert')).toBeInTheDocument();
    expect(screen.queryByText(/0 items/)).not.toBeInTheDocument();
  });
});

describe('firmware history', () => {
  it('is red for a failure only, and shows a time it knows and one it does not', async () => {
    reply(/\/history/, {
      items: [
        { deviceMac: 'AA-01', fromVersion: '1', toVersion: '2', status: 'in-progress', startedAt: 1766200000000 },
        { deviceMac: 'AA-02', fromVersion: '1', toVersion: '2', status: 'fail', completedAt: 'last Tuesday' },
      ],
    });
    open(GatewayFirmwarePage, 'history');
    expect((await screen.findByText('In progress')).className).not.toMatch(/destructive/);
    expect(screen.getByText('Failed').className).toMatch(/destructive/);
    expect(screen.getByText(formatDateTime(1766200000000))).toBeInTheDocument();
    expect(screen.getByText('last Tuesday')).toBeInTheDocument();
  });

  // "in-progress" and "fail" are the controller's own words; the pages know them as in_progress and failed, and
  // printed the English ones in every language.
  it('says a running and a failed upgrade in the language of the page', async () => {
    reply(/\/history/, { items: [{ deviceMac: 'AA-01', status: 'in-progress' }, { deviceMac: 'AA-02', status: 'fail' }] });
    i18n.addResourceBundle('es', 'common', esCommon);
    await i18n.changeLanguage('es');
    const inSpanish = () => <I18nextProvider i18n={i18n}><GatewayFirmwarePage /></I18nextProvider>;
    try {
      open(inSpanish, 'history');
      expect(await screen.findByText('En curso')).toBeInTheDocument();
      expect(screen.getByText('Fallido')).toBeInTheDocument();
    } finally {
      await act(async () => { await i18n.changeLanguage('en'); });
    }
  });
});

describe('values the controller sends', () => {
  it('system: backup time and size', async () => {
    reply(/\/backups$/, { items: [{ id: 'b-1', createdAt: '2026-12-20T10:30:00Z', size: 1572864 }, { id: 'b-2' }] });
    open(GatewaySystemPage, 'backups');
    const row = (await screen.findByText('b-1')).closest('tr')!;
    expect(within(row).getByText(formatDateTime(new Date('2026-12-20T10:30:00Z')))).toBeInTheDocument();
    expect(within(row).getByText('1.5 MB')).toBeInTheDocument();
    expect(within(screen.getByText('b-2').closest('tr')!).getAllByText('-')).toHaveLength(2);
  });

  it('VPN: the protocol by its own name, traffic as sizes, and no zero for a missing count', async () => {
    reply(/\/ipsec\/status$/, { items: [
      { peer: 'branch', state: 'up', bytes_rx: 1048576, bytes_tx: 2097152, last_handshake: '2026-12-20T10:30:00Z' },
      { peer: 'old', state: 'down' },
    ] });
    open(GatewayVPNPage, 'ipsec');
    expect(await screen.findByText('IPsec configuration')).toBeInTheDocument();
    const row = (await screen.findByText('branch')).closest('tr')!;
    expect(within(row).getByText('1 MB / 2 MB')).toBeInTheDocument();
    expect(within(row).getByText(formatDateTime(new Date('2026-12-20T10:30:00Z')))).toBeInTheDocument();
    expect(within(screen.getByText('old').closest('tr')!).getByText('- / -')).toBeInTheDocument();
  });

  it('insights: traffic named in bytes is a size, an anomaly has a date', async () => {
    reply(/top-talkers/, { data: [{ name: 'laptop', kind: 'client', rxBytes: 1048576, txBytes: 2048, totalBytes: 3145728 }] });
    const { unmount } = open(GatewayInsightsPage, 'top-talkers');
    const row = (await screen.findByText('laptop')).closest('tr')!;
    expect(within(row).getByText('1 MB')).toBeInTheDocument();
    expect(within(row).getByText('2 KB')).toBeInTheDocument();
    unmount();
    reply(/anomalies/, { data: [{ timestamp: 1766200000, severity: 'high', type: 'x', description: 'spike' }] });
    open(GatewayInsightsPage, 'anomalies');
    expect(await screen.findByText(formatDateTime(1766200000000))).toBeInTheDocument();
  });

  it('diagnostics: the speed test carries its units', async () => {
    reply(/speed-test/, { data: { download: 941.2, upload: 40, latency: 11 } });
    open(GatewayDiagnosticsPage, 'speed-test', '&device=AA-BB-CC-DD-EE-FF');
    expect(await screen.findByText('941.2 Mbps')).toBeInTheDocument();
    expect(screen.getByText('40 Mbps')).toBeInTheDocument();
    expect(screen.getByText('11 ms')).toBeInTheDocument();
  });

  it('VPN: a failed settings read does not hide the list, and an interface without peers is not "nothing"', async () => {
    reply(/\/ipsec\/policies$/, { items: [{ id: 'p1', name: 'to-branch', enabled: true }] });
    refuse(/\/ipsec\/config$/);
    const { unmount } = open(GatewayVPNPage, 'ipsec');
    expect(await screen.findByText('to-branch')).toBeInTheDocument();
    expect(await screen.findByText('Could not load the IPsec settings')).toBeInTheDocument();
    unmount();
    reply(/\/wireguard\/peers$/, { items: [] });
    reply(/\/wireguard\/config$/, { item: { name: 'wg-hq', listenPort: 51820 } });
    open(GatewayVPNPage, 'wireguard');
    expect(await screen.findByText('wg-hq')).toBeInTheDocument();
    expect(screen.getByText('No WireGuard entries yet on this site.')).toBeInTheDocument();
    expect(screen.queryByText('Nothing configured')).not.toBeInTheDocument();
  });

  it('insights: asks for a period the server lists', async () => {
    const seen: unknown[] = [];
    const inner = api.defaults.adapter as (c: InternalAxiosRequestConfig) => Promise<AxiosResponse>;
    api.defaults.adapter = (config: InternalAxiosRequestConfig) => {
      if (/top-talkers/.test(String(config.url))) seen.push(config.params?.period);
      return inner(config);
    };
    open(GatewayInsightsPage, 'top-talkers');
    await waitFor(() => expect(seen).toEqual(['24h']));
  });

  it('hotspot: a policy without a state has none', async () => {
    reply(/free-auth/, { items: [{ id: 'p-1', name: 'Printers', enable: true }, { id: 'p-2', name: 'Lobby' }] });
    open(GatewayHotspotPage, 'free-auth');
    expect(within((await screen.findByText('Printers')).closest('tr')!).getByText('Enabled')).toBeInTheDocument();
    expect(within(screen.getByText('Lobby').closest('tr')!).queryByText(/disabled/i)).not.toBeInTheDocument();
  });
});

it.each([
  ['VPN', GatewayVPNPage], ['firewall', GatewayFirewallPage], ['firmware', GatewayFirmwarePage], ['bulk', GatewayBulkPage],
  ['diagnostics', GatewayDiagnosticsPage], ['hotspot', GatewayHotspotPage], ['insights', GatewayInsightsPage],
  ['profiles', GatewayProfilesPage], ['routing', GatewayRoutingPage],
  ['system', GatewaySystemPage],
])('gateway %s offers a controller that was added a moment ago', async (_name, Page) => {
  let added = false;
  const asked = vi.fn();
  const demo = api.defaults.adapter as (config: InternalAxiosRequestConfig) => Promise<AxiosResponse>;
  api.defaults.adapter = async (config) => {
    if (!/\/controllers\/?$/.test(String(config.url))) return demo(config);
    asked();
    const reply = await demo(config);
    return added ? reply : { ...reply, data: { ...reply.data, items: [], total: 0 } };
  };
  const { queryClient } = renderWithProviders(<Page />, { initialPath: '/gateway/x', routePath: '/gateway/x' });
  await waitFor(() => expect(asked).toHaveBeenCalled());
  await waitFor(() => expect(queryClient.isFetching()).toBe(0));
  added = true;
  const before = asked.mock.calls.length;
  await act(async () => { await queryClient.invalidateQueries({ queryKey: ['controllers'] }); }); // what adding one does
  expect(asked.mock.calls.length).toBeGreaterThan(before);
});
