// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Page walk for 27.01. The server takes an IPv6 gateway and subnet, the page did not. The reason why a VPN did not
 * answer stood only in a tooltip on an icon without a name, which a phone and a screen reader never show. The buttons
 * of a row did not say which row they act on.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { demoIds } from '@/demo/fixtures';
import { agentsApi } from '@/lib/api';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import SiteDetailPage from '../SiteDetailPage';

// A whole page with dialogs: a busy machine needs more than the usual 5 s.
vi.setConfig({ testTimeout: 20_000 });

const SITE = demoIds.hq;
const oldAdapter = api.defaults.adapter;
let writes: Record<string, unknown>[];
let answers: [RegExp, unknown][];
let gone: boolean;

beforeEach(() => {
  writes = [];
  answers = [];
  gone = false;
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const url = String(config.url);
    const make = (data: unknown, status = 200) => ({ config, data, status, statusText: '', headers: {} }) as AxiosResponse;
    if (url === `/sites/${SITE}`) {
      if (gone) throw Object.assign(new Error('gone'), { isAxiosError: true, config, response: make({ detail: 'Site not found' }, 404) });
      const site = (await demoAxiosAdapter({ ...config, method: 'get', data: undefined })).data as Record<string, unknown>;
      const own = { ...site, gateway_ip: '10.0.0.1', subnets: [{ cidr: '10.0.0.0/24', name: 'LAN', vlan_id: null, description: '' }] };
      if (config.method === 'get') return make(own);
      const body = JSON.parse(String(config.data)) as Record<string, unknown>;
      writes.push(body);
      return make({ ...own, ...body });
    }
    const answer = answers.find(([path]) => path.test(url));
    return answer ? make(answer[1]) : demoAxiosAdapter(config);
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

const open = (tab: string) => renderWithProviders(<SiteDetailPage />, {
  initialPath: `/sites/${SITE}/${tab}`, routePath: '/sites/:siteId/:tab?',
});

it('takes an IPv6 gateway address, as the server does', async () => {
  const user = userEvent.setup();
  open('network');
  await user.click((await screen.findAllByRole('button', { name: 'Edit' })).slice(-1)[0]);
  const field = screen.getByRole('textbox', { name: 'Gateway IP' });
  await user.clear(field);
  await user.type(field, '2001:db8::1');
  await user.click(screen.getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(writes).toEqual([{ gateway_ip: '2001:db8::1' }]));
});

it('keeps a name or a network out of the gateway address', async () => {
  const user = userEvent.setup();
  open('network');
  await user.click((await screen.findAllByRole('button', { name: 'Edit' })).slice(-1)[0]);
  const field = screen.getByRole('textbox', { name: 'Gateway IP' });
  for (const wrong of ['router', '10.0.0.0/24']) {
    await user.clear(field);
    await user.type(field, wrong);
    await user.click(screen.getByRole('button', { name: 'Save' }));
  }
  expect(writes).toEqual([]);
});

it.each([
  ['2001:db8:10::/64', true],
  ['fd00:10::1', false],
])('a subnet %s is taken: %s', async (cidr, taken) => {
  const user = userEvent.setup();
  open('network');
  await user.click(await screen.findByRole('button', { name: 'Add subnet' }));
  const dialog = await screen.findByRole('dialog');
  await user.type(within(dialog).getByRole('textbox', { name: /CIDR/ }), cidr);
  await user.click(within(dialog).getByRole('button', { name: 'Add subnet' }));
  if (taken) await waitFor(() => expect(writes[0]).toMatchObject({ subnets: [{ cidr: '10.0.0.0/24' }, { cidr }] }));
  else expect(await within(dialog).findByText('Enter a valid CIDR like 192.168.1.0/24')).toBeInTheDocument();
});

it('the button that removes a subnet names it', async () => {
  open('network');
  expect(await screen.findByRole('button', { name: 'Remove subnet: 10.0.0.0/24 (LAN)' })).toBeInTheDocument();
});

it('the buttons of a VPN configuration name it', async () => {
  const base = { site_id: SITE, enabled: true, status: 'connected', vpn_source: 'manual' };
  answers = [[/\/configs$/, { total: 2, configs: [
    { ...base, id: 'c-1', vpn_type: 'tailscale', is_primary: true },
    { ...base, id: 'c-2', vpn_type: 'openvpn', vpn_endpoint: 'vpn.example.com', is_primary: false },
  ] }]];
  open('vpn');
  expect(await screen.findByRole('button', { name: 'Set primary: OpenVPN · vpn.example.com' })).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Remove configuration: OpenVPN · vpn.example.com' })).toBeInTheDocument();
});

it('"Add VPN" takes the person to its form, which opens further up the page', async () => {
  const user = userEvent.setup();
  open('vpn');
  await user.click(await screen.findByRole('button', { name: 'Add VPN' }));
  expect(screen.getAllByRole('combobox', { name: 'Provider' })[0]).toHaveFocus();
});

it('asks the agent for a scan in the words the agent reads', async () => {
  const user = userEvent.setup();
  const task = vi.spyOn(agentsApi, 'createTask').mockResolvedValue({ data: {} } as never);
  open('network');
  await user.click(await screen.findByRole('button', { name: 'Scan all subnets' }));
  await waitFor(() => expect(task).toHaveBeenCalledWith(expect.any(String), expect.objectContaining({
    task_type: 'scan_network', task_data: { scan_type: 'quick', targets: ['10.0.0.0/24'] },
  })));
  task.mockRestore();
});

it('says in words why the VPN did not answer', async () => {
  answers = [[/\/vpn\/preflight\/site\//, { site_id: SITE, vpn_type: 'wireguard', reachable: false, skipped: false, latency_ms: null, error: 'Ping to 10.0.0.1 timed out' }]];
  open('vpn');
  expect(await screen.findByText('Ping to 10.0.0.1 timed out')).toBeInTheDocument();
});

it('the field for an OpenVPN file has a name', async () => {
  const user = userEvent.setup();
  open('vpn');
  await user.click(await screen.findByRole('button', { name: 'Import .ovpn' }));
  const dialog = await screen.findByRole('dialog');
  expect(within(dialog).getByRole('textbox', { name: 'OpenVPN configuration' })).toBeInTheDocument();
});

it('a device that nobody asked yet has no warning colour', async () => {
  answers = [[/^\/devices\/?$/, { total: 1, items: [{ id: 'd-1', name: 'Printer', device_type: 'other', status: 'unknown' }] }]];
  open('devices');
  await screen.findByRole('link', { name: /Printer/ });
  expect(screen.getAllByText('Unknown').filter((el) => /warning/.test(el.className))).toEqual([]);
});

it('a site that is gone still has a page heading', async () => {
  gone = true;
  open('overview');
  expect(await screen.findByRole('heading', { level: 1 })).toHaveTextContent('Failed to load site');
});
