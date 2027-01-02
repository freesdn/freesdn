// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Page review of 2026-12-21. "Configure VPN" on a site opened empty as Tailscale whatever the site had, and Save
 * wrote that over it. Editing a connection dropped every emptied field on the way out and still said "updated", and
 * offered a change of provider the server ignores. The write-only secrets must never go out as null: the server
 * deletes the stored one then.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import VPNPage from '../VPNPage';

const oldAdapter = api.defaults.adapter;
let sent: Array<{ url: string; body: Record<string, unknown> }>;
/** What a GET answers instead of the demo: data, or a status to fail with. */
let answers: Array<[RegExp, unknown]>;

const reply = (config: InternalAxiosRequestConfig, data: unknown, status = 200) =>
  ({ config, data, status, statusText: '', headers: {} }) as AxiosResponse;

beforeEach(() => {
  sent = [];
  answers = [];
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const url = String(config.url);
    if (config.method === 'put') {
      sent.push({ url, body: JSON.parse(String(config.data)) });
      return reply(config, {});
    }
    const hit = answers.find(([re]) => re.test(url));
    if (hit && typeof hit[1] === 'number') {
      throw Object.assign(new Error(`status ${hit[1]}`), { isAxiosError: true, config, response: reply(config, { detail: 'x' }, hit[1]) });
    }
    if (hit) return reply(config, hit[1]);
    return demoAxiosAdapter(config);
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

let queryClient: ReturnType<typeof renderWithProviders>['queryClient'];
const openSite = async (user: ReturnType<typeof userEvent.setup>) => {
  ({ queryClient } = renderWithProviders(<VPNPage />, { initialPath: '/vpn/sites', routePath: '/vpn/:tab' }));
  await user.click((await screen.findAllByRole('button', { name: /^Configure VPN: / }))[0]);
  return screen.findByRole('dialog');
};
const SITE_CONFIG = /\/vpn\/sites\/[^/]+\/config$/;
const stored = {
  id: 'cfg-1', site_id: 's', vpn_type: 'wireguard', enabled: true, wireguard_interface: 'wg7',
  health_check_ip: '10.9.0.1', remote_subnets: ['10.30.0.0/16', '10.50.0.0/16'],
};

describe('Configure VPN on a site', () => {
  it('stands as it was opened when the server was away and everything is read again', async () => {
    answers = [[SITE_CONFIG, 404]];
    const user = userEvent.setup();
    const dialog = await openSite(user);
    const field = await within(dialog).findByRole('textbox', { name: 'Remote subnets' });
    await user.type(field, '10.77.0.0/16');
    // A colleague has set the VPN up in the meantime.
    answers = [[SITE_CONFIG, stored]];
    await act(async () => { await queryClient.invalidateQueries(); });
    expect(within(dialog).getByRole('textbox', { name: 'Remote subnets' })).toHaveValue('10.77.0.0/16');
  });

  it('opens with what the site has, and a save keeps it', async () => {
    answers = [[SITE_CONFIG, stored]];
    const user = userEvent.setup();
    const dialog = await openSite(user);
    expect(await within(dialog).findByRole('textbox', { name: 'WireGuard interface' })).toHaveValue('wg7');
    expect(within(dialog).getByRole('combobox', { name: 'VPN type' })).toHaveTextContent('WireGuard');
    expect(within(dialog).getByRole('textbox', { name: 'Remote subnets' })).toHaveValue('10.30.0.0/16, 10.50.0.0/16');
    await user.click(within(dialog).getByRole('button', { name: 'Save configuration' }));
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0].body).toMatchObject({
      vpn_type: 'wireguard', wireguard_interface: 'wg7', health_check_ip: '10.9.0.1', remote_subnets: ['10.30.0.0/16', '10.50.0.0/16'],
    });
  });

  it('refuses a remote network that is none, and keeps an old one that the server would refuse today', async () => {
    answers = [[SITE_CONFIG, { ...stored, remote_subnets: ['branch', '10.50.0.0/16'] }]];
    const user = userEvent.setup();
    const dialog = await openSite(user);
    const networks = await within(dialog).findByRole('textbox', { name: 'Remote subnets' });
    const save = within(dialog).getByRole('button', { name: 'Save configuration' });
    expect(save).toBeEnabled();
    await user.type(networks, ', 10.60.0.0/40');
    expect(save).toBeDisabled();
    await user.type(networks, '{Backspace}{Backspace}16');
    expect(save).toBeEnabled();
  });

  it('sends an emptied field as empty, which clears it', async () => {
    answers = [[SITE_CONFIG, stored]];
    const user = userEvent.setup();
    const dialog = await openSite(user);
    await user.clear(await within(dialog).findByRole('textbox', { name: 'Health check IP' }));
    await user.click(within(dialog).getByRole('button', { name: 'Save configuration' }));
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0].body.health_check_ip).toBe('');
  });

  it('keeps a stored type that is not in the list', async () => {
    answers = [[SITE_CONFIG, { ...stored, vpn_type: 'zerotier' }]];
    const user = userEvent.setup();
    const dialog = await openSite(user);
    expect(await within(dialog).findByRole('combobox', { name: 'VPN type' })).toHaveTextContent('ZeroTier');
    await user.click(within(dialog).getByRole('button', { name: 'Save configuration' }));
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0].body.vpn_type).toBe('zerotier');
  });

  it('starts empty for a site without one (404), and offers no Save when the read failed', async () => {
    answers = [[SITE_CONFIG, 404]];
    const user = userEvent.setup();
    let dialog = await openSite(user);
    expect(await within(dialog).findByRole('textbox', { name: 'Tailscale hostname' })).toHaveValue('');
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    answers = [[SITE_CONFIG, 503]];
    await user.click(screen.getAllByRole('button', { name: /^Configure VPN: / })[0]);
    dialog = await screen.findByRole('dialog');
    expect(await within(dialog).findByRole('alert')).toBeInTheDocument();
    expect(within(dialog).queryByRole('button', { name: 'Save configuration' })).toBeNull();
  });
});

describe('Edit connection', () => {
  const connection = {
    id: 'c-1', name: 'Office tunnel', vpn_type: 'wireguard', status: 'disconnected', endpoint: 'vpn.example.com', port: 51820,
    local_ip: '10.0.0.2', remote_ip: '10.0.0.1', allowed_ips: ['10.0.0.0/24'], dns_servers: ['1.1.1.1'], rx_bytes: 0, tx_bytes: 0,
  };
  const openEdit = async (user: ReturnType<typeof userEvent.setup>, extra: Record<string, unknown> = {}) => {
    answers = [[/\/vpn\/connections\/?$/, [{ ...connection, ...extra }]]];
    renderWithProviders(<VPNPage />, { initialPath: '/vpn/connections', routePath: '/vpn/:tab' });
    await user.click(await screen.findByRole('button', { name: /^Edit connection: / }));
    return screen.findByRole('dialog');
  };

  it('refuses an allowed network that is none, before it is sent', async () => {
    const user = userEvent.setup();
    const dialog = await openEdit(user);
    await user.type(within(dialog).getByRole('textbox', { name: 'Allowed IPs' }), ', office');
    expect(within(dialog).getByText('Use networks such as 192.0.2.0/24, with commas between them.')).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Update connection' })).toBeDisabled();
  });

  it('clears an emptied field, and leaves the stored WireGuard configuration alone', async () => {
    const user = userEvent.setup();
    const dialog = await openEdit(user);
    for (const name of ['Endpoint', 'Local IP', 'Remote IP', 'Allowed IPs', 'DNS servers']) {
      await user.clear(within(dialog).getByRole('textbox', { name }));
    }
    await user.clear(within(dialog).getByRole('spinbutton', { name: 'Port' }));
    await user.click(within(dialog).getByRole('button', { name: 'Update connection' }));
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0].body).toEqual({
      name: 'Office tunnel', endpoint: null, port: null, local_ip: null, remote_ip: null, allowed_ips: [], dns_servers: [],
    });
  });

  it('never sends an empty NetBird key, but clears the management URL', async () => {
    const user = userEvent.setup();
    const dialog = await openEdit(user, { vpn_type: 'netbird', netbird_management_url: 'https://netbird.example.com' });
    await user.clear(within(dialog).getByRole('textbox', { name: 'Management URL' }));
    await user.click(within(dialog).getByRole('button', { name: 'Update connection' }));
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0].body.netbird_management_url).toBeNull();
    expect(sent[0].body).not.toHaveProperty('netbird_setup_key');
  });

  it('does not offer another provider, and says a stored configuration is kept when the box stays empty', async () => {
    const user = userEvent.setup();
    const dialog = await openEdit(user);
    expect(within(dialog).getByRole('combobox', { name: 'VPN provider' })).toBeDisabled();
    expect(within(dialog).getByText(/leave this empty to keep/i)).toBeInTheDocument();
  });
});
