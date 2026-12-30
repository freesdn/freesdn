// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * On a server whose Tailscale nobody had signed in, the overview said "Connected" on three cards, beside an empty
 * address: tailscaled calls its own node online while it waits for the login (lab walk, 2026-12-25). And the address
 * of a WireGuard tunnel ran into the label next to it on a card of 330 px; jsdom has no layout, so that is the markup.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, within } from '@testing-library/react';
import { afterEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import VPNPage from '../VPNPage';

const oldAdapter = api.defaults.adapter;
afterEach(() => { api.defaults.adapter = oldAdapter; });

function tailscaleSays(status: Record<string, unknown>, netbirdConnected = true) {
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const res = (await demoAxiosAdapter(config)) as AxiosResponse;
    if (String(config.url).endsWith('/vpn/tailscale/status')) {
      res.data = {
        ...res.data, connected: false, tailnet_name: '', peers: [],
        self_node: { id: '', name: 'freesdn-host', hostname: 'freesdn-host', dns_name: '', tailscale_ip: null, tailscale_ips: [], status: 'online', online: true },
        ...status,
      };
    }
    if (String(config.url).endsWith('/vpn/netbird/status')) res.data = { ...res.data, connected: netbirdConnected };
    if (String(config.url).endsWith('/vpn/discovery')) res.data = { devices: [], count: 0, mode: 'sidecar', unread: [] };
    return res;
  };
}

it.each([['NeedsLogin', 'Not signed in'], ['Stopped', 'Offline']])('Tailscale in the state %s reads "%s", not Connected', async (backend_state, label) => {
  tailscaleSays({ backend_state });
  renderWithProviders(<VPNPage />, { initialPath: '/vpn', routePath: '/vpn/*' });
  const network = (await screen.findByText('Tailscale network')).closest('[class*="rounded"]') as HTMLElement;
  expect(within(network).getByText(label)).toBeInTheDocument();
  expect(within(network).queryByText('Connected')).toBeNull();
  // The tile, the provider card and the network card.
  expect(screen.getAllByText(label)).toHaveLength(3);
  expect(within(network).getByText('Tailscale IP:').nextElementSibling).toHaveTextContent('N/A');
});

// The Tailscale tab drew the same node with a green "Online" and a Ping, under the wizard that asks for a login (2026-12-26).
it.each([['NeedsLogin', 'Not signed in'], ['Stopped', 'Offline']])('on the Tailscale tab its own node reads "%s" as "%s", with no ping', async (backend_state, label) => {
  tailscaleSays({ backend_state });
  renderWithProviders(<VPNPage />, { initialPath: '/vpn/tailscale', routePath: '/vpn/:tab' });
  const card = (await screen.findByTitle('freesdn-host')).closest('.h-full') as HTMLElement;
  expect(within(card).getByText(label)).toBeInTheDocument();
  expect(within(card).queryByText('Online')).toBeNull();
  expect(within(card).getByRole('button', { name: /^Ping: / })).toBeDisabled();
  // Who else is in the tailnet is not known then: "No other devices are connected" was no answer of Tailscale.
  expect(screen.queryByText('No Tailscale peers')).toBeNull();
});

// The shipped stack runs tailscaled without a login: discovery answers mode "sidecar" and nothing unread (vpn.py).
it.each([
  ['no mesh is connected', { backend_state: 'NeedsLogin' }, false, /^No overlay is connected/],
  ['NetBird alone is', { backend_state: 'NeedsLogin' }, true, /^No other devices were found on your mesh yet/],
  ['Tailscale alone is', { connected: true, backend_state: 'Running' }, false, /^No other devices were found on your mesh yet/],
] as [string, Record<string, unknown>, boolean, RegExp][])('an empty Discovery tab says so when %s', async (_name, status, netbird, text) => {
  tailscaleSays(status, netbird);
  renderWithProviders(<VPNPage />, { initialPath: '/vpn/discovery', routePath: '/vpn/:tab' });
  expect(await screen.findByText(text)).toBeInTheDocument();
});

it('on the Tailscale tab a node that is signed in and runs reads Online', async () => {
  tailscaleSays({ connected: true, backend_state: 'Running' });
  renderWithProviders(<VPNPage />, { initialPath: '/vpn/tailscale', routePath: '/vpn/:tab' });
  const card = (await screen.findByTitle('freesdn-host')).closest('.h-full') as HTMLElement;
  expect(within(card).getByText('Online')).toBeInTheDocument();
  expect(within(card).getByRole('button', { name: /^Ping: / })).toBeEnabled();
  expect(screen.getByText('No Tailscale peers')).toBeInTheDocument();
});

it('a node that is signed in and runs reads Connected', async () => {
  tailscaleSays({ connected: true, backend_state: 'Running' });
  renderWithProviders(<VPNPage />, { initialPath: '/vpn', routePath: '/vpn/*' });
  const network = (await screen.findByText('Tailscale network')).closest('[class*="rounded"]') as HTMLElement;
  expect(within(network).getByText('Connected')).toBeInTheDocument();
});

it('a connection\'s address wraps inside its own column', async () => {
  api.defaults.adapter = demoAxiosAdapter;
  renderWithProviders(<VPNPage />, { initialPath: '/vpn/connections', routePath: '/vpn/:tab' });
  for (const label of await screen.findAllByText('Endpoint:')) {
    expect(label.parentElement).toHaveClass('min-w-0', 'break-words');
    expect((label.closest('.grid') as HTMLElement).className).toContain('auto-fit');
  }
});
