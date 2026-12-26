// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A gateway's Tailscale reply carries the tailnet since d63a9693e, and its NetBird reply the mesh. The page's
 * envelope check refused any object in the Tailscale reply other than `settings`, so every OPNsense gateway with a
 * running tailscaled showed "unavailable" in place of its Tailscale card. Both meshes now pass the check (and a
 * malformed one does not), and the page shows them.
 */
import { screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import { validatedAggregate } from '../gateway-tabs/gatewayAggregateRead';
import { NetbirdCard, TailnetDetails, type NetbirdStatus, type Tailnet } from '../gateway-tabs/GatewayMeshPanels';

const node = (name: string, online: boolean, direct = false) => ({
  hostname: name, dns_name: `${name}.tailnet.example.test`, tailscale_ips: ['100.101.12.10'], os: 'linux', online,
  exit_node: false, direct, relay: direct ? '' : 'fra',
});

const tailnet: Tailnet = {
  backend_state: 'Running', self: node('gw', true), magic_dns_suffix: 'tailnet.example.test',
  peers: [node('pve', true, true), node('laptop', false)], peer_count: 2, online_peers: 1,
};

const tailscale = (extra: Record<string, unknown>) => ({
  data: { gateway_id: 'gw-1', tailscale: { running: true, settings: { enabled: true, use_exit_node: [] }, ...extra } },
});

const mesh = {
  connected: true, management_connected: true, signal_connected: false, management_url: 'https://netbird.example.test',
  self_ip: '100.92.10.1', fqdn: 'gw.netbird.example.test', daemon_version: '0.82.0',
  peers: [
    { hostname: 'branch.netbird.example.test', ip: '100.92.10.2', status: 'connected', direct: true, routes: ['10.20.0.0/16'] },
    { hostname: 'noc.netbird.example.test', ip: '100.92.10.7', status: 'idle', direct: false, routes: [] },
  ],
  peer_count: 2, connected_peers: 1,
};

const netbird = (m: unknown) => ({
  data: { gateway_id: 'gw-1', netbird: { running: true, settings: { enabled: true, wireguard_port: '51821' }, mesh: m } },
});

describe('gateway mesh replies pass the envelope check', () => {
  it('a Tailscale reply with its tailnet, or with none', () => {
    expect(() => validatedAggregate(tailscale({ tailnet }), 'gw-1', 'tailscale')).not.toThrow();
    expect(() => validatedAggregate(tailscale({ tailnet: null }), 'gw-1', 'tailscale')).not.toThrow();
    expect(() => validatedAggregate(tailscale({}), 'gw-1', 'tailscale')).not.toThrow();
  });

  it('a stopped client, which names its state and nothing else', () => {
    expect(() => validatedAggregate(tailscale({ running: false, tailnet: { backend_state: 'NotRunning' } }), 'gw-1', 'tailscale')).not.toThrow();
    expect(() => validatedAggregate(tailscale({ tailnet: { backend_state: null } }), 'gw-1', 'tailscale')).toThrow();
    expect(() => validatedAggregate(tailscale({ tailnet: { backend_state: 'Running', peer_count: 2 } }), 'gw-1', 'tailscale')).toThrow();
  });

  it('refuses a tailnet that is not one', () => {
    expect(() => validatedAggregate(tailscale({ tailnet: { ...tailnet, peers: 'x' } }), 'gw-1', 'tailscale')).toThrow();
    expect(() => validatedAggregate(tailscale({ tailnet: { ...tailnet, peer_count: 1 } }), 'gw-1', 'tailscale')).toThrow();
    expect(() => validatedAggregate(tailscale({ tailnet: { ...tailnet, backend_state: 3 } }), 'gw-1', 'tailscale')).toThrow();
    expect(() => validatedAggregate(tailscale({ other: { a: 1 } }), 'gw-1', 'tailscale')).toThrow();
  });

  it('a NetBird reply with its mesh, or none; not a broken one or another gateway', () => {
    expect(() => validatedAggregate(netbird(mesh), 'gw-1', 'netbird')).not.toThrow();
    expect(() => validatedAggregate(netbird(null), 'gw-1', 'netbird')).not.toThrow();
    expect(() => validatedAggregate(netbird({ ...mesh, peers: null }), 'gw-1', 'netbird')).toThrow();
    expect(() => validatedAggregate(netbird({ ...mesh, connected_peers: -1 }), 'gw-1', 'netbird')).toThrow();
    expect(() => validatedAggregate(netbird(mesh), 'gw-2', 'netbird')).toThrow();
  });
});

describe('the mesh panels', () => {
  it('shows the state of a stopped client, and does not count other devices for it', () => {
    renderWithProviders(<TailnetDetails tailnet={{ backend_state: 'NotRunning' }} />);
    expect(screen.getByText('NotRunning')).toBeInTheDocument();
    expect(screen.queryByText('0 of 0')).not.toBeInTheDocument();
    expect(screen.queryByText('No other devices in the tailnet.')).not.toBeInTheDocument();
  });

  // `tailscale status --json` names this node, and no devices, while the client waits for a login (2026-12-26).
  it.each(['NeedsLogin', 'Stopped'])('counts no other devices for a client that is up and in no tailnet (%s)', (backend_state) => {
    renderWithProviders(<TailnetDetails tailnet={{ backend_state, self: node('gw', true), magic_dns_suffix: '', peers: [], peer_count: 0, online_peers: 0 }} />);
    expect(screen.getByText(backend_state)).toBeInTheDocument();
    expect(screen.queryByText('0 of 0')).not.toBeInTheDocument();
    expect(screen.queryByText('No other devices in the tailnet.')).not.toBeInTheDocument();
  });

  it('says that a tailnet has no other devices when the client is in one', () => {
    renderWithProviders(<TailnetDetails tailnet={{ ...tailnet, peers: [], peer_count: 0, online_peers: 0 }} />);
    expect(screen.getByText('No other devices in the tailnet.')).toBeInTheDocument();
  });

  it('shows the tailnet: this gateway, peers online, each peer and its path', () => {
    renderWithProviders(<TailnetDetails tailnet={tailnet} />);
    expect(screen.getByText('gw.tailnet.example.test')).toBeInTheDocument();
    expect(screen.getByText('1 of 2')).toBeInTheDocument();
    const table = screen.getByRole('table', { name: 'Tailnet peers seen by this gateway' });
    const rows = within(table).getAllByRole('row');
    expect(within(rows[1]).getByText('pve.tailnet.example.test')).toBeInTheDocument();
    expect(within(rows[1]).getByText('Direct')).toBeInTheDocument();
    expect(within(rows[2]).getByText('Offline')).toBeInTheDocument();
  });

  it('says so when the tailnet could not be read, rather than showing an empty one', () => {
    renderWithProviders(<TailnetDetails tailnet={null} />);
    expect(screen.getByText(/did not report its tailnet/)).toBeInTheDocument();
    expect(screen.queryByRole('table')).not.toBeInTheDocument();
  });

  it('says how many peers it left out', () => {
    renderWithProviders(<TailnetDetails tailnet={{ ...tailnet, peer_count: 812 }} />);
    expect(screen.getByText('Showing 2 of 812 peers.')).toBeInTheDocument();
  });

  it('shows the NetBird mesh and each peer', () => {
    const data = netbird(mesh).data.netbird as NetbirdStatus;
    renderWithProviders(<NetbirdCard data={data} loading={false} onRetry={() => {}} />);
    expect(screen.getByText('Running')).toBeInTheDocument();
    expect(screen.getByText('gw.netbird.example.test')).toBeInTheDocument();
    expect(screen.getByText('Disconnected')).toBeInTheDocument();
    const table = screen.getByRole('table', { name: 'NetBird peers seen by this gateway' });
    expect(within(table).getByText('10.20.0.0/16')).toBeInTheDocument();
    expect(within(table).getByText('Idle')).toBeInTheDocument();
  });

  it('says the daemon is down or not logged in when there is no mesh', () => {
    const data = netbird(null).data.netbird as NetbirdStatus;
    renderWithProviders(<NetbirdCard data={data} loading={false} onRetry={() => {}} />);
    expect(screen.getByText(/stopped or not logged in/)).toBeInTheDocument();
    expect(screen.queryByRole('table')).not.toBeInTheDocument();
  });
});
