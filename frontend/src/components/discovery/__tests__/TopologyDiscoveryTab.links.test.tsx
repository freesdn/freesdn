// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The server names the ends of an LLDP link by the agent's port and the neighbour's chassis id, and sends no node for
 * either, so the map never drew one although its legend explains them. The demo used host ids, which hid it.
 */
import { afterEach, beforeEach, expect, it } from 'vitest';
import { screen } from '@testing-library/react';
import { demoIds } from '@/demo/identity';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import type { DiscoveryTopologyEdge, DiscoveryTopologyHostNode } from '@/lib/api/discovery';
import { renderWithProviders } from '@/test-utils';
import { TopologyDiscoveryTab } from '../TopologyDiscoveryTab';
import { linkEnds } from '../linkEnds';

const host = (id: string, mac: string | null, device: string | null = null) =>
  ({ id, type: 'host', ip_address: '10.0.0.1', mac_address: mac, adopted_device_id: device }) as DiscoveryTopologyHostNode;
const link = (id: string, target: string, extra: Partial<DiscoveryTopologyEdge> = {}): DiscoveryTopologyEdge =>
  ({ id, source: 'agent-iface:eth0', target, type: 'lldp', local_interface: 'eth0', neighbor_device_id: null, ...extra });

it('ends a link at the host with that MAC address or device', () => {
  const hosts = [host('h1', '02:00:5E:00:00:01'), host('h2', null, 'dev-2')];
  const { links, ends } = linkEnds([link('a', '02-00-5e-00-00-01'), link('b', 'chassis-x', { neighbor_device_id: 'dev-2' })], hosts);
  expect(links.map((l) => [l.source, l.target])).toEqual([['agent-iface:eth0', 'h1'], ['agent-iface:eth0', 'h2']]);
  expect([...ends]).toEqual([['agent-iface:eth0', { port: 'eth0' }]]);
});

it('gives a neighbour that is no host of the list a node of its own', () => {
  const { links, ends } = linkEnds([link('a', '02:00:5e:00:00:09', { neighbor_system_name: 'core-sw' }), link('b', 'chassis-y')], []);
  expect(links).toHaveLength(2);
  expect([...ends.values()]).toEqual([{ port: 'eth0' }, { name: 'core-sw' }, { name: 'chassis-y' }]);
});

it('leaves the lines from a host to its subnet as they are', () => {
  expect(linkEnds([{ id: 'v', source: 'h1', target: 's1', type: 'subnet_member' }], [host('h1', null)]).links).toEqual([]);
});

const oldAdapter = api.defaults.adapter;
beforeEach(() => { api.defaults.adapter = demoAxiosAdapter; });
afterEach(() => { api.defaults.adapter = oldAdapter; });

it('draws the port the neighbour was heard on', async () => {
  renderWithProviders(<TopologyDiscoveryTab siteId={demoIds.branch} />);
  expect(await screen.findByText('Agent port eth0')).toBeInTheDocument();
});
