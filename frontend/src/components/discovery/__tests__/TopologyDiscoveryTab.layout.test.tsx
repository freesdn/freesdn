// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Two subnets stood 360 px apart and five hosts of each took 850 px, so the hosts of neighbours lay on each other. */
import { expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import { discoveryApi } from '@/lib/api';
import type { DiscoveryTopologyHostNode, DiscoveryTopologySubnetNode } from '@/lib/api/discovery';
import { renderWithProviders } from '@/test-utils';
import { TopologyDiscoveryTab } from '../TopologyDiscoveryTab';

const subnet = (n: number) =>
  ({ id: `s${n}`, type: 'subnet', label: `LAN ${n}`, cidr: `10.0.${n}.0/24`, host_count: 7, vlan_id: null }) as DiscoveryTopologySubnetNode;
const host = (ip: string, subnet_id: string | null) =>
  ({ id: ip, type: 'host', ip_address: ip, mac_address: null, subnet_id, is_adopted: false }) as DiscoveryTopologyHostNode;

it('keeps the hosts of one subnet clear of the next one', async () => {
  const hosts = [1, 2, 3].flatMap((n) => Array.from({ length: 7 }, (_, i) => host(`10.0.${n}.${i + 1}`, `s${n}`)));
  const alone = [host('192.0.2.1', null), host('192.0.2.2', null), host('192.0.2.3', null)];
  vi.spyOn(discoveryApi, 'getDiscoveryTopology').mockResolvedValue({
    data: { nodes: [subnet(1), subnet(2), subnet(3), ...hosts, ...alone], edges: [], subnets: [] },
  } as never);
  renderWithProviders(<TopologyDiscoveryTab siteId="site-1" />);
  const boxes = (await screen.findAllByTestId('discovery-host-node')).map((node) => {
    const [, x, y] = /translate\((-?[\d.]+)px,\s*(-?[\d.]+)px\)/.exec(node.closest<HTMLElement>('.react-flow__node')!.style.transform)!;
    return { ip: node.textContent, x: Number(x), y: Number(y) };
  });
  expect(boxes).toHaveLength(24);
  // A host's box is at least 150 px wide and about 60 high.
  const onTop = boxes.flatMap((a, i) => boxes.slice(i + 1)
    .filter((b) => Math.abs(a.x - b.x) < 150 && Math.abs(a.y - b.y) < 60).map((b) => `${a.ip} on ${b.ip}`));
  expect(onTop).toEqual([]);
});
