// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A site with 622 linked devices: every device and link was drawn, also far outside of the view, every link moved, and
 * every label blurred what was behind it. That held the page for 2 s, and the browser could end the tab.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { waitFor } from '@testing-library/react';

import TopologyPage from '../TopologyPage';
import { topologyApi } from '@/lib/api';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';

const map = vi.hoisted(() => ({ props: {} as { onlyRenderVisibleElements?: boolean; nodes?: unknown[]; edges?: { animated?: boolean; data?: { plain?: boolean } }[] } }));
vi.mock('@xyflow/react', async () => ({
  ...(await vi.importActual<typeof import('@xyflow/react')>('@xyflow/react')),
  ReactFlow: (props: object) => { map.props = props; return null; },
}));
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, topologyApi: Object.fromEntries(Object.keys(actual.topologyApi).map((k) => [k, vi.fn()])) };
});
const api = vi.mocked(topologyApi);

beforeEach(() => {
  vi.clearAllMocks();
  map.props = {};
  useSiteStore.setState({ selectedSiteId: 's1', sites: [{ id: 's1', name: 'HQ' }] });
  api.getLayout.mockResolvedValue({ data: { positions: {}, zoom: 0, center_x: 0, center_y: 0 } } as never);
});

/** The map of one switch with this many devices on it. */
async function open(devices: number) {
  const nodes = Array.from({ length: devices + 1 }, (_, i) => ({
    id: `d${i}`, label: `d${i}`, device_type: i ? 'access_point' : 'switch', status: 'online', ip_address: null, mac_address: null, model: null,
    site_id: 's1', site_name: 'HQ', health_score: null, health_status: null, x: null, y: null, pinned: false, layer: null, metadata: {},
  }));
  const edges = nodes.slice(1).map((n, i) => ({
    id: `l${i}`, source_id: 'd0', target_id: n.id, source_port: `Port ${i + 1}`, target_port: 'eth0', speed: '1G', status: 'up',
    link_type: 'ethernet', discovered_via: 'lldp', metadata: {},
  }));
  api.getGraph.mockResolvedValue({ data: {
    nodes, edges, site_id: 's1', generated_at: 't1', truncated: false,
    stats: { total_nodes: nodes.length, total_edges: edges.length, nodes_by_type: {}, nodes_by_status: {}, links_by_status: {}, orphan_count: 0 },
  } } as never);
  renderWithProviders(<TopologyPage />, { initialPath: '/topology' });
  await waitFor(() => expect(map.props.edges).toHaveLength(devices));
  return map.props;
}

it('draws only what is in view on a large map, with links that stand still', async () => {
  const { onlyRenderVisibleElements, edges } = await open(200);
  expect(onlyRenderVisibleElements).toBe(true);
  expect(edges!.every((e) => !e.animated && e.data!.plain)).toBe(true);
});

it('leaves a small map as it is: every device is there for the Tab key, and a link that is up moves', async () => {
  const { onlyRenderVisibleElements, edges } = await open(20);
  expect(onlyRenderVisibleElements).toBe(false);
  expect(edges!.every((e) => e.animated && !e.data!.plain)).toBe(true);
});
