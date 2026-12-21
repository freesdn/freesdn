// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The topology graph read the router node as `type: "device"`; the adapter's `build_topology` sends `"router"`, so
 * the router was laid out as one more neighbour and nothing sat at the origin. Edges read `e.protocol.toUpperCase()`
 * and used `e.id` as the React Flow key: the adapter builds edges with no id (and protocol may be null), so the
 * graph threw or collapsed every edge onto one key.
 *
 * Since 2b0b89c8d the answer also carries `warnings` (reads that failed) and the router's `degraded_reasons`: a failed
 * neighbour read showed "No neighbors discovered", a false empty. A lone router node (the adapter always sends it)
 * drew a one-box graph instead of the empty state.
 *
 * ReactFlow is replaced by a stub that lists the nodes and edges it receives.
 */
import { describe, it, expect, vi, type Mock } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import type { Node, Edge } from '@xyflow/react';
import { MikroTikTopologyTab } from '../MikroTikTopologyTab';
import { mikrotikApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

vi.mock('@xyflow/react', async () => {
  const actual = await vi.importActual<typeof import('@xyflow/react')>('@xyflow/react');
  return {
    ...actual,
    ReactFlowProvider: ({ children }: { children: React.ReactNode }) => <>{children}</>,
    Background: () => null,
    Controls: () => null,
    ReactFlow: ({ nodes, edges }: { nodes: Node[]; edges: Edge[] }) => (
      <ul>
        {nodes.map((n) => (
          <li key={n.id} data-testid="node" data-label={String(n.data.label)}>{`${n.id}@${n.position.x},${n.position.y}`}</li>
        ))}
        {edges.map((e) => (
          <li key={e.id} data-testid="edge">{`${e.id}|${String(e.label)}`}</li>
        ))}
      </ul>
    ),
  };
});

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    mikrotikApi: {
      buildTopology: vi.fn(),
      getNeighbors: vi.fn().mockResolvedValue({ data: [] }),
      getNeighborDiscoverySettings: vi.fn().mockResolvedValue({ data: { protocol: 'lldp' } }),
      getLldpInterfaces: vi.fn().mockResolvedValue({ data: [] }),
      updateNeighborDiscoverySettings: vi.fn(),
    },
  };
});

const answer = (data: unknown) => (mikrotikApi.buildTopology as unknown as Mock).mockResolvedValue({ data });
const router = { id: 'self', label: 'edge-ccr', type: 'router', platform: null, version: null, address: null };

describe('MikroTik topology graph', () => {
  it('a router with no neighbours shows the empty state, not a one-box graph', async () => {
    answer({ nodes: [router], edges: [], warnings: [] });
    renderWithProviders(<MikroTikTopologyTab controllerId="c1" isActive={true} />);
    expect(await screen.findByText(/No neighbors discovered/i)).toBeInTheDocument();
    expect(screen.queryAllByTestId('node')).toHaveLength(0);
  });

  it('a failed neighbour read names the read instead of "no neighbours"', async () => {
    answer({
      nodes: [{ ...router, degraded: true, degraded_reasons: ['neighbors', 'lldp_neighbors'] }],
      edges: [],
      warnings: ['neighbors: timed out', 'lldp_neighbors: timed out'],
    });
    renderWithProviders(<MikroTikTopologyTab controllerId="c1" isActive={true} />);
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('neighbors, LLDP neighbors');
    expect(alert).not.toHaveTextContent('timed out');
    expect(screen.queryByText(/No neighbors discovered/i)).toBeNull();
  });

  it('a partial graph is drawn under the notice; warnings alone name the reads', async () => {
    answer({
      nodes: [router, { id: 'neighbor:02:00:00:00:00:01', label: 'core-sw-1', type: 'neighbor', platform: 'Example NOS', version: '4.2.1' }],
      edges: [{ id: 'e1', source: 'self', target: 'neighbor:02:00:00:00:00:01', interface: 'sfp28-1', protocol: 'lldp' }],
      warnings: ['identity: refused'],
    });
    renderWithProviders(<MikroTikTopologyTab controllerId="c1" isActive={true} />);
    expect(await screen.findByRole('alert')).toHaveTextContent('router identity');
    expect(screen.getAllByTestId('node')[1]).toHaveAttribute('data-label', 'core-sw-1\nExample NOS 4.2.1');
    expect(screen.getByTestId('edge')).toHaveTextContent('e1|sfp28-1 · LLDP');
  });

  it('puts the router at the origin and draws edges that have no id or protocol', async () => {
    (mikrotikApi.buildTopology as unknown as Mock).mockResolvedValue({
      data: {
        controller_id: 'c1',
        fetched_at: '',
        nodes: [
          { id: 'neighbor:02:00:00:00:00:01', label: 'core-sw-1', type: 'neighbor' },
          { id: 'self', label: 'edge-ccr', type: 'router', vendor: 'mikrotik', interface_count: 12 },
          { id: 'neighbor:02:00:00:00:00:02', label: 'core-sw-2', type: 'neighbor' },
        ],
        edges: [
          { source: 'self', target: 'neighbor:02:00:00:00:00:01', protocol: 'lldp' },
          { source: 'self', target: 'neighbor:02:00:00:00:00:02', protocol: null },
        ],
      },
    });
    renderWithProviders(<MikroTikTopologyTab controllerId="c1" isActive={true} />);
    await waitFor(() => expect(screen.getAllByTestId('node')).toHaveLength(3));
    expect(screen.getByText('self@0,0')).toBeInTheDocument();
    const edges = screen.getAllByTestId('edge').map((e) => e.textContent);
    expect(edges).toEqual([
      'self->neighbor:02:00:00:00:00:01:0|LLDP',
      'self->neighbor:02:00:00:00:00:02:1|',
    ]);
  });
});
