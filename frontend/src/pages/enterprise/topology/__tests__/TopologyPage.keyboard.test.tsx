// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The map without a mouse. Enter only selected a device: its panel, and the reboot in it, opened with a click alone.
 * Backspace took the selected device off the map, also while its panel was open, and "Save layout" then left it out.
 * And in full screen the panel opened behind the map, where nobody could see it.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, configure, fireEvent, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { ReactFlowProps } from '@xyflow/react';

import TopologyPage from '../TopologyPage';
import { topologyApi } from '@/lib/api';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, topologyApi: Object.fromEntries(Object.keys(actual.topologyApi).map((k) => [k, vi.fn()])) };
});

const flow = vi.hoisted(() => ({ props: {} as ReactFlowProps }));
vi.mock('@xyflow/react', async () => {
  const actual = await vi.importActual<typeof import('@xyflow/react')>('@xyflow/react');
  return { ...actual, ReactFlow: (props: ReactFlowProps) => { flow.props = props; return <actual.ReactFlow {...props} />; } };
});

vi.setConfig({ testTimeout: 20_000 });
configure({ asyncUtilTimeout: 5000 });
const api = vi.mocked(topologyApi);

const node = (id: string, x: number, more = {}) => ({
  id, label: id, device_type: 'switch', status: 'online', ip_address: null, mac_address: null, model: null, site_id: 's1',
  site_name: 'HQ', health_score: null, health_status: null, x, y: 0, pinned: false, layer: null, metadata: {}, ...more,
});

beforeEach(() => {
  vi.clearAllMocks();
  useSiteStore.setState({ selectedSiteId: 's1', sites: [{ id: 's1', name: 'HQ' }] });
  api.getGraph.mockResolvedValue({
    data: {
      nodes: [node('core-1', 10), node('core-2', 20, { status: 'offline', layer: 'distribution' })],
      edges: [{ id: 'e1', source_id: 'core-1', target_id: 'core-2', source_port: '1', target_port: '2', speed: null, status: 'up', link_type: 'lldp', discovered_via: null }],
      site_id: 's1', generated_at: 't', truncated: false,
      stats: { total_nodes: 2, total_edges: 1, nodes_by_type: {}, nodes_by_status: {}, links_by_status: {}, orphan_count: 0 },
    },
  } as never);
  api.getLayout.mockResolvedValue({ data: null } as never);
  api.saveLayout.mockResolvedValue({ data: {} } as never);
});

const devices = () => [...document.querySelectorAll<HTMLElement>('.react-flow__node')];
async function openMap() {
  renderWithProviders(<TopologyPage />, { initialPath: '/topology' });
  await waitFor(() => expect(devices()).toHaveLength(2));
  return userEvent.setup();
}

describe('the map by keyboard', () => {
  it('opens the panel of a device with Enter', async () => {
    const user = await openMap();
    act(() => devices()[0].focus());
    await user.keyboard('{Enter}');
    expect(await screen.findByRole('dialog')).toHaveTextContent('core-1');
  });

  it('selects a device with Space, to move it with the arrow keys', async () => {
    const user = await openMap();
    act(() => devices()[0].focus());
    await user.keyboard(' ');
    expect(screen.queryByRole('dialog')).toBeNull();
    await user.keyboard('{ArrowRight}');
    await waitFor(() => expect(screen.getByRole('combobox', { name: /layout/i })).toHaveTextContent('Custom layout'));
  });

  it('never takes a device off the map', async () => {
    const user = await openMap();
    fireEvent.click(devices()[0]);
    await screen.findByRole('dialog');
    await user.keyboard('{Backspace}');
    await new Promise((r) => setTimeout(r, 300));
    expect(devices()).toHaveLength(2);
  });

  it('offers a device to click or select, and no link, since a link opens nothing', async () => {
    await openMap();
    expect(devices()[0]).toHaveClass('selectable');
    // Without a layout engine no link is drawn, so this reads what the map is given.
    const { edges, defaultEdgeOptions, edgesFocusable } = flow.props;
    expect(edges).toHaveLength(1);
    expect({ ...defaultEdgeOptions, ...edges![0] }).toHaveProperty('selectable', false);
    expect(edgesFocusable).toBe(false);
  });

  it('names a device with its kind and state, and says what the keys do', async () => {
    await openMap();
    expect(devices()[1]).toHaveAttribute('aria-label', 'core-2, Switch, Offline');
    const told = document.getElementById(devices()[1].getAttribute('aria-describedby')!)!;
    expect(told).toHaveTextContent('Press Enter to open the device. Press Space to select it, then move it with the arrow keys.');
  });
});

describe('the map in full screen', () => {
  afterEach(() => {
    Object.defineProperty(document, 'fullscreenElement', { configurable: true, value: null });
  });

  it('leaves full screen to show the panel of a device', async () => {
    await openMap();
    const exit = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(document, 'fullscreenElement', { configurable: true, value: document.body });
    Object.defineProperty(document, 'exitFullscreen', { configurable: true, value: exit });
    fireEvent.click(devices()[0]);
    expect(await screen.findByRole('dialog')).toHaveTextContent('core-1');
    expect(exit).toHaveBeenCalledTimes(1);
  });
});

it('says that a layout was saved', async () => {
  const user = await openMap();
  await user.click(screen.getByRole('button', { name: 'Save layout' }));
  expect(await screen.findByText('Layout saved')).toBeInTheDocument();
});

it('says from when the map is when it could not be read again', async () => {
  const user = await openMap();
  api.getGraph.mockRejectedValue(new Error('Server is starting'));
  await user.click(screen.getByRole('button', { name: /refresh/i }));
  expect(await screen.findByText(/Could not refresh. This is what was read/)).toBeInTheDocument();
  expect(devices()).toHaveLength(2);
});
