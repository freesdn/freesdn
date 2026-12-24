// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Where the devices stand on the map. Every 30 s refetch put them back (a graph counted as new by its time), and a
 * chosen layout did nothing at a site with a saved one. "Save layout" sends the positions on screen, so it shows them.
 *
 * And the layout picker: it said "Auto layout" over every map and did nothing when that was chosen, changed its text
 * without a site or after an error, and a chosen layout nobody saved hid the saved one on the next visit.
 */
import { useState } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { QueryClient } from '@tanstack/react-query';
import { act, configure, fireEvent, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import TopologyPage from '../TopologyPage';
import { linkSpeed } from '../linkSpeed';
import { topologyApi } from '@/lib/api';
import { useAuthStore, type User as Account } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, topologyApi: Object.fromEntries(Object.keys(actual.topologyApi).map((k) => [k, vi.fn()])) };
});

// A whole page with dialogs: a busy machine needs more than the usual 5 s.
vi.setConfig({ testTimeout: 20_000 });
configure({ asyncUtilTimeout: 5000 });
const api = vi.mocked(topologyApi);

let clock = 0;
const node = (id: string, x: number) => ({
  id, label: id, device_type: 'switch', status: 'online', ip_address: null, mac_address: null, model: null, site_id: 's1',
  site_name: 'HQ', health_score: null, health_status: null, x, y: 0, pinned: false, layer: null, metadata: {},
});
const graph = (...nodes: ReturnType<typeof node>[]) => ({
  data: { nodes, edges: [], site_id: 's1', generated_at: `t${clock++}`, truncated: false, stats: { total_nodes: nodes.length, total_edges: 0, nodes_by_type: {}, nodes_by_status: {}, links_by_status: {}, orphan_count: 0 } },
});

beforeEach(() => {
  vi.clearAllMocks();
  useSiteStore.setState({ selectedSiteId: 's1', sites: [{ id: 's1', name: 'HQ' }] });
  api.getGraph.mockImplementation(async () => graph(node('a', 10), node('b', 20)) as never);
  api.getLayout.mockResolvedValue({ data: { positions: {}, zoom: 0, center_x: 0, center_y: 0 } } as never);
  api.autoLayout.mockImplementation(async () => graph(node('a', 111), node('b', 222)) as never);
  api.saveLayout.mockResolvedValue({ data: {} } as never);
});

type User = ReturnType<typeof userEvent.setup>;
function Leavable() {
  const [here, setHere] = useState(true);
  return <><button onClick={() => setHere(!here)}>leave or return</button>{here && <TopologyPage />}</>;
}
async function chooseLayout(user: User, shown = false) {
  // The app's cache, not the test one that forgets at once: a chosen layout is still in it after coming back.
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  if (!shown) renderWithProviders(<Leavable />, { initialPath: '/topology', queryClient });
  await waitFor(() => expect(document.querySelectorAll('.react-flow__node')).toHaveLength(2));
  await user.click(screen.getByRole('combobox', { name: /layout/i }));
  await user.click((await screen.findAllByRole('option')).pop()!);
  await waitFor(() => expect(api.autoLayout).toHaveBeenCalledTimes(1));
  await new Promise((r) => setTimeout(r, 200));
}
/** The x of each device as "Save layout" sends it. */
async function savedX(user: User) {
  await user.click(screen.getByRole('button', { name: 'Save layout' }));
  await waitFor(() => expect(api.saveLayout).toHaveBeenCalled());
  const { positions } = api.saveLayout.mock.lastCall![1] as { positions: Record<string, { x: number }> };
  return Object.fromEntries(Object.entries(positions).map(([id, p]) => [id, p.x]));
}
async function refresh(user: User) {
  const before = api.getGraph.mock.calls.length;
  await user.click(screen.getByRole('button', { name: /refresh/i }));
  await waitFor(() => expect(api.getGraph.mock.calls.length).toBeGreaterThan(before));
  await new Promise((r) => setTimeout(r, 200));
}

describe('topology positions', { timeout: 20_000 }, () => {
  it('a chosen layout moves the devices, also at a site with a saved layout', async () => {
    api.getLayout.mockResolvedValue({ data: { positions: { a: { x: 10, y: 0, pinned: true }, b: { x: 20, y: 0, pinned: true } }, zoom: 1, center_x: 0, center_y: 0 } } as never);
    const user = userEvent.setup();
    await chooseLayout(user);
    expect(await savedX(user)).toEqual({ a: 111, b: 222 });
  });

  it('a refetch leaves the devices where they are and places a new one', async () => {
    const user = userEvent.setup();
    await chooseLayout(user);
    api.getGraph.mockImplementation(async () => graph(node('a', 10), node('b', 20), node('c', 30)) as never);
    await refresh(user);
    await waitFor(() => expect(document.querySelectorAll('.react-flow__node')).toHaveLength(3));
    expect(await savedX(user)).toEqual({ a: 111, b: 222, c: 30 });
  });

  it('a layout chosen after coming back to the page moves the devices too', async () => {
    const user = userEvent.setup();
    await chooseLayout(user);
    const leave = screen.getByRole('button', { name: 'leave or return' });
    await user.click(leave);
    await user.click(leave);
    api.autoLayout.mockClear();
    api.autoLayout.mockImplementation(async () => graph(node('a', 333), node('b', 444)) as never);
    await chooseLayout(user, true);
    expect(await savedX(user)).toEqual({ a: 333, b: 444 });
  });

  it('turning the health marks off leaves the devices where they are', async () => {
    const user = userEvent.setup();
    await chooseLayout(user);
    await user.click(screen.getByRole('switch', { name: /health/i }));
    await waitFor(() => expect(api.getGraph).toHaveBeenLastCalledWith({ site_id: 's1', include_health: false }));
    await new Promise((r) => setTimeout(r, 200));
    expect(await savedX(user)).toEqual({ a: 111, b: 222 });
  });

  const SAVED = { data: { positions: { a: { x: 10, y: 0, pinned: true }, b: { x: 20, y: 0, pinned: true } }, zoom: 1, center_x: 0, center_y: 0 } };
  const picker = () => screen.getByRole('combobox', { name: /layout/i });
  async function openMap() {
    const user = userEvent.setup();
    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    renderWithProviders(<Leavable />, { initialPath: '/topology', queryClient });
    await waitFor(() => expect(document.querySelectorAll('.react-flow__node')).toHaveLength(2));
    const pick = async (name: string) => {
      await user.click(picker());
      await user.click(await screen.findByRole('option', { name }));
    };
    return { user, pick };
  }

  it('does not call a saved layout "Auto layout", and can go back to that one', async () => {
    api.getLayout.mockResolvedValue(SAVED as never);
    const { user, pick } = await openMap();
    await waitFor(() => expect(picker()).toHaveTextContent('Custom layout'));
    await pick('Auto layout');
    await waitFor(() => expect(picker()).toHaveTextContent('Auto layout'));
    expect(api.autoLayout.mock.calls).toEqual([['s1', 'auto']]);
    expect(await savedX(user)).toEqual({ a: 111, b: 222 });
  });

  it('names a map with a moved device a custom one, and keeps the device there', async () => {
    const { user, pick } = await openMap();
    expect(picker()).toHaveTextContent('Auto layout');
    const device = document.querySelector('.react-flow__node') as HTMLElement;
    fireEvent.keyDown(device, { key: 'Enter' });
    fireEvent.keyDown(device, { key: 'ArrowRight' });
    await waitFor(() => expect(picker()).toHaveTextContent('Custom layout'));
    await refresh(user);
    expect((await savedX(user)).a).toBeGreaterThan(10);
    await pick('Auto layout');
    await waitFor(() => expect(picker()).toHaveTextContent('Auto layout'));
    expect((await savedX(user)).a).toBe(111);
  });

  it('goes back to the layout on the map when the chosen one fails', async () => {
    api.autoLayout.mockRejectedValue(new Error('Too many devices'));
    const { pick } = await openMap();
    await pick('Hierarchical');
    expect(await screen.findByText('Too many devices')).toBeInTheDocument();
    expect(picker()).toHaveTextContent('Auto layout');
  });

  it('offers no layout without a site: one is computed for a site', async () => {
    useSiteStore.setState({ selectedSiteId: null });
    await openMap();
    expect(picker()).toBeDisabled();
    expect(picker()).toHaveAttribute('title', 'Select a site to choose a layout');
  });

  it('shows the saved layout again after a visit that chose another and did not save it', async () => {
    api.getLayout.mockResolvedValue(SAVED as never);
    const { user, pick } = await openMap();
    await pick('Hierarchical');
    await waitFor(() => expect(picker()).toHaveTextContent('Hierarchical'));
    const leave = screen.getByRole('button', { name: 'leave or return' });
    await user.click(leave);
    await user.click(leave);
    await waitFor(() => expect(document.querySelectorAll('.react-flow__node')).toHaveLength(2));
    expect(picker()).toHaveTextContent('Custom layout');
    expect(await savedX(user)).toEqual({ a: 10, b: 20 });
  });

  it('shows the layout of the site, not the places from the map of all sites', async () => {
    api.getGraph.mockImplementation(async (params) => (params?.site_id ? graph(node('a', 10), node('b', 20)) : graph(node('a', 700), node('b', 800))) as never);
    const { user } = await openMap();
    for (const site of [null, 's1']) {
      act(() => useSiteStore.setState({ selectedSiteId: site }));
      await new Promise((r) => setTimeout(r, 200));
    }
    expect(await savedX(user)).toEqual({ a: 10, b: 20 });
  });

  it('does not call a map that could not be read empty', async () => {
    api.getGraph.mockRejectedValue(new Error('Server is starting'));
    renderWithProviders(<TopologyPage />, { initialPath: '/topology' });
    expect((await screen.findAllByRole('alert')).length).toBeGreaterThan(0);
    expect(screen.queryByText(/No topology/i)).toBeNull();
    // Once, on the map: the line above the toolbar is for a map that could not be read again.
    expect(screen.queryByText(/Failed to load topology data/)).toBeNull();
  });
});

// The server sends 500 devices at most: phones without their switch looked like the whole network.
it('says that the map does not hold every device', async () => {
  const cut = graph(node('a', 10), node('b', 20));
  Object.assign(cut.data, { truncated: true, max_nodes: 1500 });
  api.getGraph.mockResolvedValue(cut as never);
  renderWithProviders(<TopologyPage />, { initialPath: '/topology' });
  expect(await screen.findByText(/Not every device is on this map. It holds 1,500 at most/)).toBeInTheDocument();
  expect(screen.getByText('2+')).toBeInTheDocument();
});

it('says nothing of the kind about a whole map, or of a server that does not tell', async () => {
  const older = graph(node('a', 10), node('b', 20));
  delete (older.data as { truncated?: boolean }).truncated;
  api.getGraph.mockResolvedValue(older as never);
  renderWithProviders(<TopologyPage />, { initialPath: '/topology' });
  expect(await screen.findByText('Devices')).toBeInTheDocument();
  expect(screen.queryByText(/Not every device/)).toBeNull();
});

describe('link speed', () => {
  it.each([
    ['10 Gbps', 10_000, '10G'], ['1Gbps', 1000, '1G'], ['2.5G', 2500, '2.5G'], ['100 Mbps', 100, '100M'],
    ['1000', 1000, '1G'], ['100M', 100, '100M'], ['unknown', 0, 'unknown'], ['', 0, ''],
  ])('%s', (text, mbps, label) => {
    expect(linkSpeed(text)).toEqual({ mbps, label });
  });
  it('has nothing for a link without a speed', () => expect(linkSpeed(null)).toEqual({ mbps: 0, label: '' }));
});

it('lets an account that may only look choose a layout, not save one', async () => {
  const before = useAuthStore.getState().user;
  useAuthStore.setState({ user: { id: 'u-1', email: 'viewer@example.com', is_superuser: false, permissions: ['device:read'] } as unknown as Account });
  try {
    renderWithProviders(<TopologyPage />, { initialPath: '/topology' });
    expect(await screen.findByRole('button', { name: 'Save layout' })).toBeDisabled();
    expect(screen.getByRole('combobox', { name: /layout/i })).toBeEnabled();
    expect(screen.getByText('Your access lets you view this page, but not change anything on it.')).toBeInTheDocument();
  } finally {
    useAuthStore.setState({ user: before });
  }
});
