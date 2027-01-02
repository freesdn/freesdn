// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The picture of a map has the name of its site, and one that does not hold the whole map says so. */
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { toBlob } from 'html-to-image';
import { topologyApi } from '@/lib/api';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import { savedFiles } from '@/test-utils/savedFiles';
import { mapPicture } from '../mapPicture';
import TopologyPage from '../TopologyPage';

vi.mock('@xyflow/react', async () => ({
  ...(await vi.importActual<typeof import('@xyflow/react')>('@xyflow/react')),
  ReactFlow: () => <div className="react-flow" />,
}));
vi.mock('html-to-image', () => ({ toBlob: vi.fn() }));
vi.mock('../mapPicture', () => ({ mapPicture: vi.fn() }));
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, topologyApi: Object.fromEntries(Object.keys(actual.topologyApi).map((k) => [k, vi.fn()])) };
});
const api = vi.mocked(topologyApi);

beforeEach(() => {
  vi.mocked(mapPicture).mockReset().mockResolvedValue(new Blob(['whole']));
  vi.mocked(toBlob).mockReset().mockResolvedValue(new Blob(['view']));
  useSiteStore.setState({ selectedSiteId: 's1', sites: [{ id: 's1', name: 'Büro 北京' }] });
  api.getLayout.mockResolvedValue({ data: { positions: {}, zoom: 0, center_x: 0, center_y: 0 } } as never);
});
afterEach(() => vi.restoreAllMocks());

async function press(devices: number, truncated = false) {
  const nodes = Array.from({ length: devices }, (_, i) => ({
    id: `d${i}`, label: `d${i}`, device_type: 'switch', status: 'online', ip_address: null, mac_address: null, model: null,
    site_id: 's1', site_name: 'x', health_score: null, health_status: null, x: null, y: null, pinned: false, layer: null, metadata: {},
  }));
  api.getGraph.mockResolvedValue({ data: {
    nodes, edges: [], site_id: 's1', generated_at: 't1', truncated,
    stats: { total_nodes: devices, total_edges: 0, nodes_by_type: {}, nodes_by_status: {}, links_by_status: {}, orphan_count: 0 },
  } } as never);
  const saved = savedFiles();
  renderWithProviders(<TopologyPage />, { initialPath: '/topology' });
  await vi.waitFor(() => expect(document.querySelector('.react-flow')).not.toBeNull());
  await userEvent.click(screen.getByRole('button', { name: 'Export as PNG' }));
  return saved;
}

it('holds every device of the map', async () => {
  const saved = await press(20);
  const file = await saved.one();
  expect(file.name).toMatch(/^topology-Büro_北京-\d{4}-\d\d-\d\d\.png$/);
  expect(file.text).toBe('whole');
  expect(vi.mocked(mapPicture).mock.calls[0][1]).toHaveLength(20);
});

it('of a large map, which holds only the devices in view, says that it is a part', async () => {
  const saved = await press(200);
  expect((await saved.one()).name).toMatch(/-part\.png$/);
  expect(await screen.findByText('The picture shows the part of the map in view')).toBeInTheDocument();
});

it('of a map the server cut says that it is a part', async () => {
  const saved = await press(20, true);
  expect((await saved.one()).name).toMatch(/-part\.png$/);
});

it('that could not be made is said, and nothing is saved', async () => {
  vi.mocked(mapPicture).mockRejectedValue(new Error('empty'));
  const saved = await press(20);
  expect(await screen.findByText('The picture could not be made')).toBeInTheDocument();
  expect(saved.files).toEqual([]);
});
