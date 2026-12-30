// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** While the summary loads the page said "0% Critical", 0 clients and 0 VLANs; and each unknown type had its own "Other". */
import { beforeEach, expect, it, vi } from 'vitest';
import { configure, screen } from '@testing-library/react';

import NetworkDashboardPage from '../NetworkDashboardPage';
import { networkApi } from '@/lib/api';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, networkApi: { ...actual.networkApi, summary: { get: vi.fn() }, topology: { get: vi.fn() } } };
});

configure({ asyncUtilTimeout: 5000 });
const summary = vi.mocked(networkApi.summary.get);

beforeEach(() => {
  vi.clearAllMocks();
  useSiteStore.setState({ selectedSiteId: null });
  vi.mocked(networkApi.topology.get).mockReturnValue(new Promise(() => {}) as never);
});

it('claims nothing while the summary loads', async () => {
  summary.mockReturnValue(new Promise(() => {}) as never);
  renderWithProviders(<NetworkDashboardPage />, { initialPath: '/network' });
  expect(await screen.findByText('Quick access')).toBeInTheDocument();
  expect(document.body).not.toHaveTextContent('0%');
  expect(screen.queryByText('0')).toBeNull();
  expect(screen.queryByText('Critical')).toBeNull();
  expect(screen.queryByText(/No topology data/i)).toBeNull();
});

it('says why the summary could not be read', async () => {
  summary.mockRejectedValue(Object.assign(new Error('Request failed'), { isAxiosError: true, response: { status: 503, data: { detail: 'The database is in maintenance.' } } }));
  renderWithProviders(<NetworkDashboardPage />, { initialPath: '/network' });
  expect(await screen.findByText('The database is in maintenance.')).toBeInTheDocument();
});

it('does not call a network without devices critical', async () => {
  summary.mockResolvedValue({ data: {
    devices: { total: 0, online: 0, offline: 0, by_type: {} },
    clients: { total: 0, online: 0, wired: 0, wireless: 0, blocked: 0 }, total_vlans: 0, total_wifi_networks: 0,
  } } as never);
  renderWithProviders(<NetworkDashboardPage />, { initialPath: '/network' });
  expect(await screen.findByText('Network health')).toBeInTheDocument();
  expect(screen.queryByText('Critical')).toBeNull();
});

it('adds the unknown device types up in one row', async () => {
  summary.mockResolvedValue({ data: {
    devices: { total: 9, online: 9, offline: 0, by_type: { switch: 2, camera: 3, nvr: 4 } },
    clients: { total: 5, online: 5, wired: 5, wireless: 0, blocked: 0 }, total_vlans: 1, total_wifi_networks: 1,
  } } as never);
  renderWithProviders(<NetworkDashboardPage />, { initialPath: '/network' });
  const other = await screen.findAllByText('Other');
  expect(other).toHaveLength(1);
  expect(other[0].closest('.justify-between')).toHaveTextContent('7');
});
