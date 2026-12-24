// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The dashboard kept its cameras, sites and counts under names of its own, which no add or remove refreshed: after
 * the first camera was added, it went on saying that there are none for up to a minute (2026-12-23).
 */
import { afterEach, beforeEach, expect, it, vi, type Mock } from 'vitest';
import { act, screen, waitFor } from '@testing-library/react';
import { analyticsApi, camerasApi } from '@/lib/api';
import { forgetDeviceLists } from '@/lib/api/deviceLists';
import { everySite } from '@/lib/api/everyRow';
import DashboardPage from '@/pages/dashboard/DashboardPage';
import { useDashboardLayoutStore } from '@/stores/dashboardLayoutStore';
import { useSiteStore } from '@/stores/siteStore';
import { makeTestQueryClient, renderWithProviders } from '@/test-utils';

vi.setConfig({ testTimeout: 20_000 });

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  const answer = (data: unknown) => vi.fn(() => Promise.resolve({ data }));
  return {
    ...actual,
    analyticsApi: { getDashboardSummary: vi.fn(), getEnterpriseAnalytics: answer({}), getAlerts: answer({ items: [], total: 0 }) },
    systemApi: { getHealth: answer({ status: 'ok', checks: [] }), getInfo: answer({}) },
    camerasApi: { getAll: vi.fn() },
    enterpriseApi: { getOrgHealth: answer({}) },
    alertRulesApi: { listAlerts: answer({ alerts: [], total: 0 }) },
  };
});
vi.mock('@/lib/api/everyRow', async (original) => ({ ...(await original<object>()), everySite: vi.fn() }));

const cameras = camerasApi.getAll as Mock;
const summary = analyticsApi.getDashboardSummary as Mock;
const sites = everySite as Mock;

beforeEach(() => {
  useSiteStore.setState({ selectedSiteId: null });
  useDashboardLayoutStore.setState({ enabledWidgets: ['camera-preview'] });
  cameras.mockReset().mockResolvedValue({ data: { items: [], total: 0 } });
  sites.mockReset().mockResolvedValue({ items: [], total: 0 });
  summary.mockReset().mockResolvedValue({ data: { total_sites: 1, total_devices: 2, devices_online: 2, recent_alerts: [] } });
});
afterEach(() => { useDashboardLayoutStore.setState({ enabledWidgets: null, isCustomizing: false }); });

async function show() {
  const queryClient = makeTestQueryClient();
  renderWithProviders(<DashboardPage />, { queryClient });
  expect(await screen.findByText('2/2')).toBeInTheDocument();
  await waitFor(() => expect(sites).toHaveBeenCalledTimes(1));
  return queryClient;
}

it('shows a camera as soon as it was added', async () => {
  const queryClient = await show();
  expect(screen.queryByText('Lobby East')).toBeNull();
  cameras.mockResolvedValue({ data: { items: [{ id: 'cam-1', name: 'Lobby East', status: 'online' }], total: 1 } });
  // What the camera pages and the live events do after a change.
  act(() => { void queryClient.invalidateQueries({ queryKey: ['cameras'] }); });
  expect((await screen.findAllByText('Lobby East')).length).toBeGreaterThan(0);
});

it('reads its sites again after one was added', async () => {
  const queryClient = await show();
  act(() => { void queryClient.invalidateQueries({ queryKey: ['sites'] }); });
  await waitFor(() => expect(sites).toHaveBeenCalledTimes(2));
});

it('counts a device as soon as it was added', async () => {
  const queryClient = await show();
  summary.mockResolvedValue({ data: { total_sites: 1, total_devices: 3, devices_online: 3, recent_alerts: [] } });
  act(() => forgetDeviceLists(queryClient));
  expect(await screen.findByText('3/3')).toBeInTheDocument();
});
