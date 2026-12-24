// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * SORT E1002 (wizard test, 2026-12-23): with the camera module off, the default after the setup, the dashboard asked
 * for cameras all the same, was refused and said "Some data failed to load" on the first page of a new install.
 */
import { afterEach, beforeEach, expect, it, vi, type Mock } from 'vitest';
import { act, screen, waitFor } from '@testing-library/react';
import DashboardPage from '@/pages/dashboard/DashboardPage';
import { camerasApi } from '@/lib/api';
import { useDashboardLayoutStore } from '@/stores/dashboardLayoutStore';
import { useModuleStore } from '@/stores/moduleStore';
import { renderWithProviders } from '@/test-utils';

vi.setConfig({ testTimeout: 20_000 });

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  const answer = (data: unknown) => vi.fn(() => Promise.resolve({ data }));
  return {
    ...actual,
    analyticsApi: {
      getDashboardSummary: answer({ total_sites: 1, total_devices: 2, devices_online: 2, recent_alerts: [] }),
      getEnterpriseAnalytics: answer({}),
      getAlerts: answer({ items: [], total: 0 }),
    },
    systemApi: { getHealth: answer({ status: 'ok', checks: [] }), getInfo: answer({}) },
    camerasApi: { getAll: vi.fn() },
    enterpriseApi: { getOrgHealth: answer({}) },
    alertRulesApi: { listAlerts: answer({ alerts: [], total: 0 }) },
  };
});
vi.mock('@/lib/api/everyRow', async (original) => ({ ...(await original<object>()), everySite: vi.fn().mockResolvedValue({ items: [], total: 0 }) }));

const getCameras = camerasApi.getAll as Mock;
const refused = (status: number, type?: string) =>
  ({ isAxiosError: true, response: { status, data: { error: { code: status, type, message: "The 'cameras' module is disabled for this organization." } } } });
const start = useModuleStore.getState();
const modules = (cameras: boolean) => {
  useModuleStore.getState().setOrgModules([
    { module_id: 'network', is_enabled: true, settings: {} },
    { module_id: 'cameras', is_enabled: cameras, settings: {} },
  ]);
  useModuleStore.getState().markLoaded();
};

beforeEach(() => {
  getCameras.mockReset().mockResolvedValue({ data: { items: [{ id: 'cam-1', name: 'Lobby East', status: 'online' }], total: 1 } });
  useDashboardLayoutStore.setState({ enabledWidgets: ['camera-preview', 'alerts'] });
});
afterEach(() => {
  useModuleStore.setState(start, true);
  useDashboardLayoutStore.setState({ enabledWidgets: null, isCustomizing: false });
});

const failureNote = 'Some data failed to load. Results may be incomplete.';

it('asks for no cameras and shows nothing of them while their module is off', async () => {
  modules(false);
  renderWithProviders(<DashboardPage />);
  expect(await screen.findByText('Active alerts')).toBeInTheDocument();
  expect(await screen.findByText('2/2')).toBeInTheDocument();
  expect(getCameras).not.toHaveBeenCalled();
  expect(screen.queryByText('Camera overview')).toBeNull();
  expect(screen.queryByText('Cameras')).toBeNull();
  expect(screen.queryByText(failureNote)).toBeNull();
  // Its place is kept for the day the module is on.
  expect(useDashboardLayoutStore.getState().enabledWidgets).toContain('camera-preview');
});

it('takes a refusal for "not here" when it did not know yet, and shows the cameras once the module is on', async () => {
  getCameras.mockRejectedValue(refused(403, 'module_disabled'));
  renderWithProviders(<DashboardPage />);
  expect(await screen.findByText('2/2')).toBeInTheDocument();
  await waitFor(() => expect(screen.queryByText('Camera overview')).toBeNull(), { timeout: 5000 });
  expect(getCameras).toHaveBeenCalled();
  expect(screen.queryByText(failureNote)).toBeNull();
  act(() => modules(false));
  getCameras.mockResolvedValue({ data: { items: [{ id: 'cam-1', name: 'Lobby East', status: 'online' }], total: 1 } });
  act(() => modules(true));
  expect((await screen.findAllByText('Lobby East', undefined, { timeout: 5000 })).length).toBeGreaterThan(0);
});

it('still says so when the cameras could not be read', async () => {
  modules(true);
  getCameras.mockRejectedValue(refused(502));
  renderWithProviders(<DashboardPage />);
  expect(await screen.findByText(failureNote, undefined, { timeout: 5000 })).toBeInTheDocument();
  expect(screen.getByText('Camera overview')).toBeInTheDocument();
});
