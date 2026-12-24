// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Reads that the server refuses to a role. The pages asked for them all the same and showed the refusal as a failure:
 * every operator and viewer had "Some data failed to load" on the dashboard, for the version number alone. Such a read
 * is not asked, and what it would fill is not there. The server here answers as the real one: 403 without the right.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { cameras, demoCameras } from '@/demo/fixtures';
import { demoIds } from '@/demo/identity';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { useDashboardLayoutStore } from '@/stores/dashboardLayoutStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import { signInAs } from '@/pages/voip/__tests__/viewOnly';
import CameraDetailPage from '@/pages/cameras/CameraDetailPage';
import DashboardPage from '@/pages/dashboard/DashboardPage';
import DeviceDetailPage from '@/pages/devices/DeviceDetailPage';
import GatewayPage from '@/pages/gateway/GatewayPage';
import SiteDetailPage from '@/pages/sites/SiteDetailPage';
import SwitchesPage from '@/pages/switches/SwitchesPage';

vi.setConfig({ testTimeout: 30_000 });

/** What backend/app/core/dependencies.py gives the two roles, as far as these pages ask for it. */
const VIEWER = [
  'alert:read', 'analytics:read', 'cameras.view', 'cameras.playback', 'controller:read', 'device:read', 'firewall.view',
  'firewall:read', 'gateway.view', 'network.view', 'network:read', 'site:read', 'vpn:read',
];
const OPERATOR = [...VIEWER, 'agent:read', 'cameras.ptz', 'device:update', 'discovery:run', 'gateway.drift'];
const RIGHTS: [RegExp, string][] = [
  [/^\/system\/info/, 'settings:read'],
  [/^\/analytics\//, 'analytics:read'],
  [/^\/firewall\/drift\//, 'gateway.drift'],
  [/^\/agents(\/|$|\?)/, 'agent:read'],
  [/^\/cameras\/nvrs(\/|$|\?)/, 'cameras.nvr'],
  [/^\/cameras\/[^/]+\/image$/, 'cameras.manage'],
  [/^\/cameras\/[^/]+\/ptz\//, 'cameras.ptz'],
];
const DEVICE = 'd-nvr';
const WAIT = { timeout: 15_000 };

const oldAdapter = api.defaults.adapter;
const oldAuth = useAuthStore.getState();
let refused: string[];
let failing: RegExp | null;

beforeEach(() => {
  refused = [];
  failing = null;
  useSiteStore.setState({ selectedSiteId: null });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const url = String(config.url);
    const make = (data: unknown, status: number) => ({ config, data, status, statusText: '', headers: {} }) as AxiosResponse;
    const answer = (status: number, message: string) =>
      Object.assign(new Error(message), { isAxiosError: true, config, response: make({ error: { code: status, message } }, status) });
    const right = RIGHTS.find(([path]) => path.test(url))?.[1];
    if (right && !useAuthStore.getState().hasPermission(right)) {
      refused.push(url);
      throw answer(403, `Missing permissions: ${right}`);
    }
    if (failing?.test(url)) throw answer(500, 'The server failed');
    if (url.endsWith(`/devices/${DEVICE}`)) {
      return make({ id: DEVICE, name: 'Recorder East', device_type: 'nvr', external_id: 'nvr:r-1', status: 'online', site_id: demoIds.hq, metadata: {}, capabilities: {} }, 200);
    }
    return demoAxiosAdapter(config);
  };
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useAuthStore.setState(oldAuth);
  useSiteStore.setState({ selectedSiteId: null });
  useDashboardLayoutStore.setState({ enabledWidgets: null, isCustomizing: false });
});

const NOTE = 'Some data failed to load. Results may be incomplete.';
const settled = () => new Promise((done) => setTimeout(done, 1500));

it.each([['viewer', VIEWER], ['operator', OPERATOR]])('dashboard: no failure for role %s', async (role, permissions) => {
  signInAs(role, permissions);
  renderWithProviders(<DashboardPage />);
  expect(await screen.findByText('Active alerts', undefined, WAIT)).toBeInTheDocument();
  await settled();
  expect(screen.queryByText(NOTE)).toBeNull();
  expect(refused).toEqual([]);
});

it('dashboard: a widget whose read is refused gives the reason, and that is no failure', async () => {
  signInAs('custom', ['device:read', 'site:read', 'cameras.view']);
  useDashboardLayoutStore.setState({ enabledWidgets: ['top-cpu'] });
  renderWithProviders(<DashboardPage />);
  expect(await screen.findByText('Missing permissions: analytics:read', undefined, WAIT)).toBeInTheDocument();
  expect(screen.queryByText(NOTE)).toBeNull();
});

it('dashboard: a read that failed is still told', async () => {
  signInAs('org_admin', ['*']);
  failing = /^\/system\/info/;
  renderWithProviders(<DashboardPage />);
  expect(await screen.findByText(NOTE, undefined, WAIT)).toBeInTheDocument();
});

it('orchestration: a viewer has no drift part, an operator has', async () => {
  const at = (tab: string) => renderWithProviders(<GatewayPage />, {
    initialPath: `/firewall/orchestration${tab}`, routePath: '/firewall/orchestration/*',
  });
  signInAs('viewer', VIEWER);
  const page = at('/drift');
  // A link to the tab opens the first one.
  expect(await screen.findByRole('button', { name: /VLAN templates/i }, WAIT)).toBeInTheDocument();
  await settled();
  expect(refused).toEqual([]);
  expect(screen.queryByRole('tab', { name: /Drift/ })).toBeNull();
  expect(screen.queryByText('Drift summary')).toBeNull();
  expect(screen.queryByRole('alert')).toBeNull();
  page.unmount();
  signInAs('operator', OPERATOR);
  at('');
  expect(await screen.findByRole('tab', { name: /Drift/ }, WAIT)).toBeInTheDocument();
  expect(await screen.findByText('Drift summary', undefined, WAIT)).toBeInTheDocument();
});

it('site: a viewer has no part about agents, an operator has', async () => {
  const at = (tab: string) => renderWithProviders(<SiteDetailPage />, {
    initialPath: `/sites/${demoIds.hq}${tab}`, routePath: '/sites/:siteId/:tab?',
  });
  signInAs('viewer', VIEWER);
  const page = at('/agent');
  expect(await screen.findByRole('tab', { name: 'Overview' }, WAIT)).toHaveAttribute('aria-selected', 'true');
  await settled();
  expect(refused).toEqual([]);
  expect(screen.queryByRole('tab', { name: /^Agent/ })).toBeNull();
  expect(screen.queryByText('Agent status')).toBeNull();
  page.unmount();
  signInAs('operator', OPERATOR);
  at('');
  expect(await screen.findByRole('tab', { name: /^Agent/ }, WAIT)).toBeInTheDocument();
  expect(screen.getByText('Agent status')).toBeInTheDocument();
});

it('camera: the picture settings are there for who may read them', async () => {
  const at = (tab: string) => renderWithProviders(<CameraDetailPage />, {
    initialPath: `/cameras/${cameras[0].id}${tab}`, routePath: '/cameras/:id/:tab?',
  });
  signInAs('operator', OPERATOR);
  const page = at('/image');
  await screen.findByRole('tab', { name: /Recordings/ }, WAIT);
  await settled();
  expect(screen.queryByRole('tab', { name: /Image/ })).toBeNull();
  expect(refused).toEqual([]);
  page.unmount();
  signInAs('site_admin', [...OPERATOR, 'cameras.*', 'settings:read']);
  at('');
  expect(await screen.findByRole('tab', { name: /Image/ }, WAIT)).toBeInTheDocument();
});

it('camera: patrols are listed for who may move the camera', async () => {
  const lobby = demoCameras.find((c) => c.has_ptz && c.status === 'online')!;
  const at = () => renderWithProviders(<CameraDetailPage />, { initialPath: `/cameras/${lobby.id}/ptz`, routePath: '/cameras/:id/:tab?' });
  signInAs('viewer', VIEWER);
  const page = at();
  expect(await screen.findByRole('tab', { name: /PTZ/ }, WAIT)).toHaveAttribute('aria-selected', 'true');
  await settled();
  expect(refused).toEqual([]);
  expect(screen.queryByText('PTZ tours')).toBeNull();
  page.unmount();
  signInAs('operator', OPERATOR);
  at();
  expect(await screen.findByText('PTZ tours', undefined, WAIT)).toBeInTheDocument();
});

it.each([['viewer', false, VIEWER], ['operator', true, OPERATOR]])('switches: a %s is led to discovery: %s', async (role, led, permissions) => {
  signInAs(role, permissions);
  renderWithProviders(<SwitchesPage />, { initialPath: '/switches', routePath: '/switches' });
  await screen.findByRole('button', { name: /Export/ }, WAIT);
  await waitFor(() => expect(screen.queryAllByRole('button', { name: 'Add switch' })).toHaveLength(led ? 1 : 0));
});

it('device: a recorder links to its page only for who may open that', async () => {
  const at = () => renderWithProviders(<DeviceDetailPage />, { initialPath: `/devices/${DEVICE}`, routePath: '/devices/:deviceId/:tab?' });
  signInAs('operator', OPERATOR);
  const page = at();
  expect((await screen.findAllByText('Recorder East', undefined, WAIT)).length).toBeGreaterThan(0);
  expect(screen.queryByRole('link', { name: /NVR/ })).toBeNull();
  page.unmount();
  signInAs('site_admin', [...OPERATOR, 'cameras.*']);
  at();
  expect(await screen.findByRole('link', { name: /NVR/ }, WAIT)).toHaveAttribute('href', '/cameras/nvrs/r-1');
});
