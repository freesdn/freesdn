// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * An ONVIF recorder never says whether a camera is online, and its cameras were shown as plainly "Online" (E1563). Each
 * place that shows the state says that it is not reported. "Offline" stays: the recorder no longer lists that camera.
 */
import type { AxiosResponse } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { CameraLiveViewModal } from '@/components/cameras/CameraLiveViewModal';
import CameraHealthPanel from '@/components/cameras/CameraHealthPanel';
import { CameraWall } from '@/components/cameras/wall/CameraWall';
import { WallCameraSidebar } from '@/components/cameras/wall/WallCameraSidebar';
import { mapToWallCameras } from '@/components/cameras/wall/mapToWallCamera';
import { CameraPreviewWidget } from '@/components/dashboard/CameraPreviewWidget';
import { api } from '@/lib/api/client';
import { shownCameraStatus } from '@/lib/cameraStatus';
import * as csv from '@/lib/csv';
import { useAuthStore, type User } from '@/stores/authStore';
import { useDashboardLayoutStore } from '@/stores/dashboardLayoutStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import CameraDetailPage from '../CameraDetailPage';
import CamerasPage from '../CamerasPage';
import MultiPlaybackPage from '../MultiPlaybackPage';
import NVRDetailPage from '../NVRDetailPage';
import DashboardPage from '../../dashboard/DashboardPage';

vi.setConfig({ testTimeout: 30_000 });
vi.mock('@/hooks/useWebSocket', () => ({ useWebSocket: () => ({}) }));

const WHY = 'This recorder does not report whether a camera is online.';
const NVR = '3c4d5e6f-1111-4222-8333-444455556666';
const GATE = '0f6c1a52-6d1e-4a4b-9b55-1d2f3c4b5a69';
type Reports = boolean | null | undefined;
const recorder = (reports: Reports) => ({ id: NVR, name: 'Yard recorder', reports_camera_status: reports });
const camera = (name: string, status: string, reports: Reports) => ({
  id: name === 'Gate' ? GATE : name, name, status, site_id: 's1', vendor: 'onvif', nvr_id: NVR, nvr: recorder(reports), has_ptz: false, has_audio: false, channel_id: 1,
});
let cameras: ReturnType<typeof camera>[] = [];
let reports: Reports;
let live: unknown = null;
const oldAdapter = api.defaults.adapter;

beforeEach(() => {
  live = null;
  reports = false;
  cameras = [camera('Gate', 'online', false), camera('Shed', 'offline', false)];
  useAuthStore.setState({
    user: { id: 'u', username: 'u', organization_id: 'o', role: 'admin', is_active: true, permissions: ['*'], roles: ['admin'] } as unknown as User,
    isAuthenticated: true,
  });
  useSiteStore.setState({ selectedSiteId: 's1' });
  api.defaults.adapter = async (config) => {
    const path = String(config.url).replace(/\/$/, '');
    const reply = (data: unknown, status = 200) => ({ config, data, status, statusText: String(status), headers: {} }) as AxiosResponse;
    if (path.endsWith('/channel-status')) {
      if (live) return reply({ channels: live });
      throw Object.assign(new Error('501'), { isAxiosError: true, config, response: reply({ detail: 'This recorder does not offer channel status' }, 501) });
    }
    if (path === '/cameras') return reply({ items: cameras, total: cameras.length });
    if (path === `/cameras/nvrs/${NVR}`) return reply({ ...recorder(reports), status: 'online', vendor: 'onvif', ip_address: '192.0.2.40', port: 80 });
    if (path === `/cameras/nvrs/${NVR}/channels`) return reply({ items: cameras.map(({ nvr: _nvr, ...c }) => c), total: cameras.length });
    const one = cameras.find((c) => path === `/cameras/${c.id}`);
    return reply(one ?? { items: [], total: 0 });
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

it('changes "online" only, and only where the recorder is known not to say it', () => {
  const shown = (status: string, r: Reports) => shownCameraStatus({ status, nvr: { reports_camera_status: r } });
  expect(shown('online', false)).toBe('not_reported');
  for (const r of [true, null, undefined]) expect(shown('online', r)).toBe('online');
  for (const s of ['offline', 'maintenance', 'recording', 'error', 'unknown']) expect(shown(s, false)).toBe(s);
  expect(shownCameraStatus({ status: 'online', nvr: null })).toBe('online');
  expect(shownCameraStatus({ status: 'online' })).toBe('online');
});

it('the camera cards and the list', async () => {
  const cards = renderWithProviders(<CamerasPage />, { initialPath: '/cameras' });
  expect(await screen.findByText('Not reported')).toHaveAttribute('title', WHY);
  expect(screen.getAllByText('Offline').length).toBeGreaterThan(0);
  // The dot under the picture says the same as the badge on it.
  expect(screen.getAllByTitle(WHY)).toHaveLength(2);
  for (const mark of screen.getAllByTitle(WHY)) expect(mark).not.toHaveClass('bg-success');
  cards.unmount();
  renderWithProviders(<CamerasPage />, { initialPath: '/cameras/list' });
  const row = (await screen.findByText('Gate')).closest('tr')!;
  expect(within(row).getByText('Not reported')).toBeInTheDocument();
  expect(within(row).queryByText('Online')).not.toBeInTheDocument();
});

it('the wall and the live window opened from the Cameras page', async () => {
  const user = userEvent.setup();
  renderWithProviders(<CamerasPage />, { initialPath: '/cameras' });
  await screen.findByText('Not reported');
  await user.click(screen.getAllByRole('button', { name: /^Live view: / })[0]);
  expect(within(await screen.findByRole('dialog')).getByText('Not reported')).toBeInTheDocument();
  await user.keyboard('{Escape}');
  await user.click(screen.getAllByRole('button', { name: 'Live wall' })[0]);
  expect(await screen.findByRole('img', { name: WHY })).toBeInTheDocument();
});

it.each([[false, true], [true, false], [null, false]] as [Reports, boolean][])('the page of one camera (reports: %s)', async (r, said) => {
  cameras = [camera('Gate', 'online', r)];
  renderWithProviders(<CameraDetailPage />, { initialPath: `/cameras/${GATE}`, routePath: '/cameras/:id' });
  await screen.findByRole('heading', { name: 'Gate' });
  expect(screen.queryAllByText('Not reported').length > 0).toBe(said);
  expect(screen.queryByText(WHY, { selector: 'p' }) !== null).toBe(said);
  expect(screen.queryAllByText('Online').length > 0).toBe(!said);
});

it('the live window', () => {
  const show = (r: Reports) => renderWithProviders(<CameraLiveViewModal camera={camera('Gate', 'online', r) as never} open onOpenChange={() => {}} />);
  const view = show(false);
  expect(screen.getByText('Not reported')).toHaveAttribute('title', WHY);
  view.unmount();
  show(true);
  expect(screen.getByText('Online')).toBeInTheDocument();
});

it('the sidebar of the wall, which still lists the camera as one to put on it', () => {
  renderWithProviders(
    <WallCameraSidebar cameras={mapToWallCameras({ items: cameras })} assignedCameraIds={[]} onClose={() => {}} />,
  );
  expect(screen.getByRole('img', { name: WHY })).toBeInTheDocument();
  expect(screen.getByRole('img', { name: 'Offline' })).toBeInTheDocument();
});

it('the camera list of the recorder, which says why once, and its export', async () => {
  const user = userEvent.setup();
  const toCsv = vi.spyOn(csv, 'toCsv');
  vi.spyOn(csv, 'downloadCsv').mockImplementation(() => {});
  renderWithProviders(<NVRDetailPage />, { initialPath: `/cameras/nvrs/${NVR}/channels`, routePath: '/cameras/nvrs/:id/:tab' });
  // On the card and in the table.
  await waitFor(() => expect(screen.getAllByText('Not reported')).toHaveLength(2));
  expect(screen.getByText(WHY, { selector: 'p' })).toBeInTheDocument();
  expect(screen.queryByText(/The cards show the status of the last sync/)).not.toBeInTheDocument();
  await user.click(screen.getAllByRole('button', { name: 'Export CSV' })[0]);
  expect(toCsv.mock.results[0].value).toContain('not_reported');
});

it('the recorder page believes a state that it has just read', async () => {
  live = [{ id: 1, name: 'Gate', online: true }];
  cameras = [camera('Gate', 'online', false)];
  renderWithProviders(<NVRDetailPage />, { initialPath: `/cameras/nvrs/${NVR}/channels`, routePath: '/cameras/nvrs/:id/:tab' });
  await screen.findAllByText('Gate');
  await waitFor(() => expect(screen.queryByText('Not reported')).not.toBeInTheDocument());
});

it('the recorder page keeps its other line for a recorder that reports the state', async () => {
  reports = true;
  renderWithProviders(<NVRDetailPage />, { initialPath: `/cameras/nvrs/${NVR}/channels`, routePath: '/cameras/nvrs/:id/:tab' });
  expect(await screen.findByText(/The cards show the status of the last sync/)).toBeInTheDocument();
  expect(screen.queryByText('Not reported')).not.toBeInTheDocument();
});

it('the camera choice of the playback page', async () => {
  renderWithProviders(<MultiPlaybackPage />, { initialPath: '/cameras/playback' });
  const choice = await screen.findByRole('button', { name: /Gate/ });
  expect(within(choice).getByTitle(WHY)).not.toHaveClass('bg-success');
});

it('the camera card of the dashboard', () => {
  renderWithProviders(<CameraPreviewWidget cameras={cameras as never} />);
  expect(screen.getByTitle(WHY)).not.toHaveClass('bg-success');
  expect(screen.getByTitle('Offline')).toBeInTheDocument();
});

it('the dashboard gives its camera card what the recorder said', async () => {
  useDashboardLayoutStore.setState({ enabledWidgets: ['camera-preview'], isCustomizing: false });
  renderWithProviders(<DashboardPage />);
  expect(await screen.findByTitle(WHY)).not.toHaveClass('bg-success');
});

it('the health tab of a camera, whose answer falls back to the stored state', async () => {
  const oldGet = api.defaults.adapter as (c: unknown) => Promise<AxiosResponse>;
  let online = true;
  api.defaults.adapter = async (config) => (String(config.url).endsWith('/health')
    ? { config, data: { camera_id: GATE, is_online: online, captured_at: '2026-12-27T10:00:00Z' }, status: 200, statusText: '', headers: {} } as AxiosResponse
    : oldGet(config));
  const first = renderWithProviders(<CameraHealthPanel cameraId={GATE} notReported />);
  expect(await screen.findByText('Not reported')).toBeInTheDocument();
  first.unmount();
  online = false;
  const second = renderWithProviders(<CameraHealthPanel cameraId={GATE} notReported />);
  await waitFor(() => expect(screen.getAllByText('Offline').length).toBeGreaterThan(0));
  expect(screen.queryByText('Not reported')).not.toBeInTheDocument();
  second.unmount();
  online = true;
  renderWithProviders(<CameraHealthPanel cameraId={GATE} />);
  await waitFor(() => expect(screen.getAllByText('Online').length).toBeGreaterThan(0));
  expect(screen.queryByText('Not reported')).not.toBeInTheDocument();
});

it('a tile of the wall', () => {
  renderWithProviders(<CameraWall cameras={mapToWallCameras({ items: cameras })} onOpenLiveView={() => {}} />);
  expect(screen.getByRole('img', { name: WHY })).toBeInTheDocument();
});
