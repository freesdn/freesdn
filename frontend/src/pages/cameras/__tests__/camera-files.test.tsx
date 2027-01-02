// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A snapshot of "Entrée 前门" was saved as "Entr_e_____1798708799859.jpg", and a clip had the time of the browser without
 * a word whose it is. The list of a full recording search was cut at 200 rows, and the file did not say so.
 */
import type { AxiosResponse } from 'axios';
import { fireEvent, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { CameraLiveViewModal } from '@/components/cameras/CameraLiveViewModal';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import { savedFiles } from '@/test-utils/savedFiles';
import CameraDetailPage from '../CameraDetailPage';
import NVRDetailPage from '../NVRDetailPage';

vi.setConfig({ testTimeout: 30_000 });
vi.mock('@/hooks/useWebSocket', () => ({ useWebSocket: () => ({}) }));

const CAM = '0f6c1a52-6d1e-4a4b-9b55-1d2f3c4b5a69';
const NVR = '3c4d5e6f-1111-4222-8333-444455556666';
const camera = { id: CAM, name: 'Entrée 前门', status: 'online', vendor: 'hikvision', ip_address: '198.51.100.20', site_id: 's1', has_ptz: false, has_audio: false, channel_id: 1, nvr_id: NVR };
const oldAdapter = api.defaults.adapter;
let zone: string | undefined;
let found: number;

beforeEach(() => {
  zone = process.env.TZ;
  process.env.TZ = 'America/New_York';
  found = 3;
  useAuthStore.setState({
    user: { id: 'u', username: 'u', organization_id: 'o', role: 'admin', is_org_admin: true, is_active: true, permissions: ['*'], roles: ['admin'] } as unknown as User, isAuthenticated: true,
  });
  api.defaults.adapter = async (config) => {
    const path = String(config.url).replace(/\/$/, '');
    let data: unknown = { items: [], total: 0 };
    if (path === `/cameras/${CAM}`) data = camera;
    if (path === `/cameras/nvrs/${NVR}`) data = { id: NVR, name: '录像机 1', status: 'online', vendor: 'hikvision', ip_address: '192.0.2.40', port: 80 };
    if (path === `/cameras/nvrs/${NVR}/channels`) data = { items: [camera], total: 1 };
    if (path.endsWith('/snapshot')) data = new Blob(['jpg'], { type: 'image/jpeg' });
    if (path.includes('timeline')) data = { segments: [{ start: '2026-12-13T22:10:05.000Z', end: '2026-12-13T22:10:35.000Z', type: 'motion' }] };
    if (path.includes('export')) data = new Blob(['mp4'], { type: 'video/mp4' });
    if (path.includes('recordings/search') || path.includes('search-recordings')) {
      const items = Array.from({ length: found }, (_, i) => ({ start_time: `2026-12-13T0${i % 10}:00:00-05:00`, end_time: `2026-12-13T0${i % 10}:05:00-05:00`, recording_type: 'motion', codec: 'H.265' }));
      data = { data: { recordings: items }, recordings: items, items, total: found };
    }
    return { config, data, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
  if (zone === undefined) delete process.env.TZ; else process.env.TZ = zone;
  vi.restoreAllMocks();
});

const SNAPSHOT = /^Entrée_前门_\d{4}-\d\d-\d\d_\d\d-\d\d-\d\dZ\.jpg$/;

it('a snapshot of the camera page keeps the name and says whose time it is', async () => {
  const saved = savedFiles();
  renderWithProviders(<CameraDetailPage />, { initialPath: `/cameras/${CAM}/stream`, routePath: '/cameras/:id/:tab' });
  await userEvent.click(await screen.findByRole('button', { name: /snapshot/i }));
  expect((await saved.one()).name).toMatch(SNAPSHOT);
});

it('a snapshot of the live view window too', async () => {
  const saved = savedFiles();
  renderWithProviders(<CameraLiveViewModal camera={camera as never} open onOpenChange={() => {}} />);
  await userEvent.click(await screen.findByRole('button', { name: /snapshot/i }));
  expect((await saved.one()).name).toMatch(SNAPSHOT);
});

it('a clip has the name of the camera and the moment it starts, with its zone', async () => {
  const saved = savedFiles();
  renderWithProviders(<CameraDetailPage />, { initialPath: `/cameras/${CAM}/recordings`, routePath: '/cameras/:id/:tab' });
  await userEvent.click(await screen.findByRole('button', { name: /^Export this clip/ }));
  await userEvent.click(screen.getByRole('button', { name: 'Download clip' }));
  expect((await saved.one()).name).toBe('Entrée_前门_2026-12-13_22-10-05Z.mp4');
});

it.each([[3, '录像机_1-recordings-Entrée_前门.csv'], [200, '录像机_1-recordings-Entrée_前门-first-200.csv']])('the list of %i recordings says whether it is cut, and its times have a zone', async (count, name) => {
  found = count;
  const saved = savedFiles();
  renderWithProviders(<NVRDetailPage />, { initialPath: `/cameras/nvrs/${NVR}/playback`, routePath: '/cameras/nvrs/:id/:tab' });
  fireEvent.click(await screen.findByRole('button', { name: /^Recording search/ }));
  fireEvent.click(await screen.findByRole('button', { name: 'Search' }));
  await userEvent.click(await screen.findByRole('button', { name: /Export CSV/ }));
  const file = await saved.one();
  expect(file.name).toBe(name);
  expect(file.text.split('\n')[1]).toMatch(/^2026-12-13T05:00:00\.000Z,2026-12-13T05:05:00\.000Z,300,/);
});
