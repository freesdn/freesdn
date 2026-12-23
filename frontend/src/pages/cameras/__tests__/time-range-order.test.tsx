// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Until 2026-12-08 two camera time ranges were sent as typed. The NVR playback search sent an end before its start
 * (and threw on a cleared field), and the camera's recordings list asked the NVR for a range whose last day came
 * before its first, then showed "no recordings". Both now say "End time must be after start time" and send nothing.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { cleanup, fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import CameraDetailPage from '../CameraDetailPage';
import NVRDetailPage from '../NVRDetailPage';

const CAMERA_ID = '0f6c1a52-6d1e-4a4b-9b55-1d2f3c4b5a69';
const NVR_ID = '3c4d5e6f-1111-4222-8333-444455556666';
const oldAdapter = api.defaults.adapter;
const urls: string[] = [];

beforeEach(() => {
  urls.length = 0;
  useAuthStore.setState({
    user: { id: 'u', username: 'u', organization_id: 'o', role: 'admin', is_org_admin: true, is_active: true, permissions: ['*'], roles: ['admin'] } as unknown as User,
    isAuthenticated: true,
  });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    urls.push(`${config.url}?${new URLSearchParams(config.params ?? {}).toString()}`);
    let data: unknown = {};
    if (config.url === `/cameras/${CAMERA_ID}`) {
      data = { id: CAMERA_ID, name: 'Dock', status: 'online', vendor: 'hikvision', ip_address: '198.51.100.20', port: 554, has_ptz: false, has_audio: false, is_recording: false };
    }
    if (config.url === `/cameras/nvrs/${NVR_ID}`) data = { id: NVR_ID, name: 'Main NVR', status: 'online', vendor: 'hikvision', ip_address: '198.51.100.40' };
    if (config.url === `/cameras/nvrs/${NVR_ID}/channels`) data = { items: [] };
    return { config, data, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

const ERROR = 'End time must be after start time';

it('the NVR playback search refuses an end before its start', async () => {
  renderWithProviders(<NVRDetailPage />, { initialPath: `/cameras/nvrs/${NVR_ID}/playback`, routePath: '/cameras/nvrs/:id/:tab' });
  fireEvent.click(await screen.findByRole('button', { name: "Recording search, segments & stream URL" }));
  const start = await screen.findByLabelText('Start');
  const end = screen.getByLabelText('End');
  expect(screen.queryByText(ERROR)).not.toBeInTheDocument();
  fireEvent.change(start, { target: { value: '2026-12-08T12:00' } });
  fireEvent.change(end, { target: { value: '2026-12-08T09:00' } });
  expect(screen.getByText(ERROR)).toBeInTheDocument();
  expect(end).toHaveAttribute('aria-invalid', 'true');
});

it('the recordings list does not ask for a range whose last day is before its first', async () => {
  renderWithProviders(<CameraDetailPage />, { initialPath: `/cameras/${CAMERA_ID}/recordings`, routePath: '/cameras/:id/:tab' });
  const from = await screen.findByLabelText('Start date');
  const to = screen.getByLabelText('End date');
  fireEvent.change(to, { target: { value: '2026-12-01' } });
  await waitFor(() => expect(urls.some((u) => u.includes('/timeline'))).toBe(true));
  const asked = urls.filter((u) => u.includes('/timeline')).length;
  fireEvent.change(from, { target: { value: '2026-12-05' } });
  expect(await screen.findByText(ERROR)).toBeInTheDocument();
  expect(urls.filter((u) => u.includes('/timeline'))).toHaveLength(asked);
});
