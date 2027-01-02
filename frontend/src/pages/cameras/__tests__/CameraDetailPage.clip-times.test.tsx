// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * "Export this clip" passed the borders of a recording through two text fields without seconds and without a zone. A
 * clip within one minute could not be exported at all, every other one missed its last seconds, and in the night the
 * clocks go back the clip of the second hour was exported from an hour earlier.
 */
import type { AxiosResponse } from 'axios';
import { cleanup, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import CameraDetailPage from '../CameraDetailPage';

const ID = '0f6c1a52-6d1e-4a4b-9b55-1d2f3c4b5a69';
const oldAdapter = api.defaults.adapter;
let clip = { start: '', end: '' };
const sent: Array<Record<string, unknown>> = [];
let tz: string | undefined;

beforeEach(() => {
  tz = process.env.TZ; process.env.TZ = 'America/New_York';
  sent.length = 0;
  vi.stubGlobal('URL', Object.assign(URL, { createObjectURL: () => 'blob:clip', revokeObjectURL: () => {} }));
  useAuthStore.setState({
    user: { id: 'u1', username: 'u', email: 'u@example.invalid', organization_id: 'o1', role: 'admin', is_org_admin: true, is_active: true, permissions: ['*'], roles: ['admin'] } as unknown as User,
    isAuthenticated: true,
  });
  api.defaults.adapter = async (config) => {
    let data: unknown = {};
    if (config.method === 'post') sent.push({ url: config.url, ...JSON.parse(String(config.data ?? '{}')), ...(config.params ?? {}) });
    if (config.url === `/cameras/${ID}`) data = { id: ID, name: 'Dock', status: 'online', vendor: 'hikvision', ip_address: '198.51.100.20' };
    if (config.url === '/cameras/evidence') data = { items: [] };
    if (String(config.url).includes('timeline')) data = { segments: [{ start: clip.start, end: clip.end, type: 'motion' }] };
    return { config, data, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});
afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
  if (tz === undefined) delete process.env.TZ; else process.env.TZ = tz;
});

it.each([
  ['a clip within one minute', '2026-12-13T22:10:05.000Z', '2026-12-13T22:10:35.000Z'],
  ['the last seconds of a clip', '2026-12-13T22:10:20.000Z', '2026-12-13T22:12:50.000Z'],
  ['the second of two equal hours', '2026-11-01T06:30:00.000Z', '2026-11-01T06:40:00.000Z'],
  ['a clip across the change of the clock', '2026-11-01T05:50:00.000Z', '2026-11-01T06:10:00.000Z'],
])('exports and holds exactly what was recorded: %s', async (_name, start, end) => {
  clip = { start, end };
  const user = userEvent.setup();
  renderWithProviders(<CameraDetailPage />, { initialPath: `/cameras/${ID}/recordings`, routePath: '/cameras/:id/:tab' });
  await user.click(await screen.findByRole('button', { name: /^Export this clip/ }));
  await user.click(screen.getByRole('button', { name: 'Download clip' }));
  await waitFor(() => expect(sent).toHaveLength(1));
  expect(sent[0]).toMatchObject({ start_time: start, end_time: end });
  await user.click(screen.getByRole('button', { name: /Hold/ }));
  await waitFor(() => expect(sent).toHaveLength(2));
  expect(sent[1]).toMatchObject({ url: '/cameras/evidence', start_time: start, end_time: end });
});

it('says whose time the fields are in', async () => {
  clip = { start: '2026-12-13T22:10:05.000Z', end: '2026-12-13T22:10:35.000Z' };
  renderWithProviders(<CameraDetailPage />, { initialPath: `/cameras/${ID}/recordings`, routePath: '/cameras/:id/:tab' });
  expect(await screen.findByText('Times are in your time zone, America/New_York.')).toBeInTheDocument();
});
