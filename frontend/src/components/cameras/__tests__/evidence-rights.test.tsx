// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Evidence is held, downloaded and released by site admins and above. In multi-playback every button was usable for
 * everybody, and the download link of an operator opened the server's refusal as a page of raw text.
 */
import { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import { signInAs, VIEW_ONLY_NOTE } from '@/pages/voip/__tests__/viewOnly';
import CameraDetailPage from '@/pages/cameras/CameraDetailPage';
import { EvidenceExportPanel } from '../EvidenceExportPanel';

const CAMERA = '0f6c1a52-6d1e-4a4b-9b55-1d2f3c4b5a69';
const hold = (id: string) => ({
  id, camera_id: CAMERA, camera_name: 'Dock', start_time: '2026-11-13T10:00:00Z', end_time: '2026-11-13T10:05:00Z',
  watermarked: false, status: 'ready', created_at: '2026-11-13T10:06:00Z',
});
const oldAdapter = api.defaults.adapter;
const oldAuth = useAuthStore.getState();
beforeEach(() => {
  api.defaults.adapter = async (config) => {
    let data: unknown = {};
    if (config.url === `/cameras/${CAMERA}`) data = { id: CAMERA, name: 'Dock', status: 'online', vendor: 'hikvision', ip_address: '198.51.100.20' };
    if (config.url === '/cameras/evidence') data = { items: [hold('h-1'), hold('h-2')] };
    return { config, data, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useAuthStore.setState(oldAuth);
});

const openPanel = async () => {
  renderWithProviders(<EvidenceExportPanel cameraIds={[CAMERA]} playheadMs={Date.UTC(2026, 10, 13, 10)} />);
  await userEvent.setup().click(screen.getByRole('button', { name: /Evidence/ }));
  expect(await screen.findAllByRole('button', { name: /^Release hold/ })).toHaveLength(2);
};

it.each([
  ['operator', ['cameras.view', 'cameras.playback', 'cameras.ptz'], false],
  ['site_admin', ['cameras.*'], true],
])('multi-playback: a %s with %j may keep evidence: %s', async (role, permissions, may) => {
  signInAs(role, permissions);
  await openPanel();
  const holdAll = screen.getByRole('button', { name: /^Hold/ });
  if (may) expect(holdAll).toBeEnabled(); else expect(holdAll).toBeDisabled();
  for (const release of screen.getAllByRole('button', { name: /^Release hold/ })) {
    if (may) expect(release).toBeEnabled(); else expect(release).toBeDisabled();
  }
  expect(screen.queryAllByRole('link')).toHaveLength(may ? 3 : 0);
  expect(screen.queryAllByText(VIEW_ONLY_NOTE)).toHaveLength(may ? 0 : 1);
});

it.each([['operator', ['cameras.view', 'cameras.playback'], 0], ['site_admin', ['cameras.*'], 2]])(
  'camera page: a %s with %j has %s download links', async (role, permissions, links) => {
    signInAs(role, permissions);
    renderWithProviders(<CameraDetailPage />, { initialPath: `/cameras/${CAMERA}/recordings`, routePath: '/cameras/:id/:tab' });
    expect(await screen.findAllByRole('button', { name: /^Release hold/ }, { timeout: 15_000 })).toHaveLength(2);
    expect(screen.queryAllByRole('link', { name: /download/i })).toHaveLength(links);
  });

it.each([['guest', ['cameras.view'], 0], ['operator', ['cameras.view', 'cameras.playback'], 1], ['reviewer', ['cameras.view', 'cameras.export'], 1]])(
  'a %s with %j: the server gives the holds only with playback or export, and nobody else is asked for them', async (role, permissions, reads) => {
    const answer = api.defaults.adapter as (config: InternalAxiosRequestConfig) => Promise<AxiosResponse>;
    let asked = 0;
    api.defaults.adapter = async (config) => {
      if (config.url === '/cameras/evidence') {
        asked += 1;
        if (!reads) throw new AxiosError('403', 'ERR_BAD_REQUEST', config, null, { config, data: { detail: 'Permission denied' }, status: 403, statusText: '403', headers: {} } as AxiosResponse);
      }
      return answer(config);
    };
    signInAs(role, permissions);
    const page = renderWithProviders(<CameraDetailPage />, { initialPath: `/cameras/${CAMERA}/recordings`, routePath: '/cameras/:id/:tab' });
    expect(await screen.findByRole('tab', { name: 'Recordings', selected: true }, { timeout: 15_000 })).toBeInTheDocument();
    await waitFor(() => expect(asked).toBe(reads));
    expect(screen.queryByText(/Permission denied/)).toBeNull();
    page.unmount();

    asked = 0;
    renderWithProviders(<EvidenceExportPanel cameraIds={[CAMERA]} playheadMs={Date.UTC(2026, 10, 13, 10)} />);
    await userEvent.setup().click(screen.getByRole('button', { name: /Evidence/ }));
    await waitFor(() => expect(asked).toBe(reads));
    expect(screen.queryByRole('alert')).toBeNull();
  });
