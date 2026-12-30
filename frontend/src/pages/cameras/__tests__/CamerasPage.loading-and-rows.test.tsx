// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Walk of 2026-12-29. The List tab counted "0" while the cameras were still being read, and the health view said that
 * there are none. Every row menu was called "More actions", and "PTZ control" in it opened the overview. The dot of a
 * camera in error or of unknown state said "Offline" beside a badge that said otherwise. The events view kept a camera
 * search that changed nothing in it.
 */
import type { AxiosResponse } from 'axios';
import { cleanup, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { useLocation } from 'react-router-dom';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import CamerasPage from '../CamerasPage';

vi.setConfig({ testTimeout: 20_000 });
const oldAdapter = api.defaults.adapter;
const camera = (id: string, name: string, status: string, more = {}) => ({ id, name, status, site_id: 's1', vendor: 'hikvision', has_ptz: false, has_audio: false, ...more });
const CAMERAS = [camera('c1', 'Gate', 'online', { has_ptz: true }), camera('c2', 'Yard', 'error'), camera('c3', 'Cellar', 'unknown')];
let camerasAnswer: () => Promise<unknown>;

function Page() {
  const { pathname } = useLocation();
  return <><output data-testid="where">{pathname}</output>{pathname.startsWith('/cameras/c') ? null : <CamerasPage />}</>;
}

beforeEach(() => {
  camerasAnswer = async () => ({ items: CAMERAS, total: CAMERAS.length });
  useSiteStore.setState({ selectedSiteId: null });
  useAuthStore.setState({
    user: { id: 'u', username: 'u', organization_id: 'o', role: 'admin', is_org_admin: true, is_active: true, permissions: ['*'], roles: ['admin'] } as unknown as User,
    isAuthenticated: true,
  });
  api.defaults.adapter = async (config) => {
    const url = String(config.url).replace(/\/$/, '');
    const data = url === '/cameras' ? await camerasAnswer()
      : url === '/cameras/stats' ? { total: 3, online: 1, offline: 0, error: 1, recording: null }
        : url === '/cameras/recording-templates' ? [] : { items: [], total: 0 };
    return { config, data, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});
afterEach(() => { cleanup(); api.defaults.adapter = oldAdapter; });

it('does not count or deny cameras while they are still being read', async () => {
  camerasAnswer = () => new Promise(() => {});
  renderWithProviders(<Page />, { initialPath: '/cameras?view=health' });
  await screen.findByText('Per-camera health');
  expect(screen.getByRole('tab', { name: /^List/ }).textContent).not.toMatch(/\d/);
  expect(screen.queryByText('No cameras available')).not.toBeInTheDocument();
  expect(screen.queryByText('No cameras')).not.toBeInTheDocument();
});

it('a status that no camera has is a filter without a match, not an empty system', async () => {
  camerasAnswer = async () => ({ items: [], total: 0 });
  for (const [path, denial] of [['/cameras?status=error', /No cameras (found|configured|yet)|Add your first/i], ['/cameras/list?status=error', /No cameras available/], ['/cameras?status=error&view=health', /Add cameras to view health/]] as const) {
    renderWithProviders(<Page />, { initialPath: path });
    expect(await screen.findByText('No cameras match these filters'), path).toBeInTheDocument();
    expect(screen.queryByText(denial), path).not.toBeInTheDocument();
    cleanup();
  }
});

it('names the camera on its row menu, and "PTZ control" opens the PTZ tab', async () => {
  const user = userEvent.setup();
  renderWithProviders(<Page />, { initialPath: '/cameras/list' });
  const row = (await screen.findByText('Gate')).closest('tr') as HTMLElement;
  await user.click(within(row).getByRole('button', { name: 'Actions for Gate' }));
  await user.click(await screen.findByRole('menuitem', { name: 'PTZ control' }));
  expect(screen.getByTestId('where')).toHaveTextContent('/cameras/c1/ptz');
});

it('the dot says the state that the badge says', async () => {
  renderWithProviders(<Page />, { initialPath: '/cameras' });
  await screen.findByText('Yard');
  expect(screen.getByTitle('Error')).toBeInTheDocument();
  expect(screen.getByTitle('Unknown')).toBeInTheDocument();
  expect(screen.queryByTitle('Offline')).not.toBeInTheDocument();
});

it('the events view has no camera search, which would change nothing in it', async () => {
  renderWithProviders(<Page />, { initialPath: '/cameras?view=events' });
  await screen.findByRole('combobox', { name: /type/i });
  expect(screen.queryByPlaceholderText('Search cameras…')).not.toBeInTheDocument();
});
