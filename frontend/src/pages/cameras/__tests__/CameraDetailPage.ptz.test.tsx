// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The camera detail PTZ tab offers movement only to users who may move the
 * camera (`cameras.ptz`), and lays its direction pad out as a 3 x 3 compass at
 * every width. The pad used `grid-cols-1 sm:grid-cols-2 md:grid-cols-3`, so
 * on a phone the nine cells stacked into one column and between 640 and
 * 768 px they formed two scrambled columns.
 */
import type { AxiosResponse } from 'axios';
import { cleanup, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { useUIStore } from '@/stores';
import { renderWithProviders } from '@/test-utils';
import CameraDetailPage from '../CameraDetailPage';

const CAMERA_ID = '0f6c1a52-6d1e-4a4b-9b55-1d2f3c4b5a69';
const oldAdapter = api.defaults.adapter;

function user(role: string, permissions: string[]): User {
  return {
    id: '11111111-1111-4111-8111-111111111111',
    username: 'u',
    email: 'u@example.invalid',
    first_name: 'U',
    last_name: 'U',
    full_name: 'U U',
    organization_id: '22222222-2222-4222-8222-222222222222',
    role,
    is_active: true,
    is_superuser: false,
    is_org_admin: false,
    mfa_enabled: false,
    permissions,
    roles: [role],
  } as User;
}

let camera: Record<string, unknown>;
let patches: unknown[];
const movable = {
  id: CAMERA_ID,
  name: 'Dock',
  status: 'online',
  vendor: 'hikvision',
  model: 'DS-2DE',
  ip_address: '198.51.100.20',
  has_ptz: true,
  has_audio: false,
  has_two_way_audio: false,
  is_recording: false,
};

beforeEach(() => {
  camera = { ...movable };
  patches = [];
  api.defaults.adapter = async (config) => {
    let data: unknown = {};
    if (config.method === 'patch') {
      patches.push([config.url, JSON.parse(String(config.data))]);
      camera = { ...camera, ...JSON.parse(String(config.data)) };
    }
    if (config.url === `/cameras/${CAMERA_ID}`) data = camera;
    if (config.url === `/cameras/${CAMERA_ID}/ptz/presets`) data = { items: [{ id: 2, name: 'Gate' }] };
    if (config.url === `/cameras/${CAMERA_ID}/ptz/tours`) data = [];
    return { config, data, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

function renderPtzTab() {
  return renderWithProviders(<CameraDetailPage />, {
    initialPath: `/cameras/${CAMERA_ID}/ptz`,
    routePath: '/cameras/:id/:tab',
  });
}

describe('Camera detail PTZ tab', () => {
  it('gives an operator a working 3 x 3 direction pad and preset buttons', async () => {
    useAuthStore.setState({
      user: user('operator', ['cameras.view', 'cameras.ptz']),
      isAuthenticated: true,
    });
    renderPtzTab();
    const pad = await screen.findByRole('group', { name: 'PTZ control' });
    expect(pad.className).toMatch(/(^|\s)grid-cols-3(\s|$)/);
    expect(pad.className).not.toMatch(/grid-cols-1|grid-cols-2/);
    expect(screen.getByRole('button', { name: 'Pan up' })).toBeEnabled();
    expect(await screen.findByRole('button', { name: /Gate/ })).toBeEnabled();
    expect(screen.queryByText(/need the cameras\.ptz permission/)).toBeNull();
  });

  it('shows a viewer the pad disabled with the reason', async () => {
    useAuthStore.setState({ user: user('viewer', ['cameras.view']), isAuthenticated: true });
    renderPtzTab();
    expect(await screen.findByText(/need the cameras\.ptz permission, which operators and above have/)).toBeTruthy();
    for (const name of ['Pan up', 'Pan left', 'Pan right', 'Pan down', 'Zoom in', 'Zoom out', 'Stop']) {
      expect(screen.getByRole('button', { name })).toBeDisabled();
    }
  });
});

describe('Camera detail PTZ tab in read-only mode', () => {
  afterEach(() => useUIStore.setState({ readOnlyMode: false }));

  it('blocks moves and presets but keeps Stop usable, and says why', async () => {
    useAuthStore.setState({
      user: user('operator', ['cameras.view', 'cameras.ptz']),
      isAuthenticated: true,
    });
    useUIStore.setState({ readOnlyMode: true });
    renderPtzTab();
    expect(await screen.findByText(/Read-only mode is on: moving the camera/)).toBeTruthy();
    for (const name of ['Pan up', 'Pan left', 'Pan right', 'Pan down', 'Zoom in', 'Zoom out']) {
      expect(screen.getByRole('button', { name })).toBeDisabled();
    }
    expect(screen.getByRole('button', { name: 'Stop' })).toBeEnabled();
    expect(await screen.findByRole('button', { name: /Gate/ })).toBeDisabled();
  });
});

describe('Only the controls the camera has', () => {
  beforeEach(() => useAuthStore.setState({ user: user('operator', ['cameras.view', 'cameras.ptz']), isAuthenticated: true }));

  it('shows a camera with a zoom lens only the zoom, and still a Stop', async () => {
    camera.ptz_controls = { pan_tilt: false, zoom: true, presets: false };
    renderPtzTab();
    expect(await screen.findByRole('button', { name: 'Zoom in' })).toBeEnabled();
    expect(screen.getByRole('button', { name: 'Stop' })).toBeEnabled();
    expect(screen.queryByRole('button', { name: 'Pan up' })).toBeNull();
    expect(screen.queryByText('Presets')).toBeNull();
    expect(screen.queryByRole('button', { name: /Gate/ })).toBeNull();
  });

  it('says so when the camera reports none', async () => {
    camera.ptz_controls = { pan_tilt: false, zoom: false, presets: false };
    useUIStore.setState({ readOnlyMode: true });
    renderPtzTab();
    expect(await screen.findByText(/reports that it has no PTZ controls/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Pan|Zoom|Stop/ })).toBeNull();
    // Read-only mode says that Stop still works: there is none here.
    expect(screen.queryByText(/Stop still works/)).toBeNull();
    useUIStore.setState({ readOnlyMode: false });
  });
});

describe('The switch "This camera can be moved (PTZ)"', () => {
  const renderOverview = () => renderWithProviders(<CameraDetailPage />, {
    initialPath: `/cameras/${CAMERA_ID}/overview`,
    routePath: '/cameras/:id/:tab',
  });
  const SWITCH = { name: 'This camera can be moved (PTZ)' };

  it('gives a camera its PTZ tab, and takes it away again', async () => {
    useAuthStore.setState({ user: user('site_admin', ['cameras.view', 'cameras.ptz', 'cameras.manage']), isAuthenticated: true });
    camera.has_ptz = false;
    renderOverview();
    const movableSwitch = await screen.findByRole('switch', SWITCH);
    expect(movableSwitch).not.toBeChecked();
    expect(screen.queryByRole('tab', { name: 'PTZ' })).toBeNull();
    const u = userEvent.setup();
    movableSwitch.focus();
    await u.keyboard(' ');
    expect(await screen.findByRole('tab', { name: /PTZ/ })).toBeInTheDocument();
    expect(patches).toEqual([[`/cameras/${CAMERA_ID}`, { has_ptz: true }]]);
    expect(movableSwitch).toBeChecked();
    expect(movableSwitch).toHaveFocus();
    await waitFor(() => expect(movableSwitch).toHaveAttribute('aria-busy', 'false'));
    await u.click(movableSwitch);
    await waitFor(() => expect(screen.queryByRole('tab', { name: /PTZ/ })).toBeNull());
    expect(patches[1]).toEqual([`/cameras/${CAMERA_ID}`, { has_ptz: false }]);
  });

  it('is only shown to someone who may change the camera', async () => {
    useAuthStore.setState({ user: user('operator', ['cameras.view', 'cameras.ptz']), isAuthenticated: true });
    renderOverview();
    expect(await screen.findByText('Capabilities')).toBeInTheDocument();
    expect(screen.queryByRole('switch', SWITCH)).toBeNull();
  });
});
