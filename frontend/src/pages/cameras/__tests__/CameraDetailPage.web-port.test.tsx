// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A standalone camera's `port` is its RTSP port; its web API (Hikvision ISAPI, ONVIF) has its own `web_port`, which
 * the overview edits. Empty sends null (not known: the backend's default applies). A camera behind an NVR is reached
 * through the NVR's web port, so it has no such field.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { cleanup, fireEvent, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import CameraDetailPage from '../CameraDetailPage';

const CAMERA_ID = '0f6c1a52-6d1e-4a4b-9b55-1d2f3c4b5a69';
const oldAdapter = api.defaults.adapter;
const patches: unknown[] = [];
let camera: Record<string, unknown>;

const admin = {
  id: '11111111-1111-4111-8111-111111111111',
  username: 'u',
  email: 'u@example.invalid',
  first_name: 'U',
  last_name: 'U',
  full_name: 'U U',
  organization_id: '22222222-2222-4222-8222-222222222222',
  role: 'org_admin',
  is_active: true,
  is_superuser: false,
  is_org_admin: true,
  mfa_enabled: false,
  permissions: ['cameras.view', 'cameras.manage'],
  roles: ['org_admin'],
} as User;

beforeEach(() => {
  patches.length = 0;
  camera = {
    id: CAMERA_ID,
    name: 'Dock',
    status: 'online',
    vendor: 'hikvision',
    model: 'DS-2CD',
    ip_address: '198.51.100.20',
    port: 554,
    web_port: 8080,
    has_ptz: false,
    has_audio: false,
    has_two_way_audio: false,
    is_recording: false,
  };
  useAuthStore.setState({ user: admin, isAuthenticated: true });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if (config.method === 'patch') patches.push(JSON.parse(String(config.data)));
    const data = config.url === `/cameras/${CAMERA_ID}` ? camera : {};
    return { config, data, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

const renderOverview = () =>
  renderWithProviders(<CameraDetailPage />, { initialPath: `/cameras/${CAMERA_ID}/overview`, routePath: '/cameras/:id/:tab' });

describe('Camera web port', () => {
  it('a standalone camera edits its web port; cleared, it sends null', async () => {
    const user = userEvent.setup();
    renderOverview();
    const field = await screen.findByLabelText('Web API port');
    expect(field).toHaveValue(8080);
    const save = screen.getByRole('button', { name: 'Save port' });
    expect(save).toBeDisabled();
    await user.clear(field);
    fireEvent.blur(field);
    expect(field).toHaveValue(null);
    await user.click(save);
    await screen.findByText('Web port saved');
    expect(patches).toEqual([{ web_port: null }]);
  });

  it('a camera behind an NVR has no web port field', async () => {
    camera = { ...camera, nvr_id: '33333333-3333-4333-8333-333333333333', web_port: null };
    renderOverview();
    await screen.findByText('198.51.100.20');
    expect(screen.queryByLabelText('Web API port')).not.toBeInTheDocument();
  });
});
