// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The server refuses the live picture of another brand's camera while no stream address is stored, and says to enter
 * one in the camera's settings (E1231). The overview has the fields, and the live view says what is missing.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { cleanup, fireEvent, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { lacksStreamAddress } from '@/components/cameras/streamAddress';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import CameraDetailPage from '../CameraDetailPage';

const CAMERA_ID = '0f6c1a52-6d1e-4a4b-9b55-1d2f3c4b5a69';
const oldAdapter = api.defaults.adapter;
const patches: unknown[] = [];
let camera: Record<string, unknown>;

const signIn = (...permissions: string[]) =>
  useAuthStore.setState({ user: { id: 'u1', username: 'u', role: 'org_admin', permissions, roles: ['org_admin'] } as unknown as User, isAuthenticated: true });

beforeEach(() => {
  patches.length = 0;
  camera = {
    id: CAMERA_ID, name: 'Dock', status: 'online', vendor: 'dahua', device_type: 'onvif', model: 'X', ip_address: '198.51.100.20',
    port: 554, web_port: 80, nvr_id: null, rtsp_main_stream: null, rtsp_sub_stream: null, has_ptz: false, has_audio: false,
    has_two_way_audio: false, is_recording: false,
  };
  signIn('cameras.view', 'cameras.manage');
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if (config.method === 'patch') patches.push(JSON.parse(String(config.data)));
    const data = config.url === `/cameras/${CAMERA_ID}` ? camera : config.url?.endsWith('/stream-token') ? { token: 't' } : {};
    return { config, data, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

const open = (tab: string) => {
  const user = userEvent.setup();
  renderWithProviders(<CameraDetailPage />, { initialPath: `/cameras/${CAMERA_ID}/${tab}`, routePath: '/cameras/:id/:tab' });
  return user;
};
const save = () => screen.getByRole('button', { name: 'Save addresses' });

describe('Camera stream address', { timeout: 20_000 }, () => {
  it('takes the address of a camera that has none, and sends that one field', async () => {
    const user = open('overview');
    const main = await screen.findByLabelText('Main stream');
    expect(main).toHaveValue('');
    expect(save()).toBeDisabled();
    await user.type(main, ' rtsp://198.51.100.20:554/cam ');
    await user.click(save());
    await waitFor(() => expect(patches).toEqual([{ rtsp_main_stream: 'rtsp://198.51.100.20:554/cam' }]));
  });

  it('never sends a masked address back, and clears one with null', async () => {
    camera.rtsp_main_stream = 'rtsp://*****@198.51.100.20:554/cam';
    camera.rtsp_sub_stream = 'rtsp://198.51.100.20:554/sub';
    const user = open('overview');
    expect(await screen.findByLabelText('Main stream')).toHaveValue('rtsp://198.51.100.20:554/cam');
    expect(screen.getAllByText(/holds a login or another secret/)).toHaveLength(1);
    await user.clear(screen.getByLabelText('Sub stream'));
    await user.click(save());
    await waitFor(() => expect(patches).toEqual([{ rtsp_sub_stream: null }]));
  });

  it('shows no address the server hides, and leaves it alone', async () => {
    camera.rtsp_main_stream = '(hidden: this stream address contains a credential)';
    open('overview');
    expect(await screen.findByLabelText('Main stream')).toHaveValue('');
    expect(screen.getByText(/holds a login or another secret/)).toBeInTheDocument();
    expect(save()).toBeDisabled();
  });

  it('cannot be changed without the right to manage cameras', async () => {
    signIn('cameras.view');
    open('overview');
    expect(await screen.findByLabelText('Main stream')).toHaveAttribute('readonly');
  });

  it.each([
    [{}, true],
    [{ rtsp_main_stream: 'rtsp://198.51.100.20/cam' }, false],
    [{ vendor: 'Hikvision', device_type: 'hikvision' }, false],
  ])('the live view names the missing address only where it is the reason: %o', async (over, named) => {
    Object.assign(camera, over);
    open('stream');
    await waitFor(() => {
      const picture = screen.queryByRole('img', { name: 'Dock' });
      if (picture) fireEvent.error(picture);
      expect(screen.getByText('Stream unavailable')).toBeInTheDocument();
    });
    expect(!!screen.queryByText(/No stream address is stored/)).toBe(named);
  });

  it('is asked for by neither a channel of a recorder, nor a record that does not say', () => {
    const other = { vendor: 'dahua', device_type: 'onvif', rtsp_main_stream: null };
    expect(lacksStreamAddress(other)).toBe(true);
    expect(lacksStreamAddress({ ...other, nvr_id: 'n1' })).toBe(false);
    expect(lacksStreamAddress({ ...other, rtsp_main_stream: undefined })).toBe(false);
    expect(lacksStreamAddress({ rtsp_main_stream: null })).toBe(false);
  });
});
