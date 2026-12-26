// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * No page could give a camera another address or another login; the server's route takes both (E1444). The stored login
 * goes only to the address it was given for, so a new address or port asks for the password again.
 */
import { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { cleanup, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient } from '@tanstack/react-query';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { leadsTo } from '@/components/cameras/streamAddress';
import { api } from '@/lib/api/client';
import { queryClient as appQueryClient } from '@/lib/queryClient';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import CameraDetailPage from '../CameraDetailPage';

const CAMERA_ID = '0f6c1a52-6d1e-4a4b-9b55-1d2f3c4b5a69';
const oldAdapter = api.defaults.adapter;
const patches: Record<string, unknown>[] = [];
const reads: string[] = [];
let cameraReadsFail = false;
let movesStreams = false;
let camera: Record<string, unknown>;

const signIn = (...permissions: string[]) =>
  useAuthStore.setState({ user: { id: 'u1', username: 'u', role: 'org_admin', permissions, roles: ['org_admin'] } as unknown as User, isAuthenticated: true });

beforeEach(() => {
  patches.length = 0;
  reads.length = 0;
  cameraReadsFail = false;
  movesStreams = false;
  camera = {
    id: CAMERA_ID, name: 'Dock', status: 'online', vendor: 'dahua', device_type: 'onvif', model: 'X', ip_address: '198.51.100.20',
    port: 554, web_port: 80, nvr_id: null, rtsp_main_stream: null, rtsp_sub_stream: null, has_ptz: false, has_audio: false,
    has_two_way_audio: false, is_recording: false,
  };
  signIn('cameras.view', 'cameras.manage');
  // As the server: a move without the password is refused, and the reply never holds the login.
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const reply = (status: number, data: unknown) => ({ config, data, status, statusText: String(status), headers: {} }) as AxiosResponse;
    if (config.method === 'patch') {
      const { username, password, ...rest } = JSON.parse(String(config.data));
      patches.push({ ...rest, ...(username ? { username } : {}), ...(password ? { password } : {}) });
      if ((rest.ip_address || rest.port) && !password) {
        const res = reply(409, { detail: "Changing this camera's address or port needs its password again in the same request" });
        throw new AxiosError('409', 'ERR_BAD_REQUEST', config, null, res);
      }
      if (movesStreams) camera.rtsp_main_stream = String(camera.rtsp_main_stream).replace(String(camera.ip_address), String(rest.ip_address));
      camera = { ...camera, ...rest };
      return reply(200, camera);
    }
    reads.push(String(config.url));
    if (cameraReadsFail && config.url === `/cameras/${CAMERA_ID}`) {
      throw new AxiosError('502', 'ERR_BAD_RESPONSE', config, null, reply(502, { detail: 'down' }));
    }
    return reply(200, config.url === `/cameras/${CAMERA_ID}` ? camera : config.url?.endsWith('/stream-token') ? { token: 't' } : {});
  };
});

afterEach(() => {
  cleanup();
  appQueryClient.clear();
  api.defaults.adapter = oldAdapter;
});

async function open(queryClient?: QueryClient) {
  const user = userEvent.setup();
  renderWithProviders(<CameraDetailPage />, { initialPath: `/cameras/${CAMERA_ID}/overview`, routePath: '/cameras/:id/:tab', queryClient });
  await screen.findByLabelText('IP address');
  return user;
}
const save = () => screen.getByRole('button', { name: 'Save address' });
const retype = async (user: ReturnType<typeof userEvent.setup>, label: string, text: string) => {
  await user.clear(screen.getByLabelText(label));
  await user.type(screen.getByLabelText(label), text);
};

describe('Camera address and login', { timeout: 20_000 }, () => {
  it('asks for the password with a new address, and sends both together', async () => {
    const user = await open();
    expect(save()).toBeDisabled();
    expect(screen.queryByText(/Type the password again/)).toBeNull();
    await retype(user, 'IP address', ' 198.51.100.77 ');
    expect(screen.getByText(/Type the password again: the stored one is not sent/)).toBeInTheDocument();
    await user.type(screen.getByLabelText('Password'), 'typed-again');
    await user.click(save());
    await waitFor(() => expect(patches).toEqual([{ ip_address: '198.51.100.77', password: 'typed-again' }]));
    expect(await screen.findByText('Address and login saved')).toBeInTheDocument();
    await waitFor(() => expect(screen.getByLabelText('Password')).toHaveValue(''));
    await waitFor(() => expect(save()).toBeDisabled());
  });

  it('says what is missing when the server refuses the move, and keeps what was typed', async () => {
    const user = await open();
    await retype(user, 'RTSP port', '8554');
    await user.click(save());
    expect(await screen.findByText(/Nothing was changed\. This camera has a stored password/)).toHaveAttribute('role', 'alert');
    expect(screen.getByLabelText('RTSP port')).toHaveValue(8554);
    await user.type(screen.getByLabelText('Password'), 'x');
    expect(screen.queryByText(/Nothing was changed/)).toBeNull();
    await user.click(save());
    await waitFor(() => expect(patches[patches.length - 1]).toEqual({ port: 8554, password: 'x' }));
  });

  it('changes the login alone, without an address', async () => {
    const user = await open();
    await user.type(screen.getByLabelText('Username'), 'viewer');
    await user.type(screen.getByLabelText('Password'), 'new-one');
    await user.click(save());
    await waitFor(() => expect(patches).toEqual([{ username: 'viewer', password: 'new-one' }]));
  });

  it('says when a stream address with a login in it was left at the old address', async () => {
    camera.rtsp_main_stream = 'rtsp://***:***@198.51.100.20:554/cam';
    const user = await open();
    await retype(user, 'IP address', '198.51.100.77');
    await user.type(screen.getByLabelText('Password'), 'x');
    await user.click(save());
    expect(await screen.findByText(/A stream URL with a login in it was not moved/)).toBeInTheDocument();
  });

  it('says nothing of the stream addresses when the server moved them', async () => {
    camera.rtsp_main_stream = 'rtsp://198.51.100.20:554/cam';
    movesStreams = true;
    const user = await open();
    await retype(user, 'IP address', '198.51.100.77');
    await user.type(screen.getByLabelText('Password'), 'x');
    await user.click(save());
    expect(await screen.findByText('Address and login saved')).toBeInTheDocument();
    expect(screen.queryByText(/was not moved/)).toBeNull();
  });

  it('refuses a URL as an address, and the same address in other letters is no change', async () => {
    camera.ip_address = 'cam.example.test';
    const user = await open();
    await retype(user, 'IP address', 'CAM.example.test.');
    expect(save()).toBeDisabled();
    await retype(user, 'IP address', 'https://cam.example.test');
    expect(screen.getByText(/without https:\/\/ or a port/)).toBeInTheDocument();
    expect(save()).toBeDisabled();
  });

  it('is done after a save, also when the camera cannot be read again', async () => {
    // Walk of 2026-12-26: until the next read the card compared with the old address, so next to "saved" it asked for
    // the password again and Save stayed on.
    const user = await open();
    await retype(user, 'IP address', '198.51.100.77');
    await user.type(screen.getByLabelText('Password'), 'x');
    cameraReadsFail = true;
    await user.click(save());
    expect(await screen.findByText('Address and login saved')).toBeInTheDocument();
    await waitFor(() => expect(screen.getByLabelText('Password')).toHaveValue(''));
    expect(screen.getByLabelText('IP address')).toHaveValue('198.51.100.77');
    expect(screen.queryByText(/Type the password again/)).toBeNull();
    expect(save()).toBeDisabled();
  });

  it('reads the image settings again after a move: they came from the device at the old address', async () => {
    camera = { ...camera, vendor: 'hikvision', device_type: 'hikvision' };
    // The app keeps an answer for five minutes.
    const user = await open(new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 300_000 } } }));
    const imageReads = () => reads.filter((url) => url.endsWith('/image')).length;
    await user.click(screen.getByRole('tab', { name: 'Image' }));
    await waitFor(() => expect(imageReads()).toBe(1));
    await user.click(screen.getByRole('tab', { name: 'Overview' }));
    await retype(user, 'IP address', '198.51.100.77');
    await user.type(screen.getByLabelText('Password'), 'x');
    await user.click(save());
    expect(await screen.findByText('Address and login saved')).toBeInTheDocument();
    await user.click(screen.getByRole('tab', { name: 'Image' }));
    await waitFor(() => expect(imageReads()).toBe(2));
  });

  it('takes the user name as typed: a phone does not make "admin" into "Admin"', async () => {
    await open();
    expect(screen.getByLabelText('Username')).toHaveAttribute('autocapitalize', 'none');
  });

  it('says what an emptied port field needs', async () => {
    const user = await open();
    await user.clear(screen.getByLabelText('RTSP port'));
    expect(screen.getByText('Use a whole number from 1 to 65535.')).toBeInTheDocument();
  });

  it('says a refusal once, in the card', async () => {
    // The app's own client shows the server's English sentence for every change that does not handle its refusal.
    const user = await open(appQueryClient);
    await retype(user, 'RTSP port', '8554');
    await user.click(save());
    expect(await screen.findByText(/Nothing was changed\. This camera has a stored password/)).toBeInTheDocument();
    expect(screen.queryByText(/needs its password again in the same request/)).toBeNull();
  });

  it('says why an account that may move the camera but not manage it cannot save here', async () => {
    // It gets no "view only" line, since it can use PTZ.
    signIn('cameras.view', 'cameras.ptz');
    camera = { ...camera, vendor: 'hikvision', web_port: 80 };
    const user = await open();
    expect(screen.queryByText(/Fill in the user name or the password only/)).toBeNull();
    for (const name of ['Save address', 'Save addresses', 'Save port', 'Save key']) {
      const button = screen.getByRole('button', { name });
      expect(button, name).toBeDisabled();
      await user.hover(button.parentElement!);
      expect(await screen.findByRole('tooltip'), name).toHaveTextContent('Needs permission to manage cameras');
      await user.unhover(button.parentElement!);
      await user.keyboard('{Escape}');
    }
    expect(screen.getByLabelText('Web API port')).toHaveAttribute('readonly');
    expect(screen.getByLabelText('Encryption key')).toHaveAttribute('readonly');
  });

  it('is not there for a camera of a recorder, and changes nothing for an account that only looks', async () => {
    signIn('cameras.view');
    await open();
    expect(screen.getByLabelText('IP address')).toHaveAttribute('readonly');
    expect(save()).toBeDisabled();
    cleanup();
    camera = { ...camera, nvr_id: 'nvr-1' };
    renderWithProviders(<CameraDetailPage />, { initialPath: `/cameras/${CAMERA_ID}/overview`, routePath: '/cameras/:id/:tab' });
    await screen.findByText('Device information');
    expect(screen.queryByRole('button', { name: 'Save address' })).toBeNull();
  });
});

it('reads where a stored stream address leads', () => {
  expect(leadsTo('rtsp://***:***@198.51.100.20:554/cam', '198.51.100.20')).toBe(true);
  expect(leadsTo('rtsp://198.51.100.20/cam', '198.51.100.20', 554)).toBe(true);
  expect(leadsTo('rtsp://198.51.100.20:8554/cam', '198.51.100.20', 554)).toBe(false);
  expect(leadsTo('rtsp://[2001:db8::5]:554/cam', '2001:db8::5')).toBe(true);
  expect(leadsTo('rtsp://other.example.test/cam', '198.51.100.20')).toBe(false);
  expect(leadsTo('(hidden: it holds a credential)', '198.51.100.20')).toBe(false);
  expect(leadsTo(null, '198.51.100.20')).toBe(false);
});
