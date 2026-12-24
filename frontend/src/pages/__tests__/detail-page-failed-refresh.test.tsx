// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A detail page whose background refresh fails keeps the record on screen and says that it is old. Before, any failed
 * refresh (a busy database, a restart of the server) replaced the whole page with "not found", as if the camera or
 * the site had been deleted, and took along what the operator was typing. Only a 404 means that it is gone.
 */
import { afterEach, beforeEach, expect, it } from 'vitest';
import { act, screen, waitFor } from '@testing-library/react';
import { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import type { ReactElement } from 'react';

import { demoNvrs } from '@/demo/fixtures';
import { demoCameraId, demoIds } from '@/demo/identity';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api';
import CameraDetailPage from '@/pages/cameras/CameraDetailPage';
import NVRDetailPage from '@/pages/cameras/NVRDetailPage';
import ControllerDetailPage from '@/pages/controllers/ControllerDetailPage';
import DeviceDetailPage from '@/pages/devices/DeviceDetailPage';
import { UniFiControllerPage } from '@/pages/firewall/UniFiControllerPage';
import PluginDetailPage from '@/pages/marketplace/PluginDetailPage';
import SiteDetailPage from '@/pages/sites/SiteDetailPage';
import { makeTestQueryClient, renderWithProviders } from '@/test-utils';

const oldAdapter = api.defaults.adapter;
let status = 200;
let record = '';
beforeEach(() => {
  status = 200;
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if (status === 200 || config.url?.replace(/\/$/, '') !== record) return demoAxiosAdapter(config);
    const response = { data: { error: { code: status, message: 'x' } }, status, statusText: '', headers: {}, config } as AxiosResponse;
    throw new AxiosError('x', 'ERR', config, {}, response);
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

const camera = demoCameraId('cam-front-door');
const PAGES: Array<[string, ReactElement, string, string, string, string]> = [
  ['camera', <CameraDetailPage />, '/cameras/:id', `/cameras/${camera}`, `/cameras/${camera}`, 'Front Door Camera'],
  ['recorder', <NVRDetailPage />, '/cameras/nvrs/:id', `/cameras/nvrs/${demoNvrs[0].id}`, `/cameras/nvrs/${demoNvrs[0].id}`, demoNvrs[0].name],
  ['controller', <ControllerDetailPage />, '/controllers/:id', `/controllers/${demoIds.unifi}`, `/controllers/${demoIds.unifi}`, 'UniFi Branch'],
  ['UniFi controller', <UniFiControllerPage />, '/unifi/:id', `/unifi/${demoIds.unifi}`, `/controllers/${demoIds.unifi}`, 'UniFi Branch'],
  ['device', <DeviceDetailPage />, '/devices/:deviceId', '/devices/dev-sw-core', '/devices/dev-sw-core', 'HQ-Core-SW-01'],
  ['site', <SiteDetailPage />, '/sites/:siteId', `/sites/${demoIds.hq}`, `/sites/${demoIds.hq}`, 'HQ Campus'],
  ['plugin', <PluginDetailPage />, '/marketplace/:slug', '/marketplace/hello-world', '/marketplace/plugins/hello-world', 'Hello World'],
];

it.each(PAGES)('the %s page stays, with a note, when a refresh fails, and goes when it is gone', async (_what, page, routePath, initialPath, url, name) => {
  record = url;
  const queryClient = makeTestQueryClient();
  renderWithProviders(page, { queryClient, routePath, initialPath });
  const title = { level: 1, name: new RegExp(name) };
  expect(await screen.findByRole('heading', title)).toBeInTheDocument();
  const note = /^Could not refresh\./;
  expect(screen.queryByText(note)).toBeNull();

  status = 503;
  await act(async () => { await queryClient.refetchQueries(); });
  expect(await screen.findByText(note)).toBeInTheDocument();
  expect(screen.getByRole('heading', title)).toBeInTheDocument();

  status = 404;
  await act(async () => { await queryClient.refetchQueries(); });
  await waitFor(() => expect(screen.queryByRole('heading', title)).toBeNull());
});
