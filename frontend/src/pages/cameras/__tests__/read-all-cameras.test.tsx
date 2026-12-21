// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The backend serves at most 100 cameras a page. Until 2026-12-08 the camera wall, its pop-out, multi-playback, the
 * display wall and the events filter read one page, so on a site with 250 cameras 150 could not be picked (and the
 * events list named them "Unknown camera"). They read every page now. The NVR list (one page of 200) says when
 * the server holds more.
 */
import type { AxiosResponse } from 'axios';
import { cleanup, screen } from '@testing-library/react';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import CameraWallPage from '../CameraWallPage';
import NVRListPage from '../NVRListPage';
import { readAllCameras } from '../readAllCameras';

const oldAdapter = api.defaults.adapter;
const ALL = Array.from({ length: 250 }, (_, i) => ({ id: `cam-${i}`, name: `cam-${i}`, status: 'online', ip_address: `10.0.${i >> 8}.${i & 255}` }));
let pages: number[] = [];

beforeEach(() => {
  pages = [];
  api.defaults.adapter = async (config) => {
    const reply = (data: unknown) => ({ config, data, status: 200, statusText: 'OK', headers: {} } as AxiosResponse);
    if (String(config.url).replace(/\/$/, '') === '/cameras') {
      const limit = Number(config.params?.limit ?? 100);
      const offset = Number(config.params?.offset ?? 0);
      if (limit > 100) throw new Error('the backend refuses a limit over 100');
      pages.push(offset);
      return reply({ items: ALL.slice(offset, offset + limit), total: ALL.length, limit, offset });
    }
    if (String(config.url).replace(/\/$/, '') === '/cameras/nvrs') {
      return reply({ items: [{ id: 'nvr-1', name: 'nvr-1', ip_address: '192.0.2.10', status: 'online', vendor: 'hikvision' }], total: 250, limit: 200, offset: 0 });
    }
    return reply({ items: [], total: 0 });
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

it('reads every page of the camera list', async () => {
  const all = await readAllCameras({});
  expect(all.items).toHaveLength(250);
  expect(all.total).toBe(250);
  expect(pages).toEqual([0, 100, 200]);
});

it('the camera wall offers every camera of the site', async () => {
  renderWithProviders(<CameraWallPage />, { initialPath: '/cameras/wall' });
  expect(await screen.findByText('250 cameras available')).toBeInTheDocument();
});

it('the NVR list says it shows part of what the server holds', async () => {
  renderWithProviders(<NVRListPage />, { initialPath: '/cameras/nvrs' });
  expect(await screen.findByText(/Showing 1 of 250\./)).toBeInTheDocument();
});
