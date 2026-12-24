// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * E1250: only devices in the state "managed" were offered for a bulk job. A device that a controller reports or that
 * was adopted on the Discovery page stays "discovered", and the server runs the job on it all the same.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen } from '@testing-library/react';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import { DevicePicker } from '../DevicePicker';

const device = (name: string, more: object) => ({ id: name, name, ip_address: null, status: 'online', is_active: true, is_managed: true, lifecycle_state: 'discovered', ...more });
const devices = [
  device('from a controller', {}),
  device('managed one', { lifecycle_state: 'managed' }),
  device('switched off', { status: 'offline' }),
  device('waits for adoption', { status: 'adopting' }),
  device('in maintenance', { status: 'maintenance' }),
  device('taken out', { lifecycle_state: 'decommissioned' }),
  device('deactivated', { is_active: false }),
  device('not managed', { is_managed: false }),
];
const oldAdapter = api.defaults.adapter;
beforeEach(() => {
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => ({ config, data: { items: devices, total: devices.length, page: 1, per_page: 500, pages: 1 }, status: 200, statusText: '', headers: {} }) as AxiosResponse;
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

it('offers the devices a job runs on', async () => {
  renderWithProviders(<DevicePicker value={[]} onChange={() => {}} label="Devices" max={5} />);
  await screen.findByText('managed one');
  expect(screen.getAllByRole('checkbox').map((box) => document.querySelector(`label[for="${box.id}"]`)?.textContent)).toEqual(['from a controller', 'managed one', 'switched off']);
});
