// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * SORT E91 (lab, 2026-12-19): /health said "3 sites, 8 devices" while Devices and the dashboard said 9, with no word
 * why. The 9th was found by discovery and never adopted; such devices are not polled, so they have no health record.
 * The page now says how many devices have none, and why, from the device total it already can read.
 */
import { afterEach, beforeEach, expect, it } from 'vitest';
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen } from '@testing-library/react';
import { api } from '@/lib/api/client';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { renderWithProviders } from '@/test-utils';
import HealthDashboardPage from '../HealthDashboardPage';

const oldAdapter = api.defaults.adapter;
let extra = 1;
beforeEach(() => {
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const url = String(config.url);
    if (url.includes('/devices/stats/summary')) {
      const org = (await demoAxiosAdapter({ ...config, url: '/enterprise/health/organization', params: {} } as InternalAxiosRequestConfig)) as AxiosResponse;
      const count = (org.data as { device_count: number }).device_count;
      return { data: { total_devices: count + extra, online_devices: 0, offline_devices: 0, by_status: {}, by_type: {} }, status: 200, statusText: 'OK', headers: {}, config } as AxiosResponse;
    }
    return demoAxiosAdapter(config);
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; extra = 1; });

it('says how many devices have no health record, and why', async () => {
  renderWithProviders(<HealthDashboardPage />, { initialPath: '/health', routePath: '/health/:tab?' });
  expect(await screen.findByText(/1 device has no health record\. FreeSDN measures adopted \(managed\) devices every few minutes; a discovered device is measured once it is adopted\./)).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'See devices' })).toBeInTheDocument();
});

it('says nothing when every device is measured', async () => {
  extra = 0;
  renderWithProviders(<HealthDashboardPage />, { initialPath: '/health', routePath: '/health/:tab?' });
  expect(await screen.findByText(/Aggregated health across/)).toBeInTheDocument();
  expect(screen.queryByText(/no health record/)).toBeNull();
});
