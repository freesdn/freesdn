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
import { useAuthStore, type User } from '@/stores/authStore';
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
  expect(await screen.findByText(/1 device has no health record\. FreeSDN measures the devices it manages, every few minutes\. It leaves out devices that wait for their adoption/)).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'See lifecycle states' })).toBeInTheDocument();
});

it('says nothing when every device is measured', async () => {
  extra = 0;
  renderWithProviders(<HealthDashboardPage />, { initialPath: '/health', routePath: '/health/:tab?' });
  expect(await screen.findByText(/Aggregated health across/)).toBeInTheDocument();
  expect(screen.queryByText(/no health record/)).toBeNull();
});

it('offers no reconciliation to an account that may only look', async () => {
  const before = useAuthStore.getState().user;
  useAuthStore.setState({ user: { id: 'u-1', email: 'viewer@example.com', is_superuser: false, permissions: ['device:read', 'config:read'] } as unknown as User });
  try {
    renderWithProviders(<HealthDashboardPage />, { initialPath: '/health', routePath: '/health/:tab?' });
    expect(await screen.findByRole('button', { name: /^Reconcile/ })).toBeDisabled();
    expect(screen.getByText('Your access lets you view this page, but not change anything on it.')).toBeInTheDocument();
  } finally {
    useAuthStore.setState({ user: before });
  }
});
