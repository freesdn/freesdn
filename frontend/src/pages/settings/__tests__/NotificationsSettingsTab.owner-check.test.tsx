// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * SORT row 50: Settings > Notifications counts the providers that wait for an owner check and links to the
 * providers page, where a super administrator confirms or removes them.
 */
import { afterEach, beforeEach, expect, it } from 'vitest';
import { screen } from '@testing-library/react';
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { AxiosHeaders } from 'axios';
import { api } from '@/lib/api/client';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { useAuthStore } from '@/stores/authStore';
import { makeUser, renderWithProviders } from '@/test-utils';
import { NotificationsSettingsTab } from '../NotificationsSettingsTab';

const base = {
  provider_type: 'slack', channel: 'slack', is_enabled: true, is_default: false, is_verified: true,
  rate_limit_per_hour: 100, rate_limit_per_day: 1000, created_at: '2026-12-01T10:00:00Z',
  updated_at: '2026-12-01T10:00:00Z', config_summary: {},
};
const oldAdapter = api.defaults.adapter;
const oldUser = useAuthStore.getState().user;
beforeEach(() => {
  useAuthStore.setState({ user: makeUser({ role: 'org_admin', is_org_admin: true }) });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if (config.method === 'get' && /\/notifications\/providers\/?$/.test(String(config.url))) {
      return {
        data: [
          { ...base, id: '0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d', name: 'Old platform Slack', owner_check_pending: true },
          { ...base, id: '5e6f7a8b-9c0d-4e1f-8a2b-3c4d5e6f7a8b', name: 'Ops Slack', owner_check_pending: false },
        ],
        status: 200, statusText: 'OK', headers: new AxiosHeaders(), config,
      } as AxiosResponse;
    }
    return demoAxiosAdapter(config);
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; useAuthStore.setState({ user: oldUser }); });

it('counts providers waiting for an owner check and links to the providers page', async () => {
  renderWithProviders(<NotificationsSettingsTab />);
  expect(await screen.findByText('1 provider needs an owner check')).toBeInTheDocument();
  expect(screen.getByRole('link', { name: 'Check providers' })).toHaveAttribute('href', '/notification-providers');
});

it('leaves the providers out for an account that may not read them', async () => {
  useAuthStore.setState({ user: makeUser({ role: 'operator', is_org_admin: false, is_superuser: false }) });
  const asked: string[] = [];
  const answer = api.defaults.adapter as (config: InternalAxiosRequestConfig) => Promise<AxiosResponse>;
  api.defaults.adapter = (config) => { asked.push(String(config.url)); return answer(config); };
  renderWithProviders(<NotificationsSettingsTab />);
  expect(await screen.findByRole('button', { name: /Save/ })).toBeInTheDocument();
  expect(asked.filter((url) => url.includes('/notifications/providers'))).toEqual([]);
  expect(screen.queryByRole('link', { name: /providers/i })).not.toBeInTheDocument();
});
