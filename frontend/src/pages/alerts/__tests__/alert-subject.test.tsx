// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A rule raises one alert for each device, all titled "[CRITICAL] Device offline", with the reading as the message:
 * which device it was could not be seen on either page. The details name the device and the site.
 */
import { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { cleanup, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import AlertRulesPage from '@/pages/enterprise/alert-rules/AlertRulesPage';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import AlertsPage from '../AlertsPage';

vi.setConfig({ testTimeout: 30_000 });
const DEVICE = '10101010-1010-4010-8010-101010101010';
const SITE = '20202020-2020-4020-8020-202020202020';
const oldAdapter = api.defaults.adapter;
let read: string[] = [];
let status = 200;

beforeEach(() => {
  read = [];
  status = 200;
  useAuthStore.setState({ user: makeUser(), isAuthenticated: true });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const url = String(config.url);
    const name = { [`/devices/${DEVICE}`]: 'hq-core-sw', [`/sites/${SITE}`]: 'HQ Campus' }[url];
    if (name) {
      read.push(url);
      const response = { config, data: { name }, status, statusText: '', headers: {} } as AxiosResponse;
      if (status !== 200) throw new AxiosError('refused', undefined, config, {}, response);
      return response;
    }
    const answer = await demoAxiosAdapter(config);
    const alerts = (answer.data as { alerts?: object[] } | null)?.alerts;
    if (!alerts?.length || !url.startsWith('/alert')) return answer;
    return { ...answer, data: { ...answer.data, alerts: [{ ...alerts[0], device_id: DEVICE, site_id: SITE }] } };
  };
});
afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

describe.each([
  ['the alerts page', AlertsPage, '/alerts/rules', '/alerts/:tab?'],
  ['the alert rules page', AlertRulesPage, '/alert-rules/alerts', '/alert-rules/:tab?'],
])('the details of an alert on %s', (_name, Page, initialPath, routePath) => {
  const open = async () => {
    renderWithProviders(<Page />, { initialPath, routePath });
    await userEvent.setup().click((await screen.findAllByRole('button', { name: /^View / }))[0]);
    return within(await screen.findByRole('dialog'));
  };

  it('name the device and the site, and lead to them', async () => {
    const details = await open();
    expect(await details.findByRole('link', { name: 'hq-core-sw' })).toHaveAttribute('href', `/devices/${DEVICE}`);
    expect(await details.findByRole('link', { name: 'HQ Campus' })).toHaveAttribute('href', `/sites/${SITE}`);
  });

  it('say that a device is gone, and only then', async () => {
    status = 404;
    expect(await (await open()).findAllByText('No longer in FreeSDN')).toHaveLength(2);
    cleanup();
    status = 500;
    expect(await (await open()).findAllByText('The name could not be read', {}, { timeout: 8000 })).toHaveLength(2);
  });

  it('ask for nothing that the person may not read', async () => {
    useAuthStore.setState({ user: makeUser({ is_org_admin: false, is_superuser: false, permissions: ['alert:read', 'site:read'] }), isAuthenticated: true });
    const details = await open();
    expect(await details.findByRole('link', { name: 'HQ Campus' })).toBeInTheDocument();
    expect(details.queryByText('Device')).toBeNull();
    expect(read).toEqual([`/sites/${SITE}`]);
  });
});
