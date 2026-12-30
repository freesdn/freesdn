// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A detail page whose record cannot be read, opened from a link or after a reload. Before, some said only "Failed to
 * load" under no heading, with nothing to go back by: a screen reader found no page, and the only way on was the menu.
 */
import { afterEach, beforeEach, expect, it } from 'vitest';
import { screen } from '@testing-library/react';
import { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import type { ReactElement } from 'react';

import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api';
import AgentDetailPage from '@/pages/agents/AgentDetailPage';
import CameraDetailPage from '@/pages/cameras/CameraDetailPage';
import NVRDetailPage from '@/pages/cameras/NVRDetailPage';
import ControllerDetailPage from '@/pages/controllers/ControllerDetailPage';
import DeviceDetailPage from '@/pages/devices/DeviceDetailPage';
import GatewayDetailPage from '@/pages/firewall/GatewayDetailPage';
import PluginDetailPage from '@/pages/marketplace/PluginDetailPage';
import OrganizationDetailPage from '@/pages/organizations/OrganizationDetailPage';
import SiteDetailPage from '@/pages/sites/SiteDetailPage';
import PBXDetailPage from '@/pages/voip/PBXDetailPage';
import PhoneDetailPage from '@/pages/voip/PhoneDetailPage';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';

const ID = '5b6c7d8e-1111-4222-8333-444455556666';
const oldAdapter = api.defaults.adapter;
let status = 503;
beforeEach(() => {
  useAuthStore.setState({
    user: { id: 'u1', username: 'u', email: 'u@example.invalid', organization_id: 'o1', role: 'admin', is_active: true, permissions: ['*'], roles: ['admin'] } as unknown as User,
    isAuthenticated: true,
  });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if (!config.url?.includes(ID)) return demoAxiosAdapter(config);
    const response = { data: { error: { code: status, message: 'x' } }, status, statusText: '', headers: {}, config } as AxiosResponse;
    throw new AxiosError('x', 'ERR', config, {}, response);
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

const PAGES: Array<[string, ReactElement, string]> = [
  ['agent', <AgentDetailPage />, '/agents/:id'],
  ['camera', <CameraDetailPage />, '/cameras/:id'],
  ['recorder', <NVRDetailPage />, '/cameras/nvrs/:id'],
  ['controller', <ControllerDetailPage />, '/controllers/:id'],
  ['device', <DeviceDetailPage />, '/devices/:deviceId'],
  ['gateway', <GatewayDetailPage />, '/firewall/gateways/:id'],
  ['plugin', <PluginDetailPage />, '/marketplace/:slug'],
  ['organization', <OrganizationDetailPage />, '/organizations/:orgId'],
  ['site', <SiteDetailPage />, '/sites/:siteId'],
  ['PBX', <PBXDetailPage />, '/voip/pbx/:id'],
  ['phone', <PhoneDetailPage />, '/voip/phones/:id'],
];
const cases = PAGES.flatMap(([what, page, route]) => [503, 404].map((code) => [what, code, page, route] as const));

it.each(cases)('the %s page has a heading and a way back after a %i', async (_what, code, page, routePath) => {
  status = code;
  renderWithProviders(page, { routePath, initialPath: routePath.replace(/:\w+$/, ID) });
  expect(await screen.findByRole('heading', { level: 1 }, { timeout: 4000 })).toHaveTextContent(/\w/);
  const ways = [...screen.queryAllByRole('link'), ...screen.queryAllByRole('button')].map((el) => el.textContent || el.getAttribute('aria-label') || '');
  expect(ways.filter((name) => /back/i.test(name))).not.toHaveLength(0);
  // A record that is gone offers no "Try again": it could never work.
  expect(ways.filter((name) => /try again|retry/i.test(name))).toHaveLength(code === 404 ? 0 : 1);
});
