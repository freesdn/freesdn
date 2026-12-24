// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A card or a list that reads by itself. When that one read failed, the card was left out or empty without a word:
 * no reviews, no call log, no VPN configurations, a controller with only its old device count.
 */
import { afterEach, beforeEach, expect, it } from 'vitest';
import { screen } from '@testing-library/react';
import { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import type { ReactElement } from 'react';

import { ControllerDetailsSheet } from '@/components/controllers/ControllerDetailsSheet';
import { demoIds } from '@/demo/identity';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api';
import PluginDetailPage from '@/pages/marketplace/PluginDetailPage';
import AISettingsPage from '@/pages/settings/AISettingsPage';
import SiteDetailPage from '@/pages/sites/SiteDetailPage';
import { renderWithProviders } from '@/test-utils';

const oldAdapter = api.defaults.adapter;
let failing = /^$/;
beforeEach(() => {
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if (!failing.test(config.url ?? '')) return demoAxiosAdapter(config);
    const response = { data: { error: { code: 500, message: 'x' } }, status: 500, statusText: '', headers: {}, config } as AxiosResponse;
    throw new AxiosError('x', 'ERR', config, {}, response);
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

const controller = { id: demoIds.unifi, name: 'UniFi Branch', controller_type: 'unifi', device_count: 3, is_active: true, host: 'unifi.example.invalid', port: 443, status: 'connected' } as never;
const CASES: Array<[string, ReactElement, string, string, RegExp, string]> = [
  ['plugin reviews', <PluginDetailPage />, '/marketplace/:slug', '/marketplace/hello-world', /\/reviews$/, 'The reviews could not be loaded.'],
  ['AI call log', <AISettingsPage />, '/settings/ai', '/settings/ai', /\/ai\/governance\/logs/, 'The call log could not be loaded.'],
  ["site's VPN configurations", <SiteDetailPage />, '/sites/:siteId/:tab', `/sites/${demoIds.hq}/vpn`, /\/vpn\/.*configs/, 'Failed to load VPN configuration'],
  ['controller panel', <ControllerDetailsSheet controller={controller} open onOpenChange={() => undefined} />, '/controllers', '/controllers', /\/metadata$/, 'Failed to load device data.'],
];

it.each(CASES)('%s: a read that failed is said, with a retry', async (_what, page, routePath, initialPath, url, text) => {
  failing = url;
  renderWithProviders(page, { routePath, initialPath });
  const note = (await screen.findByText(text)).closest('[role=alert]') as HTMLElement;
  expect(note.querySelector('button')).not.toBeNull();
});
