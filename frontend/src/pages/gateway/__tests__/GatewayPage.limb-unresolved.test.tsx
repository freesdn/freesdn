// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Row 47: a limb write whose answer was lost was shown as failed (and none-took when nothing else landed). The
 * limb may have the VLAN, so the toast now says so apart from the failures, and its retry leaves that limb out.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import { useSiteStore } from '@/stores/siteStore';
import { demoIds } from '@/demo/identity';
import GatewayPage from '../GatewayPage';

const oldAdapter = api.defaults.adapter;
const sent: unknown[] = [];

beforeEach(() => {
  sent.length = 0;
  useSiteStore.setState({ selectedSiteId: demoIds.hq });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if (config.method === 'post' && String(config.url).endsWith('/distribute') && String(config.url).includes('reconciliation')) {
      sent.push(JSON.parse(String(config.data ?? '{}')));
      return {
        config, status: 200, statusText: 'OK', headers: {},
        data: {
          distributed: 1, skipped: 0, failed: 2, partial_failure: true, failed_devices: ['dev-sw-2'],
          errors: ['dev-sw-2: refused', '1 limb(s) may have the VLAN: check them and discard their pending changes before retrying them'],
          details: [
            { device_id: 'dev-sw-1', vlan_id: 40, action: 'created' },
            { device_id: 'dev-sw-2', vlan_id: 40, action: 'failed', error: 'refused' },
            { device_id: 'dev-sw-3', vlan_id: 40, action: 'failed', error: 'outcome unknown: read timed out' },
          ],
        },
      } as AxiosResponse;
    }
    return (await demoAxiosAdapter(config)) as AxiosResponse;
  };
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useSiteStore.setState({ selectedSiteId: null });
});

it('tells the unresolved write apart from the failed one and retries only the failed limb', async () => {
  const user = userEvent.setup();
  renderWithProviders(<GatewayPage />, { initialPath: '/firewall/orchestration/reconciliation', routePath: '/firewall/orchestration/*' });
  await user.click(await screen.findByRole('button', { name: /Distribute to limbs/ }));
  expect(await screen.findByText('Distribution incomplete')).toBeInTheDocument();
  expect(screen.getByText(/VLAN writes that landed and stay: 1. Not landed: 1. Reasons: dev-sw-2: refused/)).toBeInTheDocument();
  expect(screen.getByText(/1 write's answer was lost, so its limb may have the VLAN/)).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Retry failed devices' }));
  expect(sent[sent.length - 1]).toMatchObject({ device_ids: ['dev-sw-2'] });
});
