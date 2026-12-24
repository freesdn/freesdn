// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** What the VPN page says when the server reports a VPN event. The payloads are the ones of backend vpn_alerts.py. */
import { act, screen } from '@testing-library/react';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import VPNPage from '../VPNPage';

const oldAdapter = api.defaults.adapter;
beforeEach(() => { api.defaults.adapter = demoAxiosAdapter; });
afterEach(() => { api.defaults.adapter = oldAdapter; });

it.each([
  ['vpn_connection_down', { name: 'Branch', error: 'timed out' }, 'Branch has disconnected.'],
  ['vpn_health_degraded', { name: 'Branch', latency_ms: 312.4, threshold_ms: 200 }, 'Branch answers slowly: 312 ms. The limit is 200 ms.'],
  ['vpn_tunnel_status_changed', { tunnel_id: 't1', old_status: 'active', new_status: 'error' }, 'New status of a VPN tunnel: Error.'],
  ['vpn_reconnect_exhausted', { name: 'Branch', total_attempts: 5 }, 'All reconnection attempts for Branch have been exhausted.'],
])('says what happened on %s', async (type, data, message) => {
  renderWithProviders(<VPNPage />, { initialPath: '/vpn', routePath: '/vpn/*' });
  await screen.findAllByRole('tab');
  act(() => { window.dispatchEvent(new CustomEvent('freesdn:vpn-event', { detail: { type, data } })); });
  expect(await screen.findByText(message)).toBeInTheDocument();
});
