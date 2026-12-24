// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** A gateway that was just added read "Offline" in red, although nobody had asked it yet. */
import { expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import FirewallPage from '../FirewallPage';
import { renderWithProviders } from '@/test-utils';
import { gatewayOnline } from '@/lib/gatewayOnline';

const gw = (name: string, extra: Record<string, unknown>) => ({
  id: name, name, vendor: 'opnsense', host: '192.0.2.1', port: 443, site_id: 's-1', organization_id: 'o-1', verify_ssl: true,
  sync_enabled: true, sync_interval_seconds: 300, sync_status: 'never', is_online: false, last_seen_at: null, last_sync_at: null, settings: {}, ...extra,
});
const rows = [
  gw('new-gw', {}),
  gw('lost-gw', { last_seen_at: '2026-12-20T10:00:00Z' }),
  gw('failed-gw', { last_sync_at: '2026-12-20T10:00:00Z', sync_status: 'failed' }),
  gw('good-gw', { is_online: true, last_seen_at: '2026-12-20T10:00:00Z' }),
];

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  const none = vi.fn().mockResolvedValue({ data: [] });
  return {
    ...actual,
    gatewayApi: { getAll: vi.fn(async () => ({ data: rows })), getSummary: vi.fn().mockResolvedValue({ data: null }) },
    firewallApi: { getRules: none, getNATRules: none, getVPNTunnels: none, getAlerts: none, getLogs: none, getVPNStats: none, getAlertStats: none },
    sitesApiV2: { list: vi.fn().mockResolvedValue({ data: { items: [] } }) },
  };
});

it('knows a gateway that nobody has asked from one that does not answer', () => {
  expect(rows.map((r) => gatewayOnline(r as never))).toEqual([null, false, false, true]);
  expect(gatewayOnline({})).toBeNull();
});

it.each([['new-gw', 'Unknown'], ['lost-gw', 'Offline'], ['failed-gw', 'Offline'], ['good-gw', 'Online']])('lists %s as %s', async (name, word) => {
  renderWithProviders(<FirewallPage />, { initialPath: '/firewall/gateways' });
  const row = (await screen.findAllByText(name)).map((el) => el.closest('tr')).find(Boolean) as HTMLElement;
  for (const each of ['Unknown', 'Offline', 'Online']) {
    if (each === word) expect(row.textContent).toContain(each); else expect(row.textContent).not.toContain(each);
  }
});
