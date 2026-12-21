// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The Sync log shows what the two sync writers record: success, partial (translated, not the raw word) and failed,
 * a section a periodic sync could not store, and no Failed column (no writer sets items_failed). MikroTik has its own
 * tab set and shows the same history (and, since dfcf30fae, the Logs tab).
 */
import { describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import GatewayDetailPage from '../GatewayDetailPage';
import { renderWithProviders } from '@/test-utils';

const { ID, logs, gateway } = vi.hoisted(() => {
  const ID = '12345678-1234-4123-8123-123456789abc';
  const base = { gateway_id: ID, finished_at: null, duration_ms: 1200, items_failed: 0, error: null };
  const logs = [
    { ...base, id: 's1', started_at: '2026-12-06T10:00:00Z', status: 'success', items_synced: 21, details: { firewall_rules: 8, errors: { dhcp_leases: 'DataError' } } },
    { ...base, id: 's2', started_at: '2026-12-06T09:00:00Z', status: 'partial', items_synced: 12, details: { firewall_rules: 8 }, error: 'The gateway stopped answering part-way through the sync.' },
  ];
  const gateway = { vendor: 'opnsense' };
  return { ID, logs, gateway };
});
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  const getById = vi.fn(async (id: string) => ({ data: { id, name: 'Sync log gateway', vendor: gateway.vendor, host: 'gateway.example.test', port: 443, is_online: true, settings: {} } }));
  const getSyncLogs = vi.fn().mockResolvedValue({ data: logs });
  const empty = vi.fn().mockResolvedValue({ data: {} });
  return { ...actual, gatewayApi: new Proxy({ getById, getSyncLogs }, { get: (target, name) => name in target ? target[name as keyof typeof target] : empty }), sitesApiV2: { list: vi.fn().mockResolvedValue({ data: { items: [] } }) } };
});

describe('gateway sync log', () => {
  it('translates partial, names a section that was not stored, and has no Failed column', async () => {
    renderWithProviders(<GatewayDetailPage />, { initialPath: `/firewall/gateways/${ID}/sync`, routePath: '/firewall/gateways/:id/:tab' });
    expect(await screen.findByText('Partial')).toBeInTheDocument();
    expect(screen.queryByText('partial')).not.toBeInTheDocument();
    expect(screen.getByText('Not stored: DHCP leases')).toBeInTheDocument();
    expect(screen.getByText('The gateway stopped answering part-way through the sync.')).toBeInTheDocument();
    expect(screen.queryByRole('columnheader', { name: 'Failed' })).not.toBeInTheDocument();
  });

  it('is a tab on a MikroTik gateway too', async () => {
    gateway.vendor = 'mikrotik';
    try {
      renderWithProviders(<GatewayDetailPage />, { initialPath: `/firewall/gateways/${ID}/sync`, routePath: '/firewall/gateways/:id/:tab' });
      expect(await screen.findByText('Partial')).toBeInTheDocument();
      expect(screen.getByTestId('tab-sync')).toHaveAttribute('aria-selected', 'true');
      expect(screen.getByTestId('tab-mtk-vpn')).toBeInTheDocument();
      expect(screen.getByTestId('tab-logs')).toBeInTheDocument();
    } finally {
      gateway.vendor = 'opnsense';
    }
  });
});
