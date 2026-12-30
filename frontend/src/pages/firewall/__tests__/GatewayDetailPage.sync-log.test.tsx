// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The Sync log shows what the two sync writers record: success, partial (translated, not the raw word) and failed,
 * a section a periodic sync could not store, and no Failed column (no writer sets items_failed). MikroTik has its own
 * tab set and shows the same history (and, since dfcf30fae, the Logs tab).
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import GatewayDetailPage from '../GatewayDetailPage';
import { renderWithProviders } from '@/test-utils';

const { ID, logs, bothKinds, gateway } = vi.hoisted(() => {
  const ID = '12345678-1234-4123-8123-123456789abc';
  const base = { gateway_id: ID, finished_at: null, duration_ms: 1200, items_failed: 0, error: null };
  const logs = [
    { ...base, id: 's1', started_at: '2026-12-06T10:00:00Z', status: 'success', items_synced: 21, details: { firewall_rules: 8, errors: { dhcp_leases: 'DataError' } } },
    { ...base, id: 's2', started_at: '2026-12-06T09:00:00Z', status: 'partial', items_synced: 12, details: { firewall_rules: 8 }, error: 'The gateway stopped answering part-way through the sync.' },
  ];
  // gateway/services/sync_service.py puts a failed read and a failed write into details.errors.
  const bothKinds = [
    { ...base, id: 's3', started_at: '2026-12-06T08:00:00Z', status: 'partial', items_synced: 9, details: { firewall_rules: 8, errors: { vpn_tunnels: 'not read: wireguard, ipsec', nat_rules: 'no such command' } } },
    { ...base, id: 's4', started_at: '2026-12-06T07:00:00Z', status: 'partial', items_synced: 9, details: { firewall_rules: 8, errors: { nat_rules: 'HTTP 404 from the device', dhcp_leases: 'IntegrityError', interfaces: 'read, but not stored: DataError', identity: 'KeyError' } } },
  ];
  const gateway = { vendor: 'opnsense', logs: logs as unknown[] };
  return { ID, logs, bothKinds, gateway };
});
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  const getById = vi.fn(async (id: string) => ({ data: { id, name: 'Sync log gateway', vendor: gateway.vendor, host: 'gateway.example.test', port: 443, is_online: true, settings: {} } }));
  const getSyncLogs = vi.fn(async () => ({ data: gateway.logs }));
  const empty = vi.fn().mockResolvedValue({ data: {} });
  return { ...actual, gatewayApi: new Proxy({ getById, getSyncLogs }, { get: (target, name) => name in target ? target[name as keyof typeof target] : empty }), sitesApiV2: { list: vi.fn().mockResolvedValue({ data: { items: [] } }) } };
});

beforeEach(() => { gateway.logs = logs; });

describe('gateway sync log', () => {
  it('translates partial, names a section that was not stored, and has no Failed column', async () => {
    renderWithProviders(<GatewayDetailPage />, { initialPath: `/firewall/gateways/${ID}/sync`, routePath: '/firewall/gateways/:id/:tab' });
    expect(await screen.findByText('Partial')).toBeInTheDocument();
    expect(screen.queryByText('partial')).not.toBeInTheDocument();
    expect(screen.getByText('Not stored: DHCP leases')).toBeInTheDocument();
    expect(screen.getByText('The gateway stopped answering part-way through the sync.')).toBeInTheDocument();
    expect(screen.queryByRole('columnheader', { name: 'Failed' })).not.toBeInTheDocument();
  });

  it('tells a part that was not read from one that was read and not stored', async () => {
    gateway.logs = bothKinds;
    renderWithProviders(<GatewayDetailPage />, { initialPath: `/firewall/gateways/${ID}/sync`, routePath: '/firewall/gateways/:id/:tab' });
    expect(await screen.findByText('Not read: VPN tunnels (WireGuard, IPsec), NAT rules')).toBeInTheDocument();
    // An exception's bare name says neither: the server uses it for a failed read and for a failed write.
    expect(screen.getByText('Not read: NAT rules · Not stored: DHCP leases, interfaces · Not updated: name and version')).toBeInTheDocument();
  });

  it('takes the parts that could not be stored from the server, whatever the reason says', async () => {
    gateway.logs = [{ ...logs[0], id: 's5', status: 'partial', details: { firewall_rules: 8, errors: { interfaces: 'ValueError', nat_rules: 'HTTP 404 from the device' }, not_stored: ['interfaces'] } }];
    renderWithProviders(<GatewayDetailPage />, { initialPath: `/firewall/gateways/${ID}/sync`, routePath: '/firewall/gateways/:id/:tab' });
    expect(await screen.findByText('Not read: NAT rules · Not stored: interfaces')).toBeInTheDocument();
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
