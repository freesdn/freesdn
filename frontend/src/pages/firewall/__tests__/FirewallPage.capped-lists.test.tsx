// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The Firewall page reads at most 500 rules, 500 NAT rules and 200 log entries. Until 2026-12-08 it counted only
 * the rows it read and never said there were more: a server holding 1,200 rules showed "Firewall rules 500" and a
 * table that searched 500 of them. The reply's total is the count now, and a capped list says what it shows. The
 * gateway (200), VPN tunnel (200) and IDS alert (500) tables say so too.
 */
import { expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import FirewallPage from '../FirewallPage';
import { renderWithProviders } from '@/test-utils';

const { rule, nat, log } = vi.hoisted(() => ({
  rule: (i: number) => ({ id: `r${i}`, name: `rule-${i}`, action: 'pass', protocol: 'tcp', enabled: true, source: '10.0.0.0/24', destination: 'any' }),
  nat: (i: number) => ({ id: `n${i}`, name: `nat-${i}`, enabled: true }),
  log: (i: number) => ({ id: `l${i}`, timestamp: '2026-12-08T10:00:00Z', action: 'block', source_ip: '192.0.2.1', destination_ip: '198.51.100.2' }),
}));

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    gatewayApi: { getAll: vi.fn().mockResolvedValue({ data: [] }), getSummary: vi.fn().mockResolvedValue({ data: null }) },
    firewallApi: {
      getRules: vi.fn().mockResolvedValue({ data: { items: [rule(1), rule(2)], total: 1200 } }),
      getNATRules: vi.fn().mockResolvedValue({ data: { items: [nat(1)], total: 1 } }),
      getVPNTunnels: vi.fn().mockResolvedValue({ data: { items: [{ id: 'v1', name: 'tun-1', vpn_type: 'wireguard', status: 'up' }], total: 300 } }),
      getVPNStats: vi.fn().mockResolvedValue({ data: null }),
      getAlerts: vi.fn().mockResolvedValue({ data: { items: [{ id: 'a1', signature: 'sig', severity: 'low', is_acknowledged: true, timestamp: '2026-12-08T10:00:00Z' }], total: 900 } }),
      getAlertStats: vi.fn().mockResolvedValue({ data: null }),
      getLogs: vi.fn().mockResolvedValue({ data: { items: [log(1), log(2), log(3)], total: 5000 } }),
    },
    sitesApiV2: { list: vi.fn().mockResolvedValue({ data: { items: [] } }) },
  };
});

it('counts the rules the server holds and says the table shows only some', async () => {
  renderWithProviders(<FirewallPage />, { initialPath: '/firewall/rules' });
  expect(await screen.findByText(/Showing 2 of 1,200\./)).toBeInTheDocument();
  expect(screen.getAllByRole('note').map((n) => n.textContent)).toHaveLength(1);
});

it('the dashboard counts the rules the server holds', async () => {
  renderWithProviders(<FirewallPage />, { initialPath: '/firewall' });
  const label = await screen.findByText('Firewall rules');
  const card = label.closest('[class*="rounded"]') as HTMLElement;
  await vi.waitFor(() => expect(card.textContent).toContain('1,200'));
});

it('the log tab says it shows part of the log', async () => {
  renderWithProviders(<FirewallPage />, { initialPath: '/firewall/logs' });
  expect(await screen.findByText(/Showing 3 of 5,000\./)).toBeInTheDocument();
});

it('a list that holds everything says nothing', async () => {
  renderWithProviders(<FirewallPage />, { initialPath: '/firewall/nat' });
  await vi.waitFor(() => expect(screen.getAllByRole('row').length).toBeGreaterThan(1));
  expect(screen.queryByText(/Showing \d+ of/)).toBeNull();
});

it.each([
  ['/firewall/vpn', /Showing 1 of 300\./],
  ['/firewall/ids', /Showing 1 of 900\./],
])('%s says its table shows part of the list', async (path, note) => {
  renderWithProviders(<FirewallPage />, { initialPath: path });
  expect(await screen.findByText(note)).toBeInTheDocument();
});
