// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The Firewall page reads at most 500 rules and 500 NAT rules. Until 2026-12-08 it counted only
 * the rows it read and never said there were more: a server holding 1,200 rules showed "Firewall rules 500" and a
 * table that searched 500 of them. The reply's total is the count now, and a capped list says what it shows. The
 * gateway (200) and VPN tunnel (200) tables say so too.
 */
import { expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import FirewallPage from '../FirewallPage';
import { renderWithProviders } from '@/test-utils';

const { rule, nat } = vi.hoisted(() => ({
  rule: (i: number) => ({ id: `r${i}`, name: `rule-${i}`, action: 'pass', protocol: 'tcp', enabled: true, source: '10.0.0.0/24', destination: 'any' }),
  nat: (i: number) => ({ id: `n${i}`, name: `nat-${i}`, enabled: true }),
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

it('a list that holds everything says nothing', async () => {
  renderWithProviders(<FirewallPage />, { initialPath: '/firewall/nat-rules' });
  await vi.waitFor(() => expect(screen.getAllByRole('row').length).toBeGreaterThan(1));
  expect(screen.queryByText(/cover only the rows shown/)).toBeNull();
});

it('the VPN tab says its table shows part of the list', async () => {
  renderWithProviders(<FirewallPage />, { initialPath: '/firewall/vpn' });
  expect(await screen.findByText(/Showing 1 of 300\./)).toBeInTheDocument();
});
