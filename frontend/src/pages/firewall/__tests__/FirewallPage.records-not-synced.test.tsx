// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The NAT, VPN, IDS and Logs tabs read FreeSDN's own tables, which a gateway sync does not fill. Their "No VPN
 * tunnels" and the cards' "VPN up 0", "IDS alerts 0" read as a fact about the gateways. The page says what the lists
 * are, and a card without any record shows no number. Its Refresh left three of the reads out.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import FirewallPage from '../FirewallPage';
import { firewallApi, gatewayApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    gatewayApi: { getAll: vi.fn(), getSummary: vi.fn() },
    firewallApi: {
      getRules: vi.fn(), getNATRules: vi.fn(), getVPNTunnels: vi.fn(), getVPNStats: vi.fn(),
      getAlerts: vi.fn(), getAlertStats: vi.fn(), getLogs: vi.fn(),
    },
    sitesApiV2: { list: vi.fn().mockResolvedValue({ data: { items: [] } }) },
  };
});

const NOTE = /These are FreeSDN's own records\. A gateway sync does not fill this list/;
const noAlerts = { total: 0, critical: 0, high: 0, medium: 0, low: 0, unacknowledged: 0 };

beforeEach(() => {
  vi.mocked(gatewayApi.getAll).mockReset().mockResolvedValue({ data: [
    { id: 'a', name: 'Edge A', vendor: 'opnsense', host: 'a.example.test', port: 443, is_online: true, detected_version: '26.7.1' },
    { id: 'b', name: 'Edge B', vendor: 'openwrt', host: 'b.example.test', port: 443, is_online: true, detected_version: 'OpenWrt 24.10.0' },
  ] } as never);
  vi.mocked(gatewayApi.getSummary).mockReset().mockResolvedValue({ data: null } as never);
  vi.mocked(firewallApi.getRules).mockReset().mockResolvedValue({ data: { items: [], total: 0 } } as never);
  vi.mocked(firewallApi.getNATRules).mockReset().mockResolvedValue({ data: { items: [], total: 0 } } as never);
  vi.mocked(firewallApi.getVPNTunnels).mockReset().mockResolvedValue({ data: { items: [], total: 0 } } as never);
  vi.mocked(firewallApi.getVPNStats).mockReset().mockResolvedValue({ data: { total: 0, up: 0, down: 0, error: 0 } } as never);
  vi.mocked(firewallApi.getAlerts).mockReset().mockResolvedValue({ data: { items: [], total: 0 } } as never);
  vi.mocked(firewallApi.getAlertStats).mockReset().mockResolvedValue({ data: noAlerts } as never);
  vi.mocked(firewallApi.getLogs).mockReset().mockResolvedValue({ data: { items: [], total: 0 } } as never);
});

const cards = (title: string) =>
  screen.getAllByText(title, { selector: 'p' }).map((p) => p.closest('[data-testid="stat-card-body"]')?.textContent ?? '');

it.each(['nat-rules', 'vpn', 'ids', 'logs'])('the %s tab says that a sync does not fill it, and leads to the gateways', async (tab) => {
  renderWithProviders(<FirewallPage />, { initialPath: `/firewall/${tab}` });
  expect(await screen.findByText(NOTE)).toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: 'To see what a gateway has, open it from Gateways.' }));
  await waitFor(() => expect(screen.getByRole('tab', { name: /Gateways/ })).toHaveAttribute('aria-selected', 'true'));
});

it('keeps every tab', async () => {
  renderWithProviders(<FirewallPage />, { initialPath: '/firewall' });
  for (const name of ['NAT', 'VPN', 'IDS', 'Logs']) {
    expect(await screen.findByRole('tab', { name: new RegExp(name) })).toBeInTheDocument();
  }
});

it('shows no bare 0 for tunnels and alerts when there is no record at all', async () => {
  renderWithProviders(<FirewallPage />, { initialPath: '/firewall' });
  await screen.findAllByText('Edge A');
  await waitFor(() => expect(firewallApi.getAlertStats).toHaveBeenCalled());
  for (const title of ['VPN up', 'VPN connected', 'IDS alerts']) {
    await waitFor(() => expect(cards(title).length).toBeGreaterThan(0));
    for (const card of cards(title)) {
      expect(card).not.toMatch(/\d/);
      expect(card).toContain("FreeSDN's own records");
    }
  }
});

it('still counts the records there are', async () => {
  vi.mocked(firewallApi.getVPNStats).mockResolvedValue({ data: { total: 3, up: 0, down: 3, error: 0 } } as never);
  renderWithProviders(<FirewallPage />, { initialPath: '/firewall' });
  await waitFor(() => expect(cards('VPN up')[0]).toContain('0'));
});

it('names the last connection of a tunnel for what it is', async () => {
  renderWithProviders(<FirewallPage />, { initialPath: '/firewall/vpn' });
  vi.mocked(firewallApi.getVPNTunnels).mockResolvedValue({ data: { items: [
    { id: 't1', name: 'Branch', vpn_type: 'wireguard', status: 'down', last_connected: '2026-12-01T00:00:00Z' },
  ], total: 1 } } as never);
  await userEvent.click((await screen.findAllByRole('button', { name: 'Refresh' }))[0]);
  expect(await screen.findByText('Last connected')).toBeInTheDocument();
});

it('Refresh reads every list and counter of the page again', async () => {
  renderWithProviders(<FirewallPage />, { initialPath: '/firewall' });
  await screen.findAllByText('Edge A');
  const reads = [
    gatewayApi.getAll, gatewayApi.getSummary, firewallApi.getRules, firewallApi.getNATRules, firewallApi.getVPNTunnels,
    firewallApi.getVPNStats, firewallApi.getAlerts, firewallApi.getAlertStats, firewallApi.getLogs,
  ];
  await waitFor(() => reads.forEach((read) => expect(read).toHaveBeenCalledTimes(1)));
  await userEvent.click(screen.getAllByRole('button', { name: 'Refresh' })[0]);
  await waitFor(() => reads.forEach((read) => expect(read).toHaveBeenCalledTimes(2)));
});

it('writes "v" only before a version number', async () => {
  renderWithProviders(<FirewallPage />, { initialPath: '/firewall/gateways' });
  expect(await screen.findByText(/a\.example\.test · v26\.7\.1/)).toBeInTheDocument();
  expect(screen.getByText(/b\.example\.test · OpenWrt 24\.10\.0/)).toBeInTheDocument();
});
