// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Until 2026-12-08 the Firewall page refreshed its NAT list every 30 s behind every tab, though only the dashboard and
 * its own tab show it. It refreshes only there now. The rule and VPN counts keep refreshing: the page header shows them
 * on every tab.
 */
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { act, screen } from '@testing-library/react';
import FirewallPage from '../FirewallPage';
import { firewallApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    gatewayApi: { getAll: vi.fn().mockResolvedValue({ data: [] }), getSummary: vi.fn().mockResolvedValue({ data: null }) },
    firewallApi: {
      getRules: vi.fn().mockResolvedValue({ data: [] }),
      getNATRules: vi.fn().mockResolvedValue({ data: [] }),
      getVPNTunnels: vi.fn().mockResolvedValue({ data: [] }),
      getVPNStats: vi.fn().mockResolvedValue({ data: null }),
    },
    sitesApiV2: { list: vi.fn().mockResolvedValue({ data: { items: [] } }) },
  };
});

beforeEach(() => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  vi.clearAllMocks();
});
afterEach(() => {
  vi.useRealTimers();
});

const calls = (fn: unknown) => vi.mocked(fn as () => unknown).mock.calls.length;

it('the NAT list stops refreshing behind the Rules tab; the rule count keeps refreshing', async () => {
  renderWithProviders(<FirewallPage />, { initialPath: '/firewall/rules' });
  await screen.findByText(/These are FreeSDN's records of rules/);
  const before = { nat: calls(firewallApi.getNATRules), rules: calls(firewallApi.getRules) };
  await act(async () => { await vi.advanceTimersByTimeAsync(61_000); });
  expect(calls(firewallApi.getNATRules)).toBe(before.nat);
  expect(calls(firewallApi.getRules)).toBeGreaterThan(before.rules);
});

it('it keeps refreshing on the NAT tab', async () => {
  renderWithProviders(<FirewallPage />, { initialPath: '/firewall/nat-rules' });
  await act(async () => { await vi.advanceTimersByTimeAsync(1_000); });
  const before = calls(firewallApi.getNATRules);
  await act(async () => { await vi.advanceTimersByTimeAsync(31_000); });
  expect(calls(firewallApi.getNATRules)).toBeGreaterThan(before);
});
