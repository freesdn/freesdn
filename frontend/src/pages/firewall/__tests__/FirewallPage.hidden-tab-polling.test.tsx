// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Until 2026-12-08 the Firewall page refreshed its logs every 10 s, and its IDS alert and NAT lists every 15 s and
 * 30 s, behind every tab, though only the dashboard and their own tab show them. They refresh only there now. The
 * rule, VPN and alert counts keep refreshing: the page header shows them on every tab.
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
      getAlerts: vi.fn().mockResolvedValue({ data: [] }),
      getAlertStats: vi.fn().mockResolvedValue({ data: null }),
      getLogs: vi.fn().mockResolvedValue({ data: [] }),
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

it('the logs, alerts and NAT lists stop refreshing behind the Rules tab; the rule count keeps refreshing', async () => {
  renderWithProviders(<FirewallPage />, { initialPath: '/firewall/rules' });
  await screen.findByText(/These are FreeSDN's records of rules/);
  const before = { logs: calls(firewallApi.getLogs), alerts: calls(firewallApi.getAlerts), nat: calls(firewallApi.getNATRules), rules: calls(firewallApi.getRules) };
  await act(async () => { await vi.advanceTimersByTimeAsync(61_000); });
  expect(calls(firewallApi.getLogs)).toBe(before.logs);
  expect(calls(firewallApi.getAlerts)).toBe(before.alerts);
  expect(calls(firewallApi.getNATRules)).toBe(before.nat);
  expect(calls(firewallApi.getRules)).toBeGreaterThan(before.rules);
});

it('the logs keep refreshing on the Logs tab', async () => {
  renderWithProviders(<FirewallPage />, { initialPath: '/firewall/logs' });
  await act(async () => { await vi.advanceTimersByTimeAsync(1_000); });
  const before = calls(firewallApi.getLogs);
  await act(async () => { await vi.advanceTimersByTimeAsync(31_000); });
  expect(calls(firewallApi.getLogs)).toBeGreaterThan(before);
});
