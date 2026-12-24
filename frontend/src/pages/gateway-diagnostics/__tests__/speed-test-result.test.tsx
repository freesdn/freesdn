// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The result of a started speed test was read once, after three seconds: a slower test left the old numbers on the
 * page, with no way to read again. It is asked for until it changes, for a minute at most.
 */
import { act, fireEvent, screen } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi, type Mock } from 'vitest';

import { gatewayDiagnosticsApi } from '@/lib/api/gatewayDiagnostics';
import { renderWithProviders } from '@/test-utils';
import GatewayDiagnosticsPage from '../GatewayDiagnosticsPage';

vi.mock('@/lib/api/everyRow', () => ({ everyController: vi.fn().mockResolvedValue({ items: [{ id: 'c1', name: 'Omada' }] }), everySite: vi.fn().mockResolvedValue([]) }));
vi.mock('@/components/auth/writeAccess', async (orig) => ({ ...(await orig<object>()), useMayWrite: () => true }));
vi.mock('@/lib/api/gatewayDiagnostics', () => ({ gatewayDiagnosticsApi: { runSpeedTest: vi.fn(), getSpeedTestResult: vi.fn() } }));

const result = gatewayDiagnosticsApi.getSpeedTestResult as unknown as Mock;
const mbps = (download: number) => ({ data: { data: { download, upload: 40, latency: 9 } } });
const tick = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });

beforeEach(() => {
  vi.useFakeTimers();
  (gatewayDiagnosticsApi.runSpeedTest as unknown as Mock).mockResolvedValue({ data: {} });
  result.mockReset().mockResolvedValue(mbps(100));
});
afterEach(() => { vi.useRealTimers(); });

async function start() {
  renderWithProviders(<GatewayDiagnosticsPage />, { initialPath: '/gateway/diagnostics?controller=c1&site=s1&device=AA-BB-CC-DD-EE-FF' });
  await tick(50);
  expect(screen.getByText('100 Mbps')).toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: 'Run speed test' }));
  await tick(50);
}

it('asks until the new result is there', async () => {
  await start();
  expect(screen.getByRole('button', { name: 'Running…' })).toBeDisabled();
  await tick(12_000);
  expect(screen.getByText('100 Mbps')).toBeInTheDocument();
  result.mockResolvedValue(mbps(512));
  await tick(3_100);
  expect(screen.getByText('512 Mbps')).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Run speed test' })).toBeEnabled();
  const asked = result.mock.calls.length;
  await tick(20_000);
  expect(result.mock.calls.length).toBe(asked);
});

it('stops after a minute and says so', async () => {
  await start();
  await tick(61_000);
  expect(screen.getByText('No new result within a minute. Refresh to look again.')).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Run speed test' })).toBeEnabled();
});
