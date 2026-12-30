// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * React Query's `isLoading` is true only for a query's first load. Until 2026-12-08 eight Refresh buttons (Firewall
 * page rules, NAT, VPN, IDS alerts, logs; VoIP voicemail; VoIP discovery scans; NVR storage) spun and disabled on it,
 * so a click on Refresh showed nothing and could be repeated. They follow `isFetching` now.
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import FirewallPage from '../FirewallPage';
import { firewallApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    gatewayApi: { getAll: vi.fn().mockResolvedValue({ data: [] }), getSummary: vi.fn().mockResolvedValue({ data: null }) },
    firewallApi: {
      getRules: vi.fn(),
      getNATRules: vi.fn().mockResolvedValue({ data: [] }),
      getVPNTunnels: vi.fn().mockResolvedValue({ data: [] }),
      getVPNStats: vi.fn().mockResolvedValue({ data: null }),
    },
    sitesApiV2: { list: vi.fn().mockResolvedValue({ data: { items: [] } }) },
  };
});

it('Refresh shows it is working, and cannot be clicked again, until the reload answers', async () => {
  let answer: (v: unknown) => void = () => {};
  vi.mocked(firewallApi.getRules)
    .mockResolvedValueOnce({ data: [] } as never)
    .mockImplementationOnce(() => new Promise((r) => { answer = r; }) as never);
  const user = userEvent.setup();
  renderWithProviders(<FirewallPage />, { initialPath: '/firewall/rules' });
  // The Rules card's own Refresh (the page header has one too).
  const note = await screen.findByText(/These are FreeSDN's records of rules/);
  const card = note.closest('.border-border\\/50') as HTMLElement;
  const refresh = within(card).getByRole('button', { name: 'Refresh' });
  await waitFor(() => expect(refresh).not.toHaveAttribute('aria-busy'));
  await user.click(refresh);
  await waitFor(() => expect(refresh).toHaveAttribute('aria-busy', 'true'));
  const calls = vi.mocked(firewallApi.getRules).mock.calls.length;
  await user.click(refresh);
  expect(firewallApi.getRules).toHaveBeenCalledTimes(calls);
  expect(refresh).toHaveFocus();
  expect(refresh.querySelector('svg')).toHaveClass('animate-spin');
  answer({ data: [] });
  await waitFor(() => expect(refresh).not.toHaveAttribute('aria-busy'));
});

it('no priority page spins a Refresh icon on a first-load-only flag', () => {
  const root = join(__dirname, '..', '..', '..');
  const hits: string[] = [];
  const walk = (dir: string) => {
    for (const name of readdirSync(dir)) {
      const p = join(dir, name);
      if (statSync(p).isDirectory()) {
        if (name !== '__tests__' && name !== 'demo') walk(p);
      } else if (name.endsWith('.tsx')) {
        for (const line of readFileSync(p, 'utf8').split('\n')) {
          if (/<RefreshCw[^>]*\b\w*(Loading|isLoading)\b && 'animate-spin'/.test(line)) hits.push(`${p.slice(root.length)}: ${line.trim()}`);
        }
      }
    }
  };
  for (const dir of ['pages/firewall', 'pages/voip', 'pages/cameras', 'pages/storage', 'pages/hypervisor', 'components/cameras']) {
    walk(join(root, dir));
  }
  expect(hits).toEqual([]);
});
