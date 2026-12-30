// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The Firewall page's Rules tab lists FreeSDN's own records of rules: nothing syncs them from a device or pushes them
 * to one. The tab says so, and points to the gateways, whose own rules are changed from their detail page (2026-12-08,
 * main agent's answer to the rule edit question). Since the owner's decision of 2026-12-08 the rule book is being
 * retired: in 27.01 its rows are read-only (no create, edit or delete here), and a later release removes the tab.
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import FirewallPage from '../FirewallPage';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    gatewayApi: {
      getAll: vi.fn().mockResolvedValue({ data: [] }),
      getSummary: vi.fn().mockResolvedValue({ data: null }),
    },
    firewallApi: {
      getRules: vi.fn().mockResolvedValue({
        data: [{ id: 'r1', name: 'Allow web', rule_order: 1, source_address: '198.51.100.0/24', dest_address: '192.0.2.10', dest_port: '443', protocol: 'tcp', action: 'allow', is_enabled: true, hit_count: 3 }],
      }),
      getNATRules: vi.fn().mockResolvedValue({ data: [] }),
      getVPNTunnels: vi.fn().mockResolvedValue({ data: [] }),
      getVPNStats: vi.fn().mockResolvedValue({ data: null }),
    },
    sitesApiV2: { list: vi.fn().mockResolvedValue({ data: { items: [] } }) },
  };
});

it('says the rules are not sent to a gateway and leads to the gateways', async () => {
  renderWithProviders(<FirewallPage />, { initialPath: '/firewall/rules' });
  expect(
    await screen.findByText("These are FreeSDN's records of rules. They are not sent to a gateway.", { exact: false }),
  ).toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: "To change a gateway's own rules, open it from Gateways." }));
  await waitFor(() => expect(screen.getByRole('tab', { name: /Gateways/ })).toHaveAttribute('aria-selected', 'true'));
});

it('shows the rules read-only: no edit or delete', async () => {
  renderWithProviders(<FirewallPage />, { initialPath: '/firewall/rules' });
  expect(await screen.findByText('Allow web')).toBeInTheDocument();
  expect(screen.getByText(/The list is read-only\./)).toBeInTheDocument();
  // The row's menu held one item, "View logs", which led to a list that nothing fills.
  expect(screen.queryByRole('button', { name: /^Actions for/ })).not.toBeInTheDocument();
});

it('uses the tight rows: at the wide size the last digits of the hits stood outside the card', async () => {
  renderWithProviders(<FirewallPage />, { initialPath: '/firewall/rules' });
  const row = (await screen.findByText('Allow web')).closest('tr')!;
  const wide = within(row).getAllByRole('cell').filter((cell) => cell.classList.contains('px-4'));
  expect(wide).toEqual([]);
});

it('nothing in the UI writes a rule book record again', () => {
  const root = join(__dirname, '..', '..', '..');
  const hits: string[] = [];
  const walk = (dir: string) => {
    for (const name of readdirSync(dir)) {
      const p = join(dir, name);
      if (statSync(p).isDirectory()) {
        if (name !== '__tests__' && name !== 'demo' && name !== 'generated') walk(p);
      } else if (/\.tsx?$/.test(name)) {
        const src = readFileSync(p, 'utf8');
        if (/\.(post|put|patch|delete)\(\s*['`]\/firewall\/rules/.test(src) || /firewallApi\.(create|update|delete|reorder)Rules?\b/.test(src)) {
          hits.push(p.slice(root.length));
        }
      }
    }
  };
  walk(root);
  expect(hits).toEqual([]);
});
