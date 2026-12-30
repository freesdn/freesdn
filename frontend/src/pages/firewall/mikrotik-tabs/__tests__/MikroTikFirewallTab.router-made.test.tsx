// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * RouterOS makes rules of its own (the fasttrack counter, UPnP forwards, hotspot rules) and lists them as `dynamic`.
 * It neither moves, edits nor deletes those, yet the page offered all three: the change was staged and could only fail
 * at the router. A rule the router itself calls invalid (its interface is gone) read as an ordinary enabled rule.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import { MikroTikFirewallTab } from '../MikroTikFirewallTab';
import { renderWithProviders } from '@/test-utils';

const api = vi.hoisted(() => ({ filter: vi.fn(), nat: vi.fn() }));

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, mikrotikApi: { getFilterRules: api.filter, getNATRules: api.nat } };
});

const list = (items: unknown[]) => ({ data: { controller_id: 'c1', items, fetched_at: '', limit: 200, offset: 0, total: items.length } });

beforeEach(() => {
  api.filter.mockReset().mockResolvedValue(list([
    { '.id': '*D', chain: 'forward', action: 'passthrough', comment: 'fasttrack counters', dynamic: 'true', disabled: 'false', invalid: 'false' },
    { '.id': '*2', chain: 'forward', action: 'drop', comment: 'own rule', dynamic: 'false', disabled: 'false', invalid: 'false' },
    { '.id': '*3', chain: 'forward', action: 'accept', comment: 'old port', 'in-interface': '*F', dynamic: 'false', disabled: 'false', invalid: 'true' },
  ]));
  api.nat.mockReset().mockResolvedValue(list([
    { '.id': '*N', chain: 'dstnat', action: 'dst-nat', comment: 'upnp 192.0.2.9: game', dynamic: 'true', disabled: 'false' },
  ]));
});
const row = async (text: string) => within((await screen.findByText(text)).closest('tr') as HTMLElement);

it('offers no move, edit or delete on a rule RouterOS made, and says why', async () => {
  renderWithProviders(<MikroTikFirewallTab controllerId="c1" isActive />);
  for (const comment of ['fasttrack counters', 'upnp 192.0.2.9: game']) {
    const made = await row(comment);
    expect(made.queryByRole('button', { name: /^(Edit|Delete)/ })).not.toBeInTheDocument();
    expect(made.getByText('Dynamic')).toHaveAttribute('title', expect.stringMatching(/RouterOS made this rule/));
  }
  const grip = (await row('fasttrack counters')).getByRole('button', { name: /^Drag to reorder/ });
  expect(grip).toHaveAttribute('aria-disabled', 'true');

  const own = await row('own rule');
  expect(own.getByRole('button', { name: 'Edit firewall rule own rule' })).toBeEnabled();
  expect(own.getByRole('button', { name: 'Drag to reorder rule own rule' })).not.toHaveAttribute('aria-disabled', 'true');
});

it('shows that the router calls a rule invalid', async () => {
  renderWithProviders(<MikroTikFirewallTab controllerId="c1" isActive />);
  expect((await row('old port')).getByText('invalid=true')).toBeInTheDocument();
  expect((await row('own rule')).queryByText(/invalid/)).not.toBeInTheDocument();
});
