// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A RouterOS rule matches on far more than the five columns of this page. "Drop invalid" and "drop everything" were
 * the same line, and the delete prompt, which asks to review the scope, left the same conditions out. Its drag
 * instructions for screen readers were dnd-kit's English in every language.
 */
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { fireEvent, screen, within } from '@testing-library/react';
import i18n from 'i18next';
import { I18nextProvider } from 'react-i18next';
import { MikroTikFirewallTab } from '../MikroTikFirewallTab';
import { renderWithProviders } from '@/test-utils';
import es from '../../../../../public/locales/es/firewall.json';

const api = vi.hoisted(() => ({ filter: vi.fn(), nat: vi.fn() }));

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, mikrotikApi: { getFilterRules: api.filter, getNATRules: api.nat } };
});

const list = (items: unknown[]) => ({ data: { controller_id: 'c1', items, fetched_at: '', limit: 200, offset: 0, total: items.length } });
const counters = { bytes: '1200', packets: '10', disabled: 'false', dynamic: 'false', invalid: 'false', log: 'false', 'log-prefix': '' };

beforeEach(() => {
  api.filter.mockReset().mockResolvedValue(list([
    { '.id': '*1', chain: 'forward', action: 'drop', 'connection-state': 'invalid', 'in-interface-list': 'WAN', comment: 'drop invalid', ...counters },
    { '.id': '*2', chain: 'forward', action: 'drop', comment: 'drop everything', ...counters },
  ]));
  api.nat.mockReset().mockResolvedValue(list([
    { '.id': '*3', chain: 'dstnat', action: 'dst-nat', protocol: 'tcp', 'dst-port': '443', 'to-addresses': '192.0.2.10', 'to-ports': '8443', 'in-interface': 'ether1', comment: 'web', ...counters },
  ]));
});

afterEach(async () => {
  await i18n.changeLanguage('en');
});

it('shows the conditions that have no column of their own', async () => {
  renderWithProviders(<MikroTikFirewallTab controllerId="c1" isActive />);
  const invalid = within((await screen.findByText('drop invalid')).closest('tr') as HTMLElement);
  expect(invalid.getByText('connection-state=invalid, in-interface-list=WAN')).toBeInTheDocument();
  const all = within(screen.getByText('drop everything').closest('tr') as HTMLElement);
  expect(all.queryByText(/=/)).not.toBeInTheDocument();
  const nat = within((await screen.findByText('web')).closest('tr') as HTMLElement);
  expect(nat.getByText('in-interface=ether1')).toBeInTheDocument();
});

it('leaves the column out when no rule fills it', async () => {
  api.filter.mockResolvedValue(list([{ '.id': '*2', chain: 'forward', action: 'drop', comment: 'drop everything', ...counters }]));
  api.nat.mockResolvedValue(list([]));
  renderWithProviders(<MikroTikFirewallTab controllerId="c1" isActive />);
  await screen.findByText('drop everything');
  expect(screen.queryByText('Other settings')).not.toBeInTheDocument();
});

it('lists them in the delete prompt too, with the target of a NAT rule', async () => {
  renderWithProviders(<MikroTikFirewallTab controllerId="c1" isActive />);
  fireEvent.click(await screen.findByRole('button', { name: 'Delete firewall rule drop invalid' }));
  let dialog = within(await screen.findByRole('dialog'));
  expect(dialog.getByText('connection-state=invalid, in-interface-list=WAN')).toBeInTheDocument();
  fireEvent.click(dialog.getByRole('button', { name: 'Cancel' }));

  fireEvent.click(await screen.findByRole('button', { name: 'Delete NAT rule web' }));
  dialog = within(await screen.findByRole('dialog'));
  expect(dialog.getByText('192.0.2.10')).toBeInTheDocument();
  expect(dialog.getByText('8443')).toBeInTheDocument();
  expect(dialog.getByText('in-interface=ether1')).toBeInTheDocument();
});

it('gives the drag instructions in the language of the page', async () => {
  i18n.addResourceBundle('es', 'firewall', es);
  await i18n.changeLanguage('es');
  renderWithProviders(<I18nextProvider i18n={i18n}><MikroTikFirewallTab controllerId="c1" isActive /></I18nextProvider>);
  await screen.findByText('drop invalid');
  expect(document.body.textContent).not.toMatch(/To pick up a draggable item/);
  const grip = screen.getAllByRole('button', { name: 'Arrastrar para reordenar la regla drop invalid' })[0];
  const help = document.getElementById(grip.getAttribute('aria-describedby') ?? '');
  expect(help?.textContent).toMatch(/barra espaciadora/);
});

it.each([
  ['filter', 'Edit firewall rule drop invalid'],
  ['NAT', 'Edit NAT rule web'],
])('says that nothing was changed when a %s rule is saved as it was', async (_kind, edit) => {
  // The window closed without a word, and an edit that already waited for the rule still applied.
  renderWithProviders(<MikroTikFirewallTab controllerId="c1" isActive />);
  fireEvent.click(await screen.findByRole('button', { name: edit }));
  const dialog = within(await screen.findByRole('dialog'));
  fireEvent.click(dialog.getByRole('button', { name: /^Stage/ }));
  expect(await screen.findByText('Nothing was changed')).toBeInTheDocument();
  expect(screen.getByText(/already waits for this rule, it is under Pending changes and still applies/)).toBeInTheDocument();
  expect(screen.queryByRole('dialog')).toBeNull();
});
