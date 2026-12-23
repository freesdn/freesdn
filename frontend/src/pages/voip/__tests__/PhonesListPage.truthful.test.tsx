// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Until 2026-12-21 "Add phone" sent no site, so with a site selected the new phone went to the organization's oldest
 * site and was not in the list on screen; Re-provision in a row's menu rebooted the phone on one click; and a phone
 * that was decommissioned already was offered Decommission again. Until 2026-12-22 a configuration without the SIP
 * password, and why a phone of a bulk provision failed, were in the reply and not on the page.
 */
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, expect, it } from 'vitest';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import PhonesListPage from '../PhonesListPage';
import { fakeApi } from './fakeApi';

const SITE_ID = 'bbbbbbbb-1111-4222-8333-444455556669';
const phone = (id: string, name: string, lifecycle_state: string) => ({
  id, name, vendor: 'grandstream', model: 'GXP2170', mac_address: `02:0b:82:00:00:${id.slice(0, 2)}`, status: 'online', lifecycle_state, sip_registered: true,
});
const PHONES = [
  phone('11111111-1111-4111-8111-111111111111', 'Front desk', 'managed'),
  phone('22222222-2222-4222-8222-222222222222', 'Old phone', 'decommissioned'),
];

let provisioned: Record<string, unknown>;
beforeEach(() => { provisioned = {}; });

const { writes } = fakeApi(({ method, path }) => {
  if (method === 'POST' && path.endsWith('/provision')) return provisioned;
  if (method === 'GET' && path === '/voip/phones') return { items: PHONES, total: PHONES.length };
  return method === 'POST' ? {} : undefined;
});

const openMenu = async (user: ReturnType<typeof userEvent.setup>, name: string) => {
  const row = (await screen.findByText(name)).closest('tr') as HTMLElement;
  await user.click(within(row).getByRole('button', { name: `Actions for ${name}` }));
  return screen.findByRole('menu');
};

it('adds a phone to the selected site', async () => {
  const user = userEvent.setup();
  renderWithProviders(<PhonesListPage />, { initialPath: '/voip/phones?action=add' });
  act(() => useSiteStore.setState({ selectedSiteId: SITE_ID }));
  const dialog = await screen.findByRole('dialog');
  await user.type(within(dialog).getByRole('textbox', { name: 'Name' }), 'Lobby');
  await user.click(within(dialog).getByRole('button', { name: /Add phone/ }));
  await waitFor(() => expect(writes()).toHaveLength(1));
  expect(writes()[0]).toMatchObject({ path: '/voip/phones', body: { name: 'Lobby', site_id: SITE_ID } });
});

it('asks before Re-provision, which reboots the phone', async () => {
  const user = userEvent.setup();
  renderWithProviders(<PhonesListPage />);
  await user.click(within(await openMenu(user, 'Front desk')).getByRole('menuitem', { name: /Re-provision/ }));
  let dialog = await screen.findByRole('alertdialog');
  expect(within(dialog).getByRole('heading', { name: 'Provision Front desk?' })).toBeInTheDocument();
  await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
  await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
  expect(writes()).toEqual([]);

  await user.click(within(await openMenu(user, 'Front desk')).getByRole('menuitem', { name: /Re-provision/ }));
  dialog = await screen.findByRole('alertdialog');
  await user.click(within(dialog).getByRole('button', { name: 'Provision and reboot' }));
  await waitFor(() => expect(writes()).toEqual([{ method: 'POST', path: `/voip/phones/${PHONES[0].id}/provision`, body: { force: true } }]));
});

const NOTE = 'The file has no SIP password: FreePBX did not give it.';

it('says when the new configuration has no SIP password', async () => {
  provisioned = { status: 'provisioned', rebooted: true, sip_password_note: NOTE };
  const user = userEvent.setup();
  renderWithProviders(<PhonesListPage />);
  await user.click(within(await openMenu(user, 'Front desk')).getByRole('menuitem', { name: /Re-provision/ }));
  await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Provision and reboot' }));
  expect(await screen.findByText('The phone’s new configuration has no SIP password.')).toBeInTheDocument();
  expect(screen.getByText(NOTE)).toBeInTheDocument();
});

const provisionAll = async (user: ReturnType<typeof userEvent.setup>) => {
  renderWithProviders(<PhonesListPage />);
  await screen.findByText('Front desk');
  await user.click(screen.getByRole('checkbox', { name: /Select all/i }));
  await user.click(await screen.findByRole('button', { name: 'Provision' }));
};

it('names the phones a bulk provision has something to say about', async () => {
  provisioned = {
    operation: 'bulk_provision', total: 2, succeeded: 1, failed: 1, skipped: 0,
    errors: [{ phone_id: PHONES[1].id, mac: PHONES[1].mac_address, error: 'Config generation failed (TemplateError)' }],
    warnings: [{ phone_id: PHONES[0].id, mac: PHONES[0].mac_address, warning: NOTE }],
  };
  const user = userEvent.setup();
  await provisionAll(user);
  const dialog = await screen.findByRole('dialog', { name: 'Check these phones' });
  const rows = within(dialog).getAllByRole('listitem').map((li) => li.textContent);
  expect(rows).toEqual(['Old phoneConfig generation failed (TemplateError)', `Front desk${NOTE}`]);
  await user.click(within(dialog).getByRole('button', { name: 'Done' }));
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
});

it('opens nothing after a bulk provision without anything to say (an older server sends no warnings)', async () => {
  provisioned = { operation: 'bulk_provision', total: 2, succeeded: 2, failed: 0, skipped: 0, errors: [] };
  const user = userEvent.setup();
  await provisionAll(user);
  expect(await screen.findByText('Configuration generated for 2 of 2 phones')).toBeInTheDocument();
  expect(screen.queryByRole('dialog')).toBeNull();
});

it('does not offer Decommission for a decommissioned phone', async () => {
  const user = userEvent.setup();
  renderWithProviders(<PhonesListPage />);
  const menu = await openMenu(user, 'Old phone');
  expect(within(menu).getByRole('menuitem', { name: /Delete/ })).toBeInTheDocument();
  expect(within(menu).queryByRole('menuitem', { name: /Decommission/ })).toBeNull();
});
