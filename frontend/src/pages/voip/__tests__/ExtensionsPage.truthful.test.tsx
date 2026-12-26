// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The Extensions page, until 2026-12-21: a bulk "Enable VM" FreePBX always refuses (it needs a PIN per extension), a
 * failed bulk change without its reason, "All registered" about extensions nobody had asked, a search count that
 * stayed with the extensions on the Ring groups tab, and a ring group dialog titled "Ring groups / Configured" with
 * two fields named "Ring group" and a strategy FreePBX does not have. Until 2026-12-26 every extension read "SIP"
 * though FreePBX's API does not send the technology, and Export on the Ring groups tab saved the extensions.
 */
import { cleanup, fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import ExtensionsPage from '../ExtensionsPage';
import { failWith, fakeApi } from './fakeApi';

const extension = (n: number) => ({ id: `e${n}`, pbx_id: 'p1', extension_number: `10${n}`, display_name: `Desk ${n}`, voicemail_enabled: true, is_active: true });
let deleteReply = '';
const { writes } = fakeApi(({ method, path }) => {
  if (path === '/voip/pbx') return { items: [{ id: 'p1', name: 'Head office PBX', pbx_type: 'freepbx', is_active: true }], total: 1 };
  if (path === '/voip/extensions') return { items: [1, 2, 3].map(extension), total: 3 };
  if (method === 'GET' && path === '/voip/ring-groups') {
    return { items: [{ id: 'g1', pbx_id: 'p1', name: 'Desk team', group_number: '600', ring_strategy: 'ringall', ring_time: 20, members: [], is_active: true }], total: 1 };
  }
  // An older server's reply is empty.
  if (method === 'DELETE') return deleteReply ? { extension_number: path.split('/').pop(), message: deleteReply } : '';
  if (method === 'PATCH') throw failWith(502, 'The PBX is in read-only mode.');
  return undefined;
});
const open = (path = '/voip/extensions') => renderWithProviders(<ExtensionsPage />, { initialPath: path, routePath: path.endsWith('groups') ? '/voip/extensions/:tab' : undefined });

it('turns voicemail off in bulk only, and says why a change failed', async () => {
  const user = userEvent.setup();
  open();
  await user.click(await screen.findByRole('checkbox', { name: /101/ }));
  expect(screen.queryByRole('button', { name: /Enable VM|Enable voicemail/ })).not.toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: /Disable (VM|voicemail)/ }));
  expect(await screen.findByText(/1 failed: The PBX is in read-only mode\./)).toBeInTheDocument();
});

it.each([
  ['Extension 101 deleted. If FreePBX made a User Manager account for it, that account is still there: remove it in FreePBX.', true],
  ['', false],
])('after a delete, says that an account can stay behind when the server does (%s)', async (reply, said) => {
  deleteReply = reply;
  const user = userEvent.setup();
  open();
  await user.click(await screen.findByRole('checkbox', { name: /101/ }));
  await user.click(screen.getByRole('button', { name: 'Delete' }));
  await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: /Delete/ }));
  const toast = await screen.findByText(/1 (item|extension)?.*deleted/i);
  expect(/FreePBX may still have their User Manager accounts/.test(toast.textContent ?? '')).toBe(said);
});

it('does not say the extensions are registered', async () => {
  open();
  await screen.findByText('Desk 1');
  expect(screen.queryByText('All registered')).not.toBeInTheDocument();
  expect(screen.getByText('From the last sync')).toBeInTheDocument();
});

it('counts the search results of the open tab', async () => {
  const user = userEvent.setup();
  open('/voip/extensions/ringgroups');
  await screen.findByText('Desk team');
  await user.type(screen.getByPlaceholderText(/Search extensions/), 'desk');
  expect(await screen.findByText(/^1 result/)).toBeInTheDocument();
  expect(screen.queryByText(/^3 results/)).not.toBeInTheDocument();
});

it('asks for a ring group\'s number and name, with FreePBX\'s own strategies', async () => {
  const user = userEvent.setup();
  open();
  await screen.findByText('Desk 1');
  await user.click(screen.getByRole('button', { name: 'Add ring group' }));
  const dialog = await screen.findByRole('dialog', { name: 'Add ring group' });
  fireEvent.keyDown(within(dialog).getByRole('combobox', { name: 'Strategy' }), { key: 'ArrowDown' });
  const options = (await screen.findAllByRole('option')).map((o) => o.textContent);
  expect(options).toEqual([
    'Ring all', 'Ring all (primary)', 'Hunt', 'Hunt (primary)', 'Memory hunt', 'Memory hunt (primary)', 'First available', 'First not on phone', 'Random',
  ]);
  fireEvent.click(screen.getByRole('option', { name: 'Hunt' }));
  await user.type(within(dialog).getByRole('textbox', { name: 'Group number' }), '601');
  await user.type(within(dialog).getByRole('textbox', { name: 'Name' }), 'Sales');
  await user.click(within(dialog).getByRole('button', { name: 'Create' }));
  await waitFor(() => expect(writes()).toHaveLength(1));
  expect(writes()[0].body).toMatchObject({ pbx_id: 'p1', group_number: '601', name: 'Sales', ring_strategy: 'hunt' });
  expect(await screen.findByText('Ring group created')).toBeInTheDocument();
});

it('does not make up the technology of an extension the PBX did not name', async () => {
  open();
  const row = (await screen.findByText('Desk 1')).closest('tr')!;
  expect(within(row).queryByText('SIP')).not.toBeInTheDocument();
});

it('offers Export where it exports what is on screen', async () => {
  open('/voip/extensions/ringgroups');
  await screen.findByText('Desk team');
  expect(screen.queryByRole('button', { name: 'Export' })).not.toBeInTheDocument();
  cleanup();
  open();
  await screen.findByText('Desk 1');
  expect(await screen.findByRole('button', { name: 'Export' })).toBeEnabled();
});
