// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Until 2026-12-29 the Voicemail page counted FreeSDN's own list of messages, which nothing fills: "0 messages, 0
 * unread" about full mailboxes. It shows the boxes of every PBX now, and names a PBX it could not read.
 */
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import VoicemailPage from '../VoicemailPage';
import { failWith, fakeApi } from './fakeApi';

const state = { pbxs: [] as object[], down: [] as string[], error: null as string | null };
const { sent } = fakeApi(({ path }) => {
  if (path === '/voip/pbx') return { items: state.pbxs, total: state.pbxs.length };
  const pbx = /^\/voip\/pbx\/([^/]+)\/voicemail-boxes$/.exec(path)?.[1];
  if (!pbx) return undefined;
  if (state.down.includes(pbx)) throw failWith(502, 'PBX communication error');
  return { items: [
    { mailbox: `${pbx}01`, name: `Desk ${pbx}`, new_messages: 2, old_messages: 5 },
    { mailbox: `${pbx}02`, new_messages: 0, old_messages: 1 },
  ], total: 2, read_at: state.error ? null : new Date(Date.now() - 3 * 3600_000).toISOString(), read_error: state.error };
});
const show = (pbxs: string[], down: string[] = [], error: string | null = null) => {
  state.pbxs = pbxs.map((id) => ({ id, name: `PBX ${id}` }));
  state.down = down;
  state.error = error;
  return renderWithProviders(<VoicemailPage />, { initialPath: '/voip/voicemail' });
};
const card = (title: string) => screen.getByText(title, { selector: 'p' }).closest('[data-testid="stat-card-body"]')?.textContent ?? '';

it('counts the new and old messages in the mailboxes of every PBX', async () => {
  show(['1', '2']);
  expect(await screen.findByText('101')).toBeInTheDocument();
  expect(screen.getByText('Desk 2')).toBeInTheDocument();
  expect(card('Mailboxes')).toContain('4');
  expect(card('New messages')).toContain('4');
  expect(card('Old messages')).toContain('12');
  expect(screen.getByText('4 mailboxes · 4 new messages')).toBeInTheDocument();
});

it('never asks for the list that nothing fills', async () => {
  show(['1']);
  await screen.findByText('101');
  expect(sent.map((r) => r.path).filter((path) => path.startsWith('/voip/voicemails'))).toEqual([]);
});

it('names a PBX whose mailboxes could not be read', async () => {
  show(['1', '2'], ['2']);
  expect(await screen.findByText(/^The mailboxes of PBX 2 could not be read\./)).toBeInTheDocument();
  expect(screen.getByText('101')).toBeInTheDocument();
});

it('says when the boxes were read, and that the counts are old when the last sync could not read them', async () => {
  const first = show(['1']);
  expect(await screen.findAllByText(/3 ?h/)).toHaveLength(2);
  expect(screen.queryByText(/could not read the mailboxes/)).not.toBeInTheDocument();
  first.unmount();
  show(['1'], [], 'AMI is not connected');
  expect(await screen.findByText(/^The last sync could not read the mailboxes of PBX 1\./)).toBeInTheDocument();
  expect(screen.getByText('AMI is not connected')).toBeInTheDocument();
  expect(screen.queryByText(/3 ?h/)).not.toBeInTheDocument();
});

it('counts nothing when no PBX answered', async () => {
  show(['1'], ['1']);
  expect(await screen.findByRole('button', { name: /Try again|Retry/ })).toBeInTheDocument();
  for (const title of ['Mailboxes', 'New messages', 'Old messages']) expect(card(title)).not.toMatch(/\d/);
});

it('says so when the boxes on the screen could not be read again', async () => {
  show(['1']);
  await screen.findByText('101');
  state.down = ['1'];
  await userEvent.click(screen.getByRole('button', { name: /refresh/i }));
  expect(await screen.findByText('PBX communication error')).toBeInTheDocument();
  expect(screen.getByText('101')).toBeInTheDocument();
});

it('says that no PBX is connected, and leads to the PBX page', async () => {
  show([]);
  expect(await screen.findByText('No PBX connected')).toBeInTheDocument();
  expect(screen.queryByText('New messages')).not.toBeInTheDocument();
  await waitFor(() => expect(screen.getByRole('button', { name: 'Go to PBX systems' })).toBeEnabled());
});

it('finds a mailbox by the name of its owner', async () => {
  show(['1', '2']);
  await screen.findByText('101');
  await userEvent.type(screen.getByPlaceholderText(/search/i), 'Desk 2');
  await waitFor(() => expect(screen.queryByText('101')).not.toBeInTheDocument());
  expect(screen.getByText('201')).toBeInTheDocument();
});
