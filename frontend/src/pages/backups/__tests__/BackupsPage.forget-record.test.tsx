// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A backup the delete cannot remove (its destination cannot prune: 409; or the destination did not confirm the file
 * is gone: 503) stayed in the list for good: both answers say to forget the record, and no page could. Since
 * c16e0f0e4 POST /backups/{id}/forget removes the record and leaves the file alone. The delete dialog now shows why the
 * delete was refused and offers "Forget record"; other failures still end in a toast. Real page and Axios client; only
 * the network answers are controlled (see vaultPageFixture).
 */
import { AxiosError, AxiosHeaders, type InternalAxiosRequestConfig } from 'axios';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, expect, it } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import BackupsPage from '../BackupsPage';
import { installPageFixture, row } from './vaultPageFixture';

const fixture = installPageFixture();
const { state, reply } = fixture;
const ID = '55555555-5555-4555-8555-555555555555';
const REFUSED = 'This backup is stored on a truenas appliance, which FreeSDN cannot prune through its API.';
let deleteStatus = 409;

const sent = (method: string) =>
  state.requests.filter((c: InternalAxiosRequestConfig) => c.method === method).map((c: InternalAxiosRequestConfig) => c.url);

beforeEach(() => {
  deleteStatus = 409;
  state.backups = [row(false, ID)];
  state.customAnswer = (config) => {
    if (config.method === 'delete' && config.url === `/backups/${ID}`) {
      // The backend's own error envelope (middleware.http_exception_handler).
      const body = { error: { code: deleteStatus, message: REFUSED, request_id: 'req-1' } };
      const response = { ...reply(config, body, deleteStatus), headers: new AxiosHeaders() };
      throw new AxiosError(`Request failed with status code ${deleteStatus}`, AxiosError.ERR_BAD_RESPONSE, config, {}, response);
    }
    if (config.method === 'post' && config.url === `/backups/${ID}/forget`) return reply(config, null, 204);
    return undefined;
  };
});

async function deleteFromMenu() {
  renderWithProviders(<BackupsPage />, { initialPath: '/backups', routePath: '/backups/:tab?' });
  fireEvent.pointerDown(await screen.findByRole('button', { name: new RegExp(`Actions for .*${ID}`) }), { button: 0, ctrlKey: false });
  fireEvent.click(await screen.findByRole('menuitem', { name: 'Delete' }));
  const dialog = await screen.findByRole('dialog', { name: 'Delete backup' });
  fireEvent.click(within(dialog).getByRole('button', { name: 'Delete backup' }));
  return dialog;
}

it.each([409, 503])('offers to forget a record the delete refused (%i)', async (status) => {
  deleteStatus = status;
  const dialog = await deleteFromMenu();
  expect(await within(dialog).findByText(REFUSED)).toBeInTheDocument();
  expect(within(dialog).getByText(/leaves the file where it is/)).toBeInTheDocument();
  fireEvent.click(within(dialog).getByRole('button', { name: 'Forget record' }));
  await waitFor(() => expect(sent('post')).toContain(`/backups/${ID}/forget`));
  await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Delete backup' })).not.toBeInTheDocument());
});

it('does not offer it for another failure', async () => {
  deleteStatus = 500;
  const dialog = await deleteFromMenu();
  await waitFor(() => expect(sent('delete')).toContain(`/backups/${ID}`));
  expect(within(dialog).queryByRole('button', { name: 'Forget record' })).not.toBeInTheDocument();
  expect(sent('post')).not.toContain(`/backups/${ID}/forget`);
});

// Review of 2026-12-19: forgetting refuses a backup held for remote-write recovery with the same 409, and a proxy's
// bare 503 (no backend explanation) says nothing about the destination; neither may offer "Forget record".
it('does not offer it for a backup held for remote-write recovery', async () => {
  state.backups = [{ ...row(false, ID), remote_write_recovery_required: true } as ReturnType<typeof row>];
  const dialog = await deleteFromMenu();
  await waitFor(() => expect(sent('delete')).toContain(`/backups/${ID}`));
  expect(within(dialog).queryByRole('button', { name: 'Forget record' })).not.toBeInTheDocument();
});

it('does not offer it for a 503 without the backend explanation', async () => {
  deleteStatus = 503;
  const plain = state.customAnswer!;
  state.customAnswer = (config) => {
    if (config.method === 'delete' && config.url === `/backups/${ID}`) {
      const response = { ...reply(config, '<html>502 Bad Gateway</html>', 503), headers: new AxiosHeaders() };
      throw new AxiosError('Request failed with status code 503', AxiosError.ERR_BAD_RESPONSE, config, {}, response);
    }
    return plain(config);
  };
  const dialog = await deleteFromMenu();
  await waitFor(() => expect(sent('delete')).toContain(`/backups/${ID}`));
  expect(within(dialog).queryByRole('button', { name: 'Forget record' })).not.toBeInTheDocument();
});

// Main agent's review of 2026-12-19: a delete still running when its dialog was cancelled answered 409 into the page,
// and the next backup's Delete dialog showed that refusal with a "Forget record" button that forgot the OTHER
// backup's record, though nobody had tried to delete it.
it('keeps a late refusal with its own backup', async () => {
  const OTHER = '66666666-6666-4666-8666-666666666666';
  state.backups = [row(false, ID), row(false, OTHER)];
  let release!: () => void;
  const held = new Promise<void>((r) => { release = r; });
  state.adapterWait = async (config) => { if (config.method === 'delete') await held; };
  const dialog = await deleteFromMenu();
  await waitFor(() => expect(sent('delete')).toContain(`/backups/${ID}`));
  fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
  await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Delete backup' })).not.toBeInTheDocument());
  fireEvent.pointerDown(screen.getByRole('button', { name: new RegExp(`Actions for .*${OTHER}`) }), { button: 0, ctrlKey: false });
  fireEvent.click(await screen.findByRole('menuitem', { name: 'Delete' }));
  const other = await screen.findByRole('dialog', { name: 'Delete backup' });
  release();
  await waitFor(() => expect(state.requests.filter((c) => c.method === 'delete')).toHaveLength(1));
  await new Promise((r) => setTimeout(r, 50));
  expect(within(other).queryByText(REFUSED)).not.toBeInTheDocument();
  expect(within(other).queryByRole('button', { name: 'Forget record' })).not.toBeInTheDocument();
  expect(within(other).getByRole('button', { name: 'Delete backup' })).toBeInTheDocument();
  expect(sent('post')).not.toContain(`/backups/${OTHER}/forget`);
});
