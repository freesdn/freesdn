// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What a TrueNAS with backups on it answers reaches the person in words (E1877, E1878). A refused download said only
 * "Failed to download backup", because the server's reason comes as a file there, and the restore window gave no reason.
 */
import { AxiosError, AxiosHeaders, type InternalAxiosRequestConfig } from 'axios';
import { fireEvent, screen, within } from '@testing-library/react';
import { expect, it } from 'vitest';
import { renderWithProviders, turns } from '@/test-utils';
import BackupsPage from '../BackupsPage';
import { backupId, installPageFixture, openRowMenu } from './vaultPageFixture';

const { state, reply } = installPageFixture();
const BUSY = 'TrueNAS takes only 20 logins in a minute, and this was one too many. Nothing was changed on it; try again in a minute.';
const GONE = 'The storage does not have the file of this backup.';

/** The server refuses one request in its own envelope; a download gets it as a file. */
function refuse(method: string, end: RegExp, status: number, message: string) {
  state.customAnswer = (config: InternalAxiosRequestConfig) => {
    if (config.method !== method || !end.test(config.url ?? '')) return undefined;
    const body = { error: { code: status, message, request_id: 'req-1' } };
    const data = config.responseType === 'blob' ? new Blob([JSON.stringify(body)], { type: 'application/json' }) : body;
    throw new AxiosError(`Request failed with status code ${status}`, AxiosError.ERR_BAD_RESPONSE, config, {}, { ...reply(config, data, status), headers: new AxiosHeaders() });
  };
}
async function choose(item: string) {
  renderWithProviders(<BackupsPage />, { initialPath: '/backups', routePath: '/backups/:tab?' });
  fireEvent.click(within(await openRowMenu()).getByRole('menuitem', { name: item }));
}

it('a delete that TrueNAS was not asked for says so, and does not offer to forget the record', async () => {
  refuse('delete', new RegExp(`/backups/${backupId}$`), 423, BUSY);
  await choose('Delete');
  const dialog = await screen.findByRole('dialog', { name: 'Delete backup' });
  fireEvent.click(within(dialog).getByRole('button', { name: 'Delete backup' }));
  expect(await screen.findByText(BUSY)).toBeInTheDocument();
  await turns();
  expect(screen.queryByRole('button', { name: 'Forget record' })).toBeNull();
});

it.each([BUSY, GONE])('a refused download says why: %s', async (why) => {
  refuse('get', /\/download$/, 500, why);
  await choose('Download');
  expect(await screen.findByText(why)).toBeInTheDocument();
});

it.each([BUSY, GONE])('the restore window says why it cannot read the backup: %s', async (why) => {
  refuse('get', /\/manifest$/, 500, why);
  await choose('Restore');
  expect(await within(await screen.findByRole('dialog')).findByText(why)).toBeInTheDocument();
});
