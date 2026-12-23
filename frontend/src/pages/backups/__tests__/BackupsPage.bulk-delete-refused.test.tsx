// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A bulk delete sent every delete and forgot the answers: a refusal (503, the destination did not confirm the file is
 * gone) was kept for the one-backup dialog, which is not open here, so the page only said "Backup deleted" for the
 * ones that went and nothing for the ones that stayed. It now gives one result, names what was not deleted with the
 * reason, and offers "Forget record" for it. Real page and Axios client; only the network answers are controlled.
 */
import { AxiosError, AxiosHeaders, type InternalAxiosRequestConfig } from 'axios';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, expect, it } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import BackupsPage from '../BackupsPage';
import { installPageFixture, row } from './vaultPageFixture';

const { state, reply } = installPageFixture();
const IDS = ['55555555-5555-4555-8555-555555555555', '66666666-6666-4666-8666-666666666666', '77777777-7777-4777-8777-777777777777'];
const UNCONFIRMED = 'The deletion could not be confirmed at the destination.';
/** Backups whose delete the backend answers with an error, and how. */
let refused: Record<string, { status: number; explained: boolean }> = {};

const sent = (method: string) =>
  state.requests.filter((c: InternalAxiosRequestConfig) => c.method === method).map((c: InternalAxiosRequestConfig) => c.url);

beforeEach(() => {
  refused = {};
  state.backups = IDS.map((id) => row(false, id));
  state.customAnswer = (config) => {
    const id = /^\/backups\/([0-9a-f-]{36})$/.exec(config.url ?? '')?.[1];
    if (config.method === 'delete' && id) {
      const why = refused[id];
      if (!why) return reply(config, null, 204);
      const body = why.explained ? { error: { code: why.status, message: UNCONFIRMED, request_id: 'req-1' } } : '<html>Bad Gateway</html>';
      const response = { ...reply(config, body, why.status), headers: new AxiosHeaders() };
      throw new AxiosError(`Request failed with status code ${why.status}`, AxiosError.ERR_BAD_RESPONSE, config, {}, response);
    }
    if (config.method === 'post' && /\/forget$/.test(config.url ?? '')) return reply(config, null, 204);
    return undefined;
  };
});

async function bulkDelete(ids: string[]) {
  renderWithProviders(<BackupsPage />, { initialPath: '/backups', routePath: '/backups/:tab?' });
  for (const id of ids) fireEvent.click(await screen.findByRole('checkbox', { name: 'Select Owned archive ' + id }));
  const bar = screen.getByText(/^[0-9]+ selected$/).closest('.fixed') as HTMLElement;
  fireEvent.click(within(bar).getByRole('button', { name: 'Delete' }));
  fireEvent.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Delete backups' }));
}

it('names the backups that were not deleted, with the reason, and can forget their record', async () => {
  refused = { [IDS[1]]: { status: 503, explained: true } };
  await bulkDelete(IDS);

  const result = await screen.findByRole('dialog', { name: '1 of 3 backups was not deleted' });
  expect(within(result).getByText('Owned archive ' + IDS[1])).toBeInTheDocument();
  expect(within(result).getByText(UNCONFIRMED)).toBeInTheDocument();
  expect(within(result).queryByText('Owned archive ' + IDS[0])).not.toBeInTheDocument();
  expect(screen.queryByText('Backup deleted')).not.toBeInTheDocument();

  fireEvent.click(within(result).getByRole('button', { name: `Forget record: Owned archive ${IDS[1]}` }));
  await waitFor(() => expect(sent('post')).toContain(`/backups/${IDS[1]}/forget`));
  // Nothing is left to say, so it closes.
  await waitFor(() => expect(screen.queryByRole('dialog', { name: /not deleted/ })).not.toBeInTheDocument());
});

it('offers no "Forget record" where the backend did not explain the failure', async () => {
  refused = { [IDS[0]]: { status: 503, explained: false } };
  await bulkDelete([IDS[0], IDS[2]]);
  const result = await screen.findByRole('dialog', { name: '1 of 2 backups was not deleted' });
  expect(within(result).getByText('Owned archive ' + IDS[0])).toBeInTheDocument();
  expect(within(result).queryByRole('button', { name: /Forget record/ })).not.toBeInTheDocument();
});

it('says once how many were deleted when all of them were', async () => {
  await bulkDelete([IDS[0], IDS[2]]);
  expect(await screen.findByText('2 backups deleted')).toBeInTheDocument();
  expect(screen.queryByText('Backup deleted')).not.toBeInTheDocument();
  expect(screen.queryByRole('dialog', { name: /not deleted/ })).not.toBeInTheDocument();
});
