// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The delete dialogs said "this backup" and "this backup schedule" without a name, and Restore in the bulk bar took
 * the first completed backup of the selection without saying that the others were dropped (and did nothing at all
 * when none was completed).
 */
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, expect, it } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import BackupsPage from '../BackupsPage';
import { installPageFixture, openRowMenu, row } from './vaultPageFixture';

const { state, reply } = installPageFixture();
const A = '55555555-5555-4555-8555-555555555555';
const B = '66666666-6666-4666-8666-666666666666';
const FAILED = '77777777-7777-4777-8777-777777777777';

beforeEach(() => {
  state.backups = [row(false, A), row(false, B), { ...row(false, FAILED), status: 'failed' }];
  state.customAnswer = (config) =>
    config.url?.startsWith('/backups/schedules?')
      ? reply(config, [{ id: 's1', name: 'Nightly core', cron_expression: '0 2 * * *', timezone: 'UTC', backup_type: 'full', storage_type: 'local', is_enabled: true, retention_days: 30, max_backups: 10, next_run_at: null, last_run_at: null }])
      : undefined;
});
const mount = (path = '/backups') => renderWithProviders(<BackupsPage />, { initialPath: path, routePath: '/backups/:tab?' });
const select = async (id: string) => fireEvent.click(await screen.findByRole('checkbox', { name: 'Select Owned archive ' + id }));
const bar = () => screen.getByText(/^[0-9]+ selected$/).closest('.fixed') as HTMLElement;

it('the delete dialog names the backup', async () => {
  mount();
  fireEvent.click(within(await openRowMenu(A)).getByRole('menuitem', { name: 'Delete' }));
  expect(await screen.findByRole('dialog', { name: 'Delete backup' })).toHaveTextContent('Owned archive ' + A);
});

it('the delete schedule dialog names the schedule', async () => {
  mount('/backups/schedules');
  const card = (await screen.findByRole('heading', { name: 'Nightly core' })).closest('.bg-card') as HTMLElement;
  fireEvent.pointerDown(within(card).getByRole('button', { name: 'Actions for Nightly core' }), { button: 0, ctrlKey: false });
  fireEvent.click(await screen.findByRole('menuitem', { name: 'Delete schedule' }));
  expect(await screen.findByRole('dialog', { name: 'Delete schedule' })).toHaveTextContent('Nightly core');
});

it('the icon buttons of the history name their backup, and say on the pointer what they do', async () => {
  mount('/backups/history');
  for (const action of ['Download', 'Restore']) {
    expect(await screen.findByRole('button', { name: `${action}: Owned archive ${A}` })).toHaveAttribute('title', action);
  }
});

it('the bulk bar offers Restore for one completed backup only', async () => {
  mount();
  await select(A);
  expect(within(bar()).getByRole('button', { name: 'Restore' })).toBeEnabled();
  await select(B);
  expect(within(bar()).queryByRole('button', { name: 'Restore' })).not.toBeInTheDocument();
  await select(A); await select(B); await select(FAILED);
  await waitFor(() => expect(bar()).toHaveTextContent('1 selected'));
  expect(within(bar()).queryByRole('button', { name: 'Restore' })).not.toBeInTheDocument();
});
