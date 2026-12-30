// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The Backups page said "No backups yet. Create your first backup" when a search or the remembered status filter
 * matched none of them, counted 0 backups while it was still reading, 0 active schedules when the schedules could not
 * be read, and gave no reason for a failed list.
 */
import { AxiosError, type InternalAxiosRequestConfig } from 'axios';
import { configure, fireEvent, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, expect, it, vi } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import BackupsPage from '../BackupsPage';
import { installPageFixture, row } from './vaultPageFixture';

configure({ asyncUtilTimeout: 10_000 });
vi.setConfig({ testTimeout: 30_000 });
const { state, reply } = installPageFixture();
beforeEach(() => { localStorage.clear(); sessionStorage.clear(); });
const mount = () => renderWithProviders(<BackupsPage />, { initialPath: '/backups', routePath: '/backups/:tab?' });
const refuse = (config: InternalAxiosRequestConfig, message: string) => {
  throw new AxiosError('fail', 'ERR_BAD_RESPONSE', config, null, reply(config, { error: { code: 503, message } }, 503));
};

it('a filter that matches nothing does not say that there are no backups yet', async () => {
  state.customAnswer = (config) =>
    config.url!.startsWith('/backups?') && config.url!.includes('status=failed') ? reply(config, { items: [], total: 0 }) : undefined;
  const user = userEvent.setup();
  mount();
  expect(await screen.findByRole('heading', { name: row(false).name })).toBeInTheDocument();
  await user.click(screen.getByRole('combobox', { name: 'Status' }));
  await user.click(await screen.findByRole('option', { name: 'Failed' }));
  expect(await screen.findByText('No results found')).toBeInTheDocument();
  expect(screen.queryByText('No backups yet')).not.toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Clear filters' }));
  expect(await screen.findByRole('heading', { name: row(false).name })).toBeInTheDocument();
});

it('a search that matches nothing names what was searched', async () => {
  state.customAnswer = (config) =>
    config.url!.startsWith('/backups?') && config.url!.includes('search=nightly') ? reply(config, { items: [], total: 0 }) : undefined;
  mount();
  await screen.findByRole('heading', { name: row(false).name });
  fireEvent.change(screen.getByPlaceholderText('Search backups…'), { target: { value: 'nightly' } });
  await waitFor(() => expect(screen.queryByRole('heading', { name: row(false).name })).not.toBeInTheDocument());
  expect(await screen.findByText(/nightly/)).toBeInTheDocument();
  expect(screen.queryByText('No backups yet')).not.toBeInTheDocument();
});

it('while the totals are read it does not count 0 backups', async () => {
  let release!: () => void;
  const wait = new Promise<void>((resolve) => { release = resolve; });
  state.adapterWait = (config) => (config.url!.startsWith('/backups/stats?') ? wait : Promise.resolve());
  mount();
  await screen.findByRole('heading', { name: row(false).name });
  expect(screen.queryByText('Total backups')).not.toBeInTheDocument();
  release();
  expect(await screen.findByText('Total backups')).toBeInTheDocument();
});

it('schedules that could not be read are not "0 active schedules", and a failed list says why', async () => {
  state.customAnswer = (config) => {
    if (config.url!.startsWith('/backups/schedules?')) return refuse(config, 'x');
    if (config.url!.startsWith('/backups?')) return refuse(config, 'The database is busy');
    return undefined;
  };
  mount();
  expect(await screen.findByText(/The database is busy/)).toBeInTheDocument();
  expect(screen.queryByText('0 active schedules')).not.toBeInTheDocument();
});

it.each([['completed', 'text-warning'], ['failed', 'text-destructive']])('a note on a %s backup has its own colour', async (status, colour) => {
  const note = 'Kept although it has expired: the newer full backup could not be read.';
  state.customAnswer = (config) =>
    config.url!.startsWith('/backups?') ? reply(config, { items: [{ ...row(false), status, error_message: note }], total: 1 }) : undefined;
  mount();
  for (const text of await screen.findAllByText(note)) expect(text).toHaveClass(colour);
});
