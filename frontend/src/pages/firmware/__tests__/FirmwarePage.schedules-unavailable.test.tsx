// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Catalogue firmware schedules have no executor: every job they queued failed before reaching a device (backend
 * B44, which now refuses create, turn-on and run-now with a 422). The page had New, Run now and turn-on disabled with
 * no word why, and its empty state still said "Create a schedule to automate firmware updates". It now says why, and
 * keeps the controls that still work (turn off, delete) on.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import FirmwarePage from '../FirmwarePage';

const oldAdapter = api.defaults.adapter;
let empty = false;
let refused = '';

beforeEach(() => {
  empty = false;
  refused = '';
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if (refused && String(config.url).split('?')[0].endsWith(refused)) throw { isAxiosError: true, response: { status: 409, data: { error: { code: 409, message: 'The firmware module is switched off' } } } };
    const res = (await demoAxiosAdapter(config)) as AxiosResponse;
    if (empty && String(config.url).endsWith('/firmware/schedules')) res.data = { ...res.data, items: [], total: 0 };
    return res;
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
});

const render = () => renderWithProviders(<FirmwarePage />, { initialPath: '/firmware/schedules', routePath: '/firmware/:tab' });

it('says why schedules cannot be created or run', async () => {
  render();
  const title = await screen.findByText('Firmware schedules cannot run yet');
  expect(within(title.closest('[role="alert"]') as HTMLElement).getByText(/staged firmware workflow/)).toBeInTheDocument();
  expect(screen.getByRole('button', { name: /Create schedule/ })).toBeDisabled();
});

it('keeps run now off and turning off and delete on', async () => {
  const user = userEvent.setup();
  render();
  const more = (await screen.findAllByRole('button', { name: /^Actions for / }))[0];
  await user.click(more);
  const menu = await screen.findByRole('menu');
  expect(within(menu).getByRole('menuitem', { name: /Run now/ })).toHaveAttribute('data-disabled');
  expect(within(menu).getByRole('menuitem', { name: /Delete/ })).not.toHaveAttribute('data-disabled');
});

it('each schedule names its menu', async () => {
  render();
  const names = (await screen.findAllByRole('button', { name: /^Actions for / })).map((button) => button.getAttribute('aria-label'));
  expect(new Set(names).size).toBe(names.length);
});

it.each([['repository', '/firmware/'], ['schedules', '/firmware/schedules']])('a list of %s that could not be read says why', async (tab, url) => {
  refused = url;
  renderWithProviders(<FirmwarePage />, { initialPath: `/firmware/${tab}`, routePath: '/firmware/:tab' });
  expect(await screen.findByText('The firmware module is switched off')).toBeInTheDocument();
});

it('does not invite creating a schedule when there are none', async () => {
  empty = true;
  render();
  expect(await screen.findByText('No schedules. Firmware schedules cannot run yet.')).toBeInTheDocument();
  expect(screen.queryByText(/Create a schedule to automate/)).not.toBeInTheDocument();
});
