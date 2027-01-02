// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A firmware schedule has a time zone on the server, and the page neither showed nor sent one: "Weekly at 02:00" ran on
 * Saturday at 18:00 in Los Angeles and on Sunday at 07:45 in Kathmandu.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import FirmwarePage from '../FirmwarePage';

vi.setConfig({ testTimeout: 20_000 });
const oldAdapter = api.defaults.adapter;
const sent: Array<Record<string, unknown>> = [];
let zone: string | null = 'America/Los_Angeles';
let frequency = 'weekly';
let days: Record<string, unknown> = {};

beforeEach(() => {
  sent.length = 0; zone = 'America/Los_Angeles'; frequency = 'weekly'; days = { day_of_week: 6 };
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if (config.method === 'put' || config.method === 'patch') {
      sent.push(JSON.parse(String(config.data)));
      return { config, data: {}, status: 200, statusText: '', headers: {} } as AxiosResponse;
    }
    const res = (await demoAxiosAdapter(config)) as AxiosResponse;
    if (String(config.url).endsWith('/firmware/schedules')) res.data = { ...res.data, items: [{ ...res.data.items[0], name: 'Sunday night', timezone: zone, frequency, time_of_day: '02:00', ...days }], total: 1 };
    return res;
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

const edit = async (user: ReturnType<typeof userEvent.setup>) => {
  renderWithProviders(<FirmwarePage />, { initialPath: '/firmware/schedules', routePath: '/firmware/:tab' });
  await user.click(await screen.findByRole('button', { name: 'Actions for Sunday night' }));
  await user.click(await screen.findByRole('menuitem', { name: /Edit/ }));
  return screen.findByRole('dialog');
};

it('shows the zone, sends the stored one, and takes another', async () => {
  const user = userEvent.setup();
  const dialog = await edit(user);
  expect(screen.getByText('Sunday at 02:00 (America/Los_Angeles)')).toBeInTheDocument();
  expect(within(dialog).getByRole('combobox', { name: 'Time zone' })).toHaveTextContent('America/Los_Angeles');
  await user.click(within(dialog).getByRole('combobox', { name: 'Time zone' }));
  await user.click(within(await screen.findByRole('listbox')).getByText('Asia/Kathmandu'));
  await user.click(within(dialog).getByRole('button', { name: /Save/ }));
  await waitFor(() => expect(sent).toHaveLength(1));
  expect(sent[0]).toMatchObject({ time_of_day: '02:00', timezone: 'Asia/Kathmandu' });
});

it('calls a schedule without a zone what the server runs it in: UTC', async () => {
  zone = null;
  const user = userEvent.setup();
  const dialog = await edit(user);
  expect(screen.getByText('Sunday at 02:00 (UTC)')).toBeInTheDocument();
  expect(within(dialog).getByRole('combobox', { name: 'Time zone' })).toHaveTextContent('UTC');
});

it('names no time for a schedule that waits for a release', async () => {
  frequency = 'on_release';
  const user = userEvent.setup();
  const dialog = await edit(user);
  expect(screen.queryByText(/02:00/)).not.toBeInTheDocument();
  expect(within(dialog).queryByRole('combobox', { name: 'Time zone' })).not.toBeInTheDocument();
});

it.each([
  ['a weekday', 'weekly', { day_of_week: 0 }, 'Monday at 02:00'],
  ['no weekday, which the server takes for Sunday', 'weekly', { day_of_week: null }, 'Sunday at 02:00'],
  ['a day of the month', 'monthly', { day_of_month: 15 }, 'Day 15 of each month at 02:00'],
  ['no day of the month, which is the first', 'monthly', { day_of_month: null }, 'Day 1 of each month at 02:00'],
  ['the last day that every month has', 'monthly', { day_of_month: 28 }, 'Day 28 of each month at 02:00'],
  ['a day that not every month has, which is the last day of a shorter one', 'monthly', { day_of_month: 31 }, 'Day 31 of each month, or the last day of a shorter one, at 02:00'],
])('says on which day it runs: %s', async (_what, often, on, words) => {
  frequency = often; days = on;
  const user = userEvent.setup();
  const dialog = await edit(user);
  expect(screen.getByText(`${words} (America/Los_Angeles)`)).toBeInTheDocument();
  // The window has a field for the weekday and none for the day of the month.
  if (often === 'monthly') expect(within(dialog).getByText(words)).toBeInTheDocument();
});
