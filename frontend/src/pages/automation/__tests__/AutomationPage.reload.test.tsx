// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Every switch, run, save and refresh reads the rules again, and the whole page was grey boxes until they came: the
 * place in a long list and the focus were lost with each click. The rules stay on screen now while they are read again.
 */
import type { InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import AutomationPage from '../AutomationPage';

const RULE = 'Camera offline: snapshot and alert';
const oldAdapter = api.defaults.adapter;
let writes: string[];
let reads: number;
let release: () => void;

beforeEach(() => {
  writes = [];
  reads = 0;
  release = () => {};
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if (config.method === 'post') {
      writes.push(String(config.url));
      return { data: {}, status: 200, statusText: 'OK', headers: {}, config };
    }
    if (/^\/automation\/?$/.test(String(config.url))) {
      reads += 1;
      if (reads > 1) await new Promise<void>((resolve) => { release = resolve; });
    }
    return demoAxiosAdapter(config);
  };
});
afterEach(() => {
  release();
  api.defaults.adapter = oldAdapter;
});

it('keeps the rules on screen while they are read again after a switch', async () => {
  const user = userEvent.setup();
  renderWithProviders(<AutomationPage />, { initialPath: '/automation' });
  await screen.findByText(RULE);
  await user.click(screen.getAllByRole('switch')[0]);
  await waitFor(() => expect(writes).toHaveLength(1));
  await waitFor(() => expect(reads).toBe(2));
  expect(screen.getByText(RULE)).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Refresh' })).toHaveAttribute('aria-busy', 'true');
  release();
  await waitFor(() => expect(screen.getByRole('button', { name: 'Refresh' })).not.toHaveAttribute('aria-busy'));
});

it('has its refresh in the header, there for the run history as well', async () => {
  renderWithProviders(<AutomationPage />, { initialPath: '/automation/history', routePath: '/automation/:tab?' });
  expect(await screen.findByRole('tab', { name: /history/i, selected: true })).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Refresh' })).toBeInTheDocument();
});
