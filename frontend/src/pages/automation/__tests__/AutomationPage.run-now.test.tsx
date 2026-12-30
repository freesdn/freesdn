// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A rule started by hand answers 200 with success false when one of its actions failed. The page said "Rule triggered
 * successfully" then. It now says that an action failed, with the reason the server gives.
 */
import type { InternalAxiosRequestConfig } from 'axios';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { Toaster } from '@/components/ui/toast';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import AutomationPage from '../AutomationPage';

const oldAdapter = api.defaults.adapter;
const REASON = 'Action webhook failed: 198.51.100.7 did not answer';
let success = false;

beforeEach(() => {
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) =>
    config.method === 'post' && /\/automation\/[^/]+\/trigger$/.test(String(config.url))
      ? { data: { id: 'run-1', success, error: success ? null : REASON, actions_executed: [] }, status: 200, statusText: 'OK', headers: {}, config }
      : demoAxiosAdapter(config);
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
});

const runFirstRule = async () => {
  const user = userEvent.setup();
  renderWithProviders(<Toaster><AutomationPage /></Toaster>, { initialPath: '/automation' });
  const menus = await screen.findAllByRole('button', { name: /^More actions/ });
  await user.click(menus[0]);
  await user.click(within(await screen.findByRole('menu')).getByRole('menuitem', { name: /Run now/ }));
};

it('says that an action of the run failed, and why', async () => {
  success = false;
  await runFirstRule();
  expect(await screen.findByText('The rule ran, but an action failed')).toBeInTheDocument();
  expect(screen.getByText(REASON)).toBeInTheDocument();
  expect(screen.queryByText('Rule triggered successfully')).toBeNull();
});

it('says that the rule ran when every action worked', async () => {
  success = true;
  await runFirstRule();
  expect(await screen.findByText('Rule triggered successfully')).toBeInTheDocument();
});
