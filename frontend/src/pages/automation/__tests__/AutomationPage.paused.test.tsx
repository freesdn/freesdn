// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Row 92: an automation rule whose author can no longer edit automation rules is skipped by the worker and carries
 * paused_reason / paused_reason_code; a manual run of it answers 409. The card showed "Active" and offered Run now.
 * It now shows Paused with the reason, says that saving it runs it again, and turns Run now off. A code the page does
 * not know shows the backend's own text.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import AutomationPage, { automationPausedReason } from '../AutomationPage';

const oldAdapter = api.defaults.adapter;
const NAME = 'Quarantine on repeated failed logins';
let paused: { paused_reason: string | null; paused_reason_code: string | null } = {
  paused_reason: 'its author can no longer edit automation rules',
  paused_reason_code: 'author_cannot_edit',
};

beforeEach(() => {
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const res = (await demoAxiosAdapter(config)) as AxiosResponse;
    if (/\/automation\/?$/.test(String(config.url)) && Array.isArray(res.data?.items) && res.data.items.length) {
      const items = res.data.items.map((r: Record<string, unknown>, i: number) =>
        i === 0 ? { ...r, name: NAME, status: 'active', ...paused } : { ...r, paused_reason: null, paused_reason_code: null });
      res.data = { ...res.data, items };
    }
    return res;
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
});

const card = async () => (await screen.findByRole('heading', { name: NAME })).closest('.rounded-xl') as HTMLElement;

it('shows a paused rule as paused, with why and how it runs again', async () => {
  renderWithProviders(<AutomationPage />, { initialPath: '/automation' });
  const c = await card();
  expect(within(c).getByText('Paused')).toBeInTheDocument();
  expect(within(c).queryByText('Active')).not.toBeInTheDocument();
  expect(within(c).getByText(/Paused: its author can no longer edit automation rules\. .*saves it/)).toBeInTheDocument();
});

it('turns Run now off for a paused rule', async () => {
  const user = userEvent.setup();
  renderWithProviders(<AutomationPage />, { initialPath: '/automation' });
  const c = await card();
  await user.click(within(c).getByRole('button', { name: /^More actions/ }));
  const run = await screen.findByRole('menuitem', { name: /Run now/ });
  expect(run).toHaveAttribute('data-disabled');
  expect(run).toHaveAttribute('title', expect.stringMatching(/paused rule cannot run/));
});

it('a rule whose conditions cannot be read is not sent to a save that would not help, and still runs by hand', async () => {
  const before = paused;
  paused = { paused_reason: 'its conditions cannot be read, so it matches no event. Unknown operator "~"', paused_reason_code: 'conditions_unreadable' };
  try {
    const user = userEvent.setup();
    renderWithProviders(<AutomationPage />, { initialPath: '/automation' });
    const c = await card();
    expect(within(c).getByText('Paused')).toBeInTheDocument();
    expect(within(c).getByText(/no event starts it\. Saving it on this page does not help/)).toBeInTheDocument();
    expect(within(c).queryByText(/until someone/)).toBeNull();
    await user.click(within(c).getByRole('button', { name: /^More actions/ }));
    expect(await screen.findByRole('menuitem', { name: /Run now/ })).not.toHaveAttribute('data-disabled');
  } finally {
    paused = before;
  }
});

it('falls back to the backend text for an unknown code', () => {
  const t = (k: string) => k;
  expect(automationPausedReason(t, { paused_reason: 'some new reason', paused_reason_code: 'new_code' })).toBe('some new reason');
  expect(automationPausedReason(t, { paused_reason: null, paused_reason_code: null })).toBeNull();
  paused = { paused_reason: null, paused_reason_code: null };
});
