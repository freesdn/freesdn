// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Editing a rule's trigger event was dropped without a word: the save reported success and the rule kept listening for
 * the old event, and a manual rule switched to Event got no event and never ran. And a filter without a match said
 * there were no rules at all, with "0" on the tab.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import AutomationPage from '../AutomationPage';

const rule = (id: string, name: string, over: Record<string, unknown> = {}) => ({
  id, name, description: null, trigger_type: 'event', trigger_config: { event_pattern: 'device.status.changed' },
  actions: [{ action_type: 'notify.in_app', params: {} }], status: 'active', priority: 0, cooldown_seconds: 60,
  trigger_count: 0, last_triggered: null, created_at: '2026-11-01T00:00:00Z', updated_at: '2026-11-01T00:00:00Z', ...over,
});

let RULES: ReturnType<typeof rule>[];
let sent: Record<string, unknown>[];
const oldAdapter = api.defaults.adapter;

beforeEach(() => {
  RULES = [rule('r-1', 'Uplink loss')];
  sent = [];
  api.defaults.adapter = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
    const method = config.method ?? 'get';
    const path = (config.url ?? '').replace(/\/$/, '');
    const reply = (data: unknown): AxiosResponse => ({ config, data, status: 200, statusText: '', headers: {} });
    if (method === 'patch') {
      sent.push(JSON.parse(String(config.data)));
      return reply({});
    }
    if (path === '/automation') {
      const { trigger_type, status, page = 1, per_page = 50 } = config.params ?? {};
      const hits = RULES.filter((r) => (!trigger_type || r.trigger_type === trigger_type) && (!status || r.status === status));
      return reply({ items: hits.slice((page - 1) * per_page, page * per_page), total: hits.length, page, per_page, pages: 1 });
    }
    if (path === '/automation/actions/types') return reply({ action_types: [{ value: 'notify.in_app' }] });
    if (path.endsWith('/event-categories') || path.includes('event')) {
      return reply({ categories: [{ name: 'Device Events', events: ['device.status.changed', 'device.updated'] }] });
    }
    return reply({ items: [], total: 0 });
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
});

async function openEdit(user: ReturnType<typeof userEvent.setup>) {
  renderWithProviders(<AutomationPage />, { initialPath: '/automation' });
  await user.click(await screen.findByRole('button', { name: /^More actions/ }));
  await user.click(await screen.findByRole('menuitem', { name: /Edit/ }));
  return screen.findByRole('dialog');
}
const choose = async (user: ReturnType<typeof userEvent.setup>, root: HTMLElement, field: string | RegExp, option: string) => {
  await user.click(within(root).getByRole('combobox', { name: field }));
  await user.click(await screen.findByRole('option', { name: option }));
};

describe('editing the trigger', () => {
  it('sends the new event and keeps the other settings of the trigger', async () => {
    RULES = [rule('r-1', 'Uplink loss', { trigger_config: { event_pattern: 'device.status.changed', site_id: 's-1' } })];
    const user = userEvent.setup();
    const dialog = await openEdit(user);
    await choose(user, dialog, /^Trigger event/, 'device.updated');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0].trigger_config).toEqual({ event_pattern: 'device.updated', site_id: 's-1' });
  });

  it('gives a manual rule switched to Event its event', async () => {
    RULES = [rule('r-1', 'Uplink loss', { trigger_type: 'manual', trigger_config: {} })];
    const user = userEvent.setup();
    const dialog = await openEdit(user);
    await choose(user, dialog, /Trigger type/, 'Event');
    await choose(user, dialog, /^Trigger event/, 'device.updated');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toMatchObject({ trigger_type: 'event', trigger_config: { event_pattern: 'device.updated' } });
  });

  it('shows a stored pattern that is not one of the listed events', async () => {
    RULES = [rule('r-1', 'Uplink loss', { trigger_config: { event_pattern: 'device.*' } })];
    const dialog = await openEdit(userEvent.setup());
    expect(within(dialog).getByRole('combobox', { name: /^Trigger event/ })).toHaveTextContent('device.*');
  });
});

describe('filters', () => {
  it('say no rule matches, keep the tab count, and can be cleared', async () => {
    const user = userEvent.setup();
    renderWithProviders(<AutomationPage />, { initialPath: '/automation' });
    await screen.findByText('Uplink loss');
    await choose(user, document.body, 'All triggers', 'Threshold');
    expect(await screen.findByText('No rules match these filters')).toBeInTheDocument();
    expect(screen.queryByText(/creating your first/)).toBeNull();
    expect(screen.getByRole('tab', { name: /Rules/ })).toHaveTextContent('1');
    await user.click(screen.getByRole('button', { name: 'Clear filters' }));
    expect(await screen.findByText('Uplink loss')).toBeInTheDocument();
  });
});

it('lists more than the first 50 rules', async () => {
  RULES = Array.from({ length: 70 }, (_, i) => rule(`r-${i}`, `Rule ${i}`));
  renderWithProviders(<AutomationPage />, { initialPath: '/automation' });
  expect(await screen.findByText('Rule 69')).toBeInTheDocument();
});

it('says that a deleted rule leaves its history', async () => {
  const user = userEvent.setup();
  renderWithProviders(<AutomationPage />, { initialPath: '/automation' });
  await user.click(await screen.findByRole('button', { name: /^More actions/ }));
  await user.click(await screen.findByRole('menuitem', { name: /Delete/ }));
  const ask = await screen.findByRole('alertdialog');
  expect(ask).toHaveTextContent('Its past runs stay in the execution history.');
});

it('names the groups of events in the words of the page, not of the server', async () => {
  const user = userEvent.setup();
  const dialog = await openEdit(user);
  await user.click(within(dialog).getByRole('combobox', { name: /^Trigger event/ }));
  expect(await screen.findByText('Device events')).toBeInTheDocument();
  expect(screen.queryByText('Device Events')).toBeNull();
});
