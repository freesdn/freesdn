// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The rule editor: what stops a save is said at once and shown, a blank name is no name, and nothing the rule holds is
 * shown as an empty field.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import AutomationPage from '../AutomationPage';

vi.setConfig({ testTimeout: 40_000 });

const stored = {
  id: 'r-1', name: 'Uplink loss', description: null, trigger_type: 'event', trigger_config: { event_pattern: 'device.updated' },
  actions: [{ action_type: 'notify.in_app', params: {} }], status: 'active', priority: 0, cooldown_seconds: 60,
  trigger_count: 0, last_triggered: null, created_at: '2026-11-01T00:00:00Z', updated_at: '2026-11-01T00:00:00Z',
};
let rule: Record<string, unknown>;
let sent: Record<string, unknown>[];
let events: Promise<void>;
const oldAdapter = api.defaults.adapter;

beforeEach(() => {
  rule = stored;
  sent = [];
  events = Promise.resolve();
  api.defaults.adapter = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
    const path = (config.url ?? '').replace(/\/$/, '');
    const reply = (data: unknown): AxiosResponse => ({ config, data, status: 200, statusText: '', headers: {} });
    if (config.method === 'post' || config.method === 'patch') {
      sent.push(JSON.parse(String(config.data)));
      return reply({});
    }
    if (path === '/automation') return reply({ items: [rule], total: 1 });
    if (path === '/automation/actions/types') {
      return reply({ action_types: ['notify.in_app', 'notify.email', 'notify.webhook', 'llm.classify'].map((value) => ({ value })) });
    }
    if (path.includes('event')) {
      await events;
      return reply({ categories: [{ name: 'Device Events', events: ['device.status.changed', 'device.updated'] }] });
    }
    return reply({ items: [], total: 0 });
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

async function open(what: 'new' | 'edit') {
  const user = userEvent.setup();
  renderWithProviders(<AutomationPage />, { initialPath: '/automation' });
  if (what === 'edit') {
    await user.click(await screen.findByRole('button', { name: /^More actions/ }));
    await user.click(await screen.findByRole('menuitem', { name: /Edit/ }));
  } else {
    await screen.findByText('Uplink loss');
    await user.click(screen.getByRole('button', { name: 'Create rule' }));
  }
  const dialog = await screen.findByRole('dialog');
  const event = () => within(dialog).getByRole('combobox', { name: /^Trigger event/ });
  const pick = async (field: RegExp, option: string) => {
    await user.click(within(dialog).getByRole('combobox', { name: field }));
    await user.click(await screen.findByRole('option', { name: option }));
  };
  const save = () => user.click(within(dialog).getByRole('button', { name: what === 'new' ? 'Create rule' : 'Save' }));
  return { user, dialog, event, pick, save };
}

it('goes to the event when that is what is missing', async () => {
  const { user, dialog, event, save } = await open('new');
  await user.type(within(dialog).getByRole('textbox', { name: /^Rule name/ }), 'Night watch');
  await save();
  expect(await within(dialog).findByText('Choose the event that triggers this rule')).toBeInTheDocument();
  // The button stayed focused: with a few actions the field and its message are above the visible part of the form.
  await waitFor(() => expect(event()).toHaveFocus());
  expect(event()).toBeRequired();
});

it('says everything that is wrong at once', async () => {
  const { user, dialog, pick, save } = await open('new');
  await pick(/^Action 1 type/, 'Send webhook');
  await user.type(within(dialog).getByRole('textbox', { name: 'Webhook URL' }), 'ftp://192.0.2.1');
  await user.clear(within(dialog).getByRole('spinbutton', { name: /^Cooldown/ }));
  await save();
  expect(await within(dialog).findByText('Enter a number')).toBeInTheDocument();
  expect(within(dialog).getByText('Rule name is required')).toBeInTheDocument();
  // These two came only after the number was right.
  expect(within(dialog).getByText('Enter a web address that starts with http or https')).toBeInTheDocument();
  expect(within(dialog).getByText('Choose the event that triggers this rule')).toBeInTheDocument();
  expect(sent).toEqual([]);
});

it('takes no blank name, and saves a name without the spaces around it', async () => {
  const { user, dialog, save } = await open('edit');
  const name = within(dialog).getByRole('textbox', { name: /^Rule name/ });
  await user.clear(name);
  await user.type(name, '   ');
  await save();
  expect(await within(dialog).findByText('Rule name is required')).toBeInTheDocument();
  expect(sent).toEqual([]);
  await user.type(name, 'Uplink ');
  await save();
  await waitFor(() => expect(sent).toHaveLength(1));
  expect(sent[0].name).toBe('Uplink');
});

it('says a name or a description is too long before it is sent', async () => {
  const { user, dialog, save } = await open('edit');
  const name = within(dialog).getByRole('textbox', { name: /^Rule name/ });
  const about = within(dialog).getByRole('textbox', { name: 'Description' });
  await user.click(name);
  await user.paste('n'.repeat(260));
  await user.click(about);
  await user.paste('d'.repeat(2001));
  await save();
  await waitFor(() => expect(name).toHaveAttribute('aria-invalid', 'true'));
  expect(about).toHaveAttribute('aria-invalid', 'true');
  expect(sent).toEqual([]);
});

it('says which form is open, and names the trigger and the AI step the rule holds', async () => {
  rule = { ...stored, trigger_type: 'schedule', trigger_config: { cron: '0 2 * * *' }, actions: [{ action_type: 'llm.classify', params: {} }] };
  const { dialog } = await open('edit');
  expect(dialog).toHaveAccessibleName('Edit automation rule');
  expect(within(dialog).getByRole('combobox', { name: /^Trigger type/ })).toHaveTextContent('Schedule');
  expect(within(dialog).getByRole('combobox', { name: /^Action 1 type/ })).toHaveTextContent('Classify with AI');
});

it('does not offer "every event" as the only choice while the events are read', async () => {
  let arrive = () => {};
  events = new Promise<void>((resolve) => { arrive = resolve; });
  const { event } = await open('new');
  expect(event()).toBeDisabled();
  expect(event()).toHaveTextContent('Loading…');
  arrive();
  await waitFor(() => expect(event()).toBeEnabled());
});
