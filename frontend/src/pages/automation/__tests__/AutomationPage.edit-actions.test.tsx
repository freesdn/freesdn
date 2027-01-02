// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The rule form edited one action's type and nothing else: a webhook's URL or an email's recipient could not be
 * changed, and a second action could not be added (decided 2026-12-19). It now lists every action with its target,
 * adds actions at the end, keeps a hidden (masked) target when left empty, and never moves a hidden setting.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import AutomationPage from '../AutomationPage';

// Whole pages and dialogs are filled in: more than the default 5 s on a busy machine.
vi.setConfig({ testTimeout: 40_000 });

const oldAdapter = api.defaults.adapter;
const NAME = 'Notify on uplink loss';
const MASK = '***REDACTED:0123456789ab***';
let ACTIONS: { action_type: string; params: Record<string, unknown> }[] = [];
const STORED_ACTIONS = [
  { action_type: 'notify.email', params: { to: 'ops@example.com', title: 'Uplink down' } },
  { action_type: 'notify.webhook', params: { url: MASK } },
];
let sent: { method: string; body: Record<string, unknown> }[] = [];

beforeEach(() => {
  sent = [];
  ACTIONS = STORED_ACTIONS;
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const url = String(config.url);
    if ((config.method === 'patch' || config.method === 'post') && /\/automation\/?(r-1)?$/.test(url)) {
      sent.push({ method: config.method, body: JSON.parse(String(config.data)) });
      return { data: {}, status: 200, statusText: 'OK', headers: {}, config } as AxiosResponse;
    }
    const res = (await demoAxiosAdapter(config)) as AxiosResponse;
    if (/\/automation\/?$/.test(url) && Array.isArray(res.data?.items) && res.data.items.length) {
      res.data = {
        ...res.data,
        items: [{ ...res.data.items[0], id: 'r-1', name: NAME, status: 'active', trigger_type: 'manual', actions: ACTIONS }],
        total: 1,
      };
    }
    if (url.endsWith('/automation/actions/types')) {
      res.data = { action_types: ['notify.email', 'notify.webhook', 'notify.slack', 'notify.in_app'].map((value) => ({ value })) };
    }
    return res;
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
});

async function openEdit(user: ReturnType<typeof userEvent.setup>) {
  renderWithProviders(<AutomationPage />, { initialPath: '/automation' });
  const card = (await screen.findByRole('heading', { name: NAME })).closest('.rounded-xl') as HTMLElement;
  await user.click(within(card).getByRole('button', { name: /^More actions/ }));
  await user.click(await screen.findByRole('menuitem', { name: /Edit/ }));
  return screen.findByRole('dialog');
}

const save = async (user: ReturnType<typeof userEvent.setup>, dialog: HTMLElement) =>
  user.click(within(dialog).getByRole('button', { name: 'Save' }));

it('shows each action with its target, a hidden one empty', async () => {
  const user = userEvent.setup();
  const dialog = await openEdit(user);
  expect(within(dialog).getByLabelText('Send to (email) *')).toHaveValue('ops@example.com');
  const url = within(dialog).getByLabelText('Webhook URL');
  expect(url).toHaveValue('');
  expect(url).toHaveAttribute('placeholder', 'Hidden. Leave it empty to keep it.');
});

it('saves the stored actions back in place, the mask kept, when nothing is typed', async () => {
  const user = userEvent.setup();
  const dialog = await openEdit(user);
  await save(user, dialog);
  await waitFor(() => expect(sent).toHaveLength(1));
  expect(sent[0].body.actions).toEqual(ACTIONS);
});

it('refuses an emptied cooldown instead of saving a rule without one', async () => {
  const user = userEvent.setup();
  const dialog = await openEdit(user);
  await user.clear(within(dialog).getByLabelText('Cooldown (seconds)'));
  await save(user, dialog);
  expect(await within(dialog).findByText('Enter a number')).toBeInTheDocument();
  expect(sent).toHaveLength(0);
});

it('changes the recipient and the URL', async () => {
  const user = userEvent.setup();
  const dialog = await openEdit(user);
  const to = within(dialog).getByLabelText('Send to (email) *');
  await user.clear(to);
  await user.type(to, 'noc@example.com');
  await user.type(within(dialog).getByLabelText('Webhook URL'), 'https://hooks.example.com/uplink');
  await save(user, dialog);
  await waitFor(() => expect(sent).toHaveLength(1));
  expect(sent[0].body.actions).toEqual([
    { action_type: 'notify.email', params: { to: 'noc@example.com', title: 'Uplink down' } },
    { action_type: 'notify.webhook', params: { url: 'https://hooks.example.com/uplink' } },
  ]);
});

it('adds a second action at the end', async () => {
  const user = userEvent.setup();
  const dialog = await openEdit(user);
  await user.click(within(dialog).getByRole('button', { name: 'Add action' }));
  await user.click(within(dialog).getByRole('combobox', { name: 'Action 3 type' }));
  await user.click(await screen.findByRole('option', { name: /Slack/ }));
  await user.type(within(dialog).getByLabelText('Slack channel'), '#network-alerts');
  await save(user, dialog);
  await waitFor(() => expect(sent).toHaveLength(1));
  const actions = sent[0].body.actions as unknown[];
  expect(actions).toHaveLength(3);
  expect(actions.slice(0, 2)).toEqual(ACTIONS);
  expect(actions[2]).toEqual({ action_type: 'notify.slack', params: { channel: '#network-alerts' } });
});

it('refuses a URL that is not http(s) and saves nothing', async () => {
  const user = userEvent.setup();
  const dialog = await openEdit(user);
  await user.type(within(dialog).getByLabelText('Webhook URL'), 'ftp://files.example.com');
  await save(user, dialog);
  expect(await within(dialog).findByText('Enter a web address that starts with http or https')).toBeInTheDocument();
  expect(sent).toHaveLength(0);
});

it('keeps an action with a hidden setting in its place', async () => {
  const user = userEvent.setup();
  const dialog = await openEdit(user);
  const first = within(dialog).getByRole('button', { name: 'Remove action 1' });
  expect(first).toBeDisabled();
  // The reason is on screen: a disabled button shows no hover text (review 2026-12-19).
  expect(within(dialog).getByText(/An action after this one holds a hidden setting/)).toBeVisible();
  expect(within(dialog).getByRole('button', { name: 'Remove action 2' })).toBeEnabled();
});

// Review of 2026-12-19: the form required a channel or URL on every Slack and webhook row, but the backend sends an
// empty one to the provider's own channel or URL, and the old form saved them with no params. Renaming such a
// rule was refused until a target was typed, which then replaced the provider's own.
it('saves a rule whose Slack and webhook actions have no target of their own', async () => {
  ACTIONS = [
    { action_type: 'notify.slack', params: {} },
    { action_type: 'notify.webhook', params: {} },
  ];
  const user = userEvent.setup();
  const dialog = await openEdit(user);
  expect(within(dialog).getByText(/Left empty, the Slack channel set up under Notification Providers is used/)).toBeVisible();
  const name = within(dialog).getByDisplayValue(NAME);
  await user.clear(name);
  await user.type(name, 'Uplink loss');
  await save(user, dialog);
  await waitFor(() => expect(sent).toHaveLength(1));
  expect(sent[0].body.actions).toEqual(ACTIONS);
});

// Camera and Fabric actions work but are only created through the API (services/automation.py). The form showed an
// empty field for them.
it.each([
  ['camera.snapshot', { camera_id: 'c-1' }, 'Camera snapshot'],
  ['fabric.operation', { operation: 'lights.on' }, 'Fabric operation'],
  ['delay', { seconds: 5 }, 'Delay'],
])('names a stored %s action and keeps its settings', async (action_type, params, label) => {
  ACTIONS = [{ action_type, params }, STORED_ACTIONS[0]];
  const user = userEvent.setup();
  const dialog = await openEdit(user);
  const type = within(dialog).getByRole('combobox', { name: 'Action 1 type' });
  expect(type).toHaveTextContent(label);
  expect(within(dialog).getAllByText('The settings of this action are kept. They can only be changed through the API.')).toHaveLength(1);
  await user.click(within(dialog).getByRole('combobox', { name: 'Action 2 type' }));
  expect(screen.queryByRole('option', { name: label })).not.toBeInTheDocument();
  await user.keyboard('{Escape}');
  await save(user, dialog);
  await waitFor(() => expect(sent).toHaveLength(1));
  expect(sent[0].body.actions).toEqual(ACTIONS);
});
