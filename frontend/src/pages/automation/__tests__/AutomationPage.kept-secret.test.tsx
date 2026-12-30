// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The server never sends a stored secret to a new address (E1575): it answers 409 to a rule whose webhook operation
 * names another address while a header or a payload value comes back as its mask. The form does not edit those
 * settings, so it must send them back as they were; if the refusal comes all the same, its text stays in the open
 * form with everything that was typed, and the form can be saved again.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { AxiosError } from 'axios';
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
const mask = (digit: string) => `***REDACTED:${digit.repeat(12)}***`;
const REFUSAL =
  "Changing this webhook's url needs its headers.Authorization, payload.api_token again in the same request; "
  + 'a stored secret is never sent to a new address.';
const WEBHOOK = { action_type: 'notify.webhook', params: { url: mask('a') } };
const OPERATION = {
  action_type: 'fabric.operation',
  params: {
    operation_id: 'fabric.webhook',
    operation_params: { url: mask('b'), headers: { Authorization: mask('c') }, payload: { api_token: mask('d') } },
  },
};
let sent: Record<string, unknown>[] = [];

beforeEach(() => {
  sent = [];
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const url = String(config.url);
    if (config.method === 'patch' && /\/automation\/r-1$/.test(url)) {
      sent.push(JSON.parse(String(config.data)));
      if (sent.length === 1) {
        const response = {
          data: { error: { code: 409, message: REFUSAL, request_id: 'req-1' } },
          status: 409, statusText: 'Conflict', headers: {}, config,
        } as AxiosResponse;
        throw new AxiosError('Request failed with status code 409', 'ERR_BAD_REQUEST', config, null, response);
      }
      return { data: {}, status: 200, statusText: 'OK', headers: {}, config } as AxiosResponse;
    }
    const res = (await demoAxiosAdapter(config)) as AxiosResponse;
    if (/\/automation\/?$/.test(url) && Array.isArray(res.data?.items) && res.data.items.length) {
      res.data = {
        ...res.data,
        items: [{
          ...res.data.items[0], id: 'r-1', name: NAME, description: '', status: 'active', trigger_type: 'manual',
          actions: [WEBHOOK, OPERATION],
        }],
        total: 1,
      };
    }
    return res;
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
});

it('keeps the refusal and everything typed in the open form, and saves again', async () => {
  const user = userEvent.setup();
  renderWithProviders(<AutomationPage />, { initialPath: '/automation' });
  const card = (await screen.findByRole('heading', { name: NAME })).closest('.rounded-xl') as HTMLElement;
  await user.click(within(card).getByRole('button', { name: /^More actions/ }));
  await user.click(await screen.findByRole('menuitem', { name: /Edit/ }));
  const dialog = await screen.findByRole('dialog');

  // The operation's address, headers and payload have no field here, and the form says where they are changed.
  expect(within(dialog).getByText('The settings of this action are kept. They can only be changed through the API.')).toBeVisible();

  await user.type(within(dialog).getByLabelText('Description'), 'Both uplinks');
  await user.type(within(dialog).getByLabelText('Webhook URL'), 'https://hooks.example.com/new');
  await user.click(within(dialog).getByRole('button', { name: 'Save' }));

  expect(await within(dialog).findByText(REFUSAL)).toBeVisible();
  expect(screen.getByRole('dialog')).toBe(dialog);
  expect(within(dialog).getByLabelText('Description')).toHaveValue('Both uplinks');
  expect(within(dialog).getByLabelText('Webhook URL')).toHaveValue('https://hooks.example.com/new');

  await user.click(within(dialog).getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  expect(sent).toHaveLength(2);
  for (const body of sent) {
    // Only the address that was typed changes; the operation goes back with each mask where it was shown.
    expect(body.actions).toEqual([
      { ...WEBHOOK, params: { url: 'https://hooks.example.com/new' } },
      OPERATION,
    ]);
    expect(body.description).toBe('Both uplinks');
  }
});
