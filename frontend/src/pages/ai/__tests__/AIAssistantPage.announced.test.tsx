// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** A question sent with the keyboard keeps the field, its answer or refusal is announced, and Delete names what it deletes. */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { fillIn, renderWithProviders } from '@/test-utils';
import AIAssistantPage from '../AIAssistantPage';

const LONG = `{"devices": "${'x'.repeat(400)}END"}`;
const summary = { id: 'c1', title: 'Offline APs', provider: 'ollama', model: 'm', total_tokens: 1, message_count: 1, created_at: '2026-12-20T00:00:00Z' };
const oldAdapter = api.defaults.adapter;
const oldUser = useAuthStore.getState().user;
let answer: () => Promise<string>;
let messages: object[];

beforeEach(() => {
  useAuthStore.setState({ user: { id: 'u1', role: 'operator', is_superuser: false, is_org_admin: false, permissions: ['ai.chat'] } as never });
  answer = async () => 'AP 3 has no power.';
  messages = [];
  api.defaults.adapter = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
    const reply = (data: unknown) => ({ config, data, status: 200, statusText: 'OK', headers: {} });
    if (config.url === '/ai/chat') {
      return reply({ conversation_id: 'c1', message: await answer(), tool_calls_executed: [], provider: 'ollama', model: 'm' });
    }
    return reply(config.url === '/ai/conversations' ? [summary] : { ...summary, messages });
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; useAuthStore.setState({ user: oldUser }); });

const question = () => screen.getByRole('textbox', { name: 'Ask about your network…' });

it('keeps the field while the assistant works, then announces the answer', async () => {
  let finish = (_: string) => {};
  answer = () => new Promise((resolve) => { finish = resolve; });
  const user = userEvent.setup();
  renderWithProviders(<AIAssistantPage />);
  await screen.findByText('Offline APs');
  await fillIn(user, question(), 'Why is AP 3 down?');
  await user.keyboard('{Enter}');
  expect((await screen.findByText('Thinking…')).closest('[role="status"]')).not.toBeNull();
  // A field that is switched off loses the keyboard's place.
  expect(question()).toBeEnabled();
  expect(question()).toHaveAttribute('readonly');
  finish('AP 3 has no power.');
  await waitFor(() => expect(screen.getAllByRole('status').map((el) => el.textContent)).toContain('AP 3 has no power.'));
  expect(question()).not.toHaveAttribute('readonly');
});

it('announces a refusal', async () => {
  answer = () => Promise.reject(Object.assign(new Error('x'), { response: { status: 503, data: { detail: 'AI provider error' } } }));
  const user = userEvent.setup();
  renderWithProviders(<AIAssistantPage />);
  await screen.findByText('Offline APs');
  await fillIn(user, question(), 'Hi{Enter}');
  await user.click(screen.getByRole('button', { name: 'Send' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('AI provider error');
});

it('Delete names the conversation, in the list and in the question', async () => {
  const user = userEvent.setup();
  renderWithProviders(<AIAssistantPage />);
  await user.click(await screen.findByRole('button', { name: 'Delete Offline APs' }));
  expect(await screen.findByRole('alertdialog', { name: 'Delete "Offline APs"?' })).toBeInTheDocument();
});

it('shows all of what a tool returned', async () => {
  messages = [{ id: 'm1', role: 'tool', content: LONG, tool_calls: null, tool_call_id: 't', tool_name: 'get_devices', created_at: '2026-12-20T00:00:00Z' }];
  const user = userEvent.setup();
  renderWithProviders(<AIAssistantPage />);
  await user.click(await screen.findByText('Offline APs'));
  expect(await screen.findByText(/xEND"/)).toBeInTheDocument();
});
