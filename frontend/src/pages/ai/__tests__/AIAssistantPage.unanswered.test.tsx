// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The server stores a question before it asks the provider. One that failed is taken back, with its conversation if
 * it was the first; one whose tools already ran stays, without an answer. The page read neither again: a conversation
 * that was gone stayed in the list and answered 404, one that was kept was not listed, and it read "Using tools…"
 * for good.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { act, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { fillIn, renderWithProviders } from '@/test-utils';
import AIAssistantPage from '../AIAssistantPage';

const QUESTION = 'Why is AP 3 down?';
const NO_ANSWER = /There is no answer to the last question/;
const row = (id: string, role: string, extra: object = {}) => ({
  id, role, content: null, tool_calls: null, tool_call_id: null, tool_name: null, created_at: '2026-12-26T08:00:00Z', ...extra,
});
const ASKED = row('m1', 'user', { content: QUESTION });
const TOOLS_RAN = [
  ASKED,
  row('m2', 'assistant', { content: '', tool_calls: [{ id: 't1', type: 'function', function: { name: 'get_alerts', arguments: '{}' } }] }),
  row('m3', 'tool', { content: 'AP 3 lost power', tool_call_id: 't1', tool_name: 'get_alerts' }),
];

const oldAdapter = api.defaults.adapter;
const oldUser = useAuthStore.getState().user;
/** What the server has stored: the messages of each conversation, by id. */
let stored: Record<string, object[]>;
let chat: () => Promise<void>;

const refusal = (config: InternalAxiosRequestConfig, status: number, detail: string) =>
  Object.assign(new Error('x'), { config, response: { status, data: { detail } } });

beforeEach(() => {
  useAuthStore.setState({
    user: { id: 'u1', role: 'operator', is_superuser: false, is_org_admin: false, permissions: ['ai.chat'] } as never,
  });
  stored = {};
  chat = async () => undefined;
  api.defaults.adapter = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
    const reply = (data: unknown) => ({ config, data, status: 200, statusText: 'OK', headers: {} });
    const summary = (id: string) => ({
      id, title: `Kept ${id}`, provider: 'ollama', model: 'm', total_tokens: 0, message_count: 0, created_at: '2026-12-26T08:00:00Z',
    });
    const path = config.url ?? '';
    if (path === '/ai/chat') {
      await chat();
      throw refusal(config, 503, 'AI provider error');
    }
    if (path === '/ai/conversations') return reply(Object.keys(stored).map(summary));
    const id = path.split('/').pop() ?? '';
    if (!stored[id]) throw refusal(config, 404, 'Conversation not found');
    return reply({ ...summary(id), messages: stored[id] });
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useAuthStore.setState({ user: oldUser });
});

const question = () => screen.getByRole('textbox', { name: 'Ask about your network…' });
const ask = async (user: ReturnType<typeof userEvent.setup>) => {
  await fillIn(user, question(), QUESTION);
  await user.click(screen.getByRole('button', { name: 'Send' }));
};

/** The first question is on its way, its conversation is stored and listed, and it fails when `fail` is called. */
async function firstQuestionUnderWay(user: ReturnType<typeof userEvent.setup>) {
  let fail = () => {};
  chat = () => new Promise((resolve) => { fail = resolve; });
  const { queryClient } = renderWithProviders(<AIAssistantPage />);
  await screen.findByText('No conversations yet');
  await ask(user);
  stored = { c9: [ASKED] };
  await act(() => queryClient.invalidateQueries({ queryKey: ['ai-conversations'] }));
  await screen.findByText('Kept c9');
  return () => fail();
}

it('a failed first question leaves no entry in the list and is given back', async () => {
  const user = userEvent.setup();
  const fail = await firstQuestionUnderWay(user);
  stored = {};
  fail();
  expect(await screen.findByText('AI provider error')).toBeInTheDocument();
  await waitFor(() => expect(screen.queryByText('Kept c9')).toBeNull());
  expect(question()).toHaveValue(QUESTION);
});

it('leaves the conversation of a failed first question when it was opened meanwhile', async () => {
  const user = userEvent.setup();
  const fail = await firstQuestionUnderWay(user);
  await user.click(screen.getByText('Kept c9'));
  // Opened while the answer is on its way: the page cannot know which of the two it is.
  expect(await screen.findByText(NO_ANSWER)).toBeInTheDocument();
  stored = {};
  fail();
  await waitFor(() => expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('AI Assistant'));
  await waitFor(() => expect(screen.queryByText('Kept c9')).toBeNull());
  expect(screen.queryByText('Failed to load conversation')).toBeNull();
  expect(question()).toHaveValue(QUESTION);
});

it('an entry that is gone on the server is not kept open with a retry that cannot work', async () => {
  stored = { c9: [ASKED] };
  const user = userEvent.setup();
  renderWithProviders(<AIAssistantPage />);
  await screen.findByText('Kept c9');
  stored = {};
  await user.click(screen.getByText('Kept c9'));
  expect(await screen.findByText('This conversation no longer exists.')).toBeInTheDocument();
  await waitFor(() => expect(screen.queryByText('Kept c9')).toBeNull());
  expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull();
});

it('lists a failed first question whose tools ran, and says that it has no answer', async () => {
  const user = userEvent.setup();
  renderWithProviders(<AIAssistantPage />);
  await screen.findByText('No conversations yet');
  chat = async () => { stored = { c9: TOOLS_RAN }; };
  await ask(user);
  expect(await screen.findByText('AI provider error')).toBeInTheDocument();
  expect(question()).toHaveValue(QUESTION);

  await user.click(await screen.findByText('Kept c9'));
  expect(await screen.findByText('AP 3 lost power')).toBeInTheDocument();
  expect(screen.getByText(NO_ANSWER)).toBeInTheDocument();
  expect(screen.queryByText('Using tools…')).toBeNull();
});

it('shows what the tools did when a later question fails', async () => {
  const answered = [row('a1', 'user', { content: 'Hi' }), row('a2', 'assistant', { content: 'Hello' })];
  stored = { c1: answered };
  const user = userEvent.setup();
  renderWithProviders(<AIAssistantPage />);
  await user.click(await screen.findByText('Kept c1'));
  expect(await screen.findByText('Hello')).toBeInTheDocument();
  expect(screen.queryByText(NO_ANSWER)).toBeNull();

  chat = async () => { stored = { c1: [...answered, ...TOOLS_RAN] }; };
  await ask(user);
  expect(await screen.findByText('AI provider error')).toBeInTheDocument();
  expect(await screen.findByText('AP 3 lost power')).toBeInTheDocument();
});
