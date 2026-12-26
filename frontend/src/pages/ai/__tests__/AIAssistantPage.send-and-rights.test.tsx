// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A question that failed was gone, its error showed in every other conversation, someone without the right to ask
 * could type and send first, and a new conversation always went to OpenAI, set up or not.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { fillIn, renderWithProviders } from '@/test-utils';
import AIAssistantPage from '../AIAssistantPage';

const conv = (id: string, title: string, provider = 'ollama') => ({
  id, title, provider, model: 'm', total_tokens: 10, message_count: 1, created_at: '2026-12-20T00:00:00Z',
});
const CONVERSATIONS = [conv('c1', 'Offline APs'), conv('c2', 'VLAN plan')];
const provider = (id: string, is_enabled: boolean) => ({ provider: id, is_enabled });

const oldAdapter = api.defaults.adapter;
const oldUser = useAuthStore.getState().user;
let providers: object[];
let reads: string[];
let sent: Record<string, unknown>[];
let failWith: { status: number; detail: string } | null;

const signIn = (role: 'org_admin' | 'operator' | 'viewer') =>
  useAuthStore.setState({
    user: { id: 'u1', role, is_superuser: false, is_org_admin: role === 'org_admin', permissions: role === 'viewer' ? [] : ['ai.chat'] } as never,
  });

beforeEach(() => {
  signIn('org_admin');
  providers = [provider('openai', false), provider('anthropic', true)];
  reads = [];
  sent = [];
  failWith = null;
  api.defaults.adapter = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
    const path = config.url ?? '';
    const reply = (data: unknown) => ({ config, data, status: 200, statusText: 'OK', headers: {} });
    if (path === '/ai/chat') {
      sent.push(JSON.parse(String(config.data)));
      if (failWith) {
        throw Object.assign(new Error('x'), { config, response: { status: failWith.status, data: { detail: failWith.detail } } });
      }
      return reply({ conversation_id: 'c1', message: 'ok', tool_calls_executed: [], provider: 'ollama', model: 'm' });
    }
    reads.push(path);
    if (path === '/ai/conversations') return reply(CONVERSATIONS);
    if (path === '/ai/providers') return reply(providers);
    return reply({ ...CONVERSATIONS.find((c) => path.endsWith(c.id)), messages: [] });
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useAuthStore.setState({ user: oldUser });
});

const question = () => screen.getByRole('textbox', { name: 'Ask about your network…' });

it('gives a failed question back and keeps its error in its own conversation', async () => {
  failWith = { status: 503, detail: 'AI provider error' };
  const user = userEvent.setup();
  renderWithProviders(<AIAssistantPage />);
  await user.click(await screen.findByText('Offline APs'));
  await screen.findByRole('heading', { name: 'Offline APs' });
  await fillIn(user, question(), 'Why is AP 3 down?');
  await user.click(screen.getByRole('button', { name: 'Send' }));
  expect(await screen.findByText('AI provider error')).toBeInTheDocument();
  expect(question()).toHaveValue('Why is AP 3 down?');

  await user.click(screen.getByText('VLAN plan'));
  await screen.findByRole('heading', { name: 'VLAN plan' });
  expect(screen.queryByText('AI provider error')).toBeNull();
});

it('someone without the right to ask is told before typing', async () => {
  signIn('viewer');
  renderWithProviders(<AIAssistantPage />);
  expect(await screen.findByText('Needs the ai.chat permission.')).toBeInTheDocument();
  expect(question()).toBeDisabled();
  expect(screen.getByRole('button', { name: 'Show active alerts' })).toBeDisabled();
  expect(reads).toEqual([]);
  expect(screen.queryByText('Could not be read')).toBeNull();
});

it('a new conversation starts with a provider that is set up', async () => {
  const user = userEvent.setup();
  renderWithProviders(<AIAssistantPage />);
  await waitFor(() => expect(screen.getByRole('combobox', { name: 'Provider' })).toHaveTextContent('Anthropic'));
  await fillIn(user, question(), 'Hi');
  await user.click(screen.getByRole('button', { name: 'Send' }));
  await waitFor(() => expect(sent[0]).toMatchObject({ provider: 'anthropic', conversation_id: null }));
});

it('says so when no provider is set up', async () => {
  providers = [provider('openai', false)];
  renderWithProviders(<AIAssistantPage />);
  expect(await screen.findByText(/No AI provider is enabled/)).toBeInTheDocument();
  expect(question()).toBeDisabled();
});

it('without the right to read the providers, it takes the one last used and explains a refusal', async () => {
  signIn('operator');
  failWith = { status: 400, detail: 'Invalid chat request' };
  const user = userEvent.setup();
  renderWithProviders(<AIAssistantPage />);
  await screen.findByText('Offline APs');
  expect(reads).not.toContain('/ai/providers');
  await waitFor(() => expect(screen.getByRole('combobox', { name: 'Provider' })).toHaveTextContent('Ollama'));
  await fillIn(user, question(), 'Hi');
  await user.click(screen.getByRole('button', { name: 'Send' }));
  expect(await screen.findByText(/This provider may not be set up/)).toBeInTheDocument();
});

it('the Enter that ends typing a Chinese word does not send the question', async () => {
  const user = userEvent.setup();
  renderWithProviders(<AIAssistantPage />);
  await screen.findByText('Offline APs');
  await fillIn(user, question(), 'AP 3');
  fireEvent.keyDown(question(), { key: 'Enter', isComposing: true });
  expect(question()).toHaveValue('AP 3');
  fireEvent.keyDown(question(), { key: 'Enter' });
  await waitFor(() => expect(sent).toHaveLength(1));
});
