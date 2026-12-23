// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** AI providers: the server's reason for a refusal is shown, unsaved text survives the Enabled switch. */
import { beforeEach, describe, expect, it, vi, type Mock } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import AISettingsPage from '@/pages/settings/AISettingsPage';
import { api } from '@/lib/api';
import { fillIn, renderWithProviders } from '@/test-utils';

// Whole pages: the first render takes longer than 5 s on a busy machine.
vi.setConfig({ testTimeout: 20_000 });

vi.mock('@/lib/api', async (original) => ({
  ...(await original<typeof import('@/lib/api')>()),
  api: { get: vi.fn(), put: vi.fn(), post: vi.fn() },
}));
const mock = api as unknown as Record<'get' | 'put', Mock>;

let ollama: Record<string, unknown>;
beforeEach(() => {
  ollama = { provider: 'ollama', is_enabled: false, default_model: null, base_url: null, api_key_set: false, settings: {} };
  mock.get.mockReset().mockImplementation(async (url: string) => {
    if (url === '/ai/providers') return { data: [{ ...ollama }] };
    if (url.endsWith('/models')) return { data: { provider: 'ollama', models: ['llama3.2', 'mistral'], source: 'live' } };
    if (url.startsWith('/ai/governance/logs')) return { data: { logs: [], total: 0 } };
    return { data: { llm_org_policy: 'local_only', monthly_token_budget: 100000, tokens_used_this_month: 0, percentage_used: 0, budget_remaining: 100000 } };
  });
  mock.put.mockReset().mockImplementation(async (_url: string, body: object) => { Object.assign(ollama, body); return { data: {} }; });
});

describe('AI providers', () => {
  it("shows the server's reason when an address is refused", async () => {
    const reason = "base_url 'ollama.example.test' resolves to a private/loopback address. Set AI_OLLAMA_ALLOW_PRIVATE_HOSTS=true to use a local/LAN Ollama endpoint.";
    mock.put.mockRejectedValue({ isAxiosError: true, response: { status: 400, data: { detail: reason } } });
    const user = userEvent.setup();
    renderWithProviders(<AISettingsPage embedded />);
    await fillIn(user, await screen.findByLabelText('Base URL'), 'http://ollama.example.test:11434');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText(reason)).toBeInTheDocument();
  });

  it('fills in no address nobody typed, and names the server settings that must be on', async () => {
    renderWithProviders(<AISettingsPage embedded />);
    expect(await screen.findByLabelText('Base URL')).toHaveValue('');
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
    expect(screen.getByText(/AI_OLLAMA_ALLOW_PRIVATE_HOSTS/)).toBeInTheDocument();
    expect(screen.getByText(/LLM_GLOBALLY_ENABLED/)).toBeInTheDocument();
  });

  it('keeps an unsaved address when the provider is switched on', async () => {
    const user = userEvent.setup();
    renderWithProviders(<AISettingsPage embedded />);
    const address = await screen.findByLabelText('Base URL');
    await user.clear(address);
    await fillIn(user, address, 'http://ollama.example.test:11434');
    // A stored change of the switch comes back with the next read of the list.
    ollama.default_model = 'mistral';
    await user.click(screen.getByRole('switch'));
    await waitFor(() => expect(within(screen.getByRole('combobox', { name: 'Default model' })).getByText('mistral')).toBeInTheDocument());
    expect(address).toHaveValue('http://ollama.example.test:11434');
  });

  it('does not say an API key listed the models of a server that has none', async () => {
    renderWithProviders(<AISettingsPage embedded />);
    expect(await screen.findByText(/2 models/)).not.toHaveTextContent(/api key/i);
  });
});
