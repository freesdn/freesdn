// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** AI providers: the server's reason for a refusal is shown, unsaved text survives the Enabled switch. */
import { beforeEach, describe, expect, it, vi, type Mock } from 'vitest';
import { act, screen, waitFor, within } from '@testing-library/react';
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
const mock = api as unknown as Record<'get' | 'put' | 'post', Mock>;

let ollama: Record<string, unknown>;
let usage: Record<string, unknown>;
beforeEach(() => {
  usage = {};
  ollama = { provider: 'ollama', is_enabled: false, default_model: null, base_url: null, api_key_set: false, settings: {} };
  mock.get.mockReset().mockImplementation(async (url: string) => {
    if (url === '/ai/providers') return { data: [{ ...ollama }] };
    if (url.endsWith('/models')) return { data: { provider: 'ollama', models: ['llama3.2', 'mistral'], source: 'live' } };
    if (url.startsWith('/ai/governance/logs')) return { data: { logs: [], total: 0 } };
    return { data: { llm_org_policy: 'local_only', monthly_token_budget: 100000, tokens_used_this_month: 0, percentage_used: 0, budget_remaining: 100000, ...usage } };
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

  it("shows the server's reason for a failed test, and drops a result once something else is saved", async () => {
    const user = userEvent.setup();
    ollama.base_url = 'http://ollama.example.test:11434';
    mock.post.mockReset().mockRejectedValueOnce({ isAxiosError: true, response: { status: 403, data: { detail: 'AI is switched off for this organization' } } });
    renderWithProviders(<AISettingsPage embedded />);
    const test = await screen.findByRole('button', { name: 'Test connection' });
    await user.click(test);
    expect(await screen.findByText('AI is switched off for this organization')).toBeInTheDocument();

    mock.post.mockResolvedValueOnce({ data: { success: true } });
    await user.click(test);
    expect(await screen.findByText(/connection successful/i)).toBeInTheDocument();
    await fillIn(user, screen.getByLabelText('Base URL'), '9');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(screen.queryByText(/connection successful/i)).not.toBeInTheDocument());

    // An answer about the address that was saved before.
    let answer = (_: unknown) => {};
    mock.post.mockReturnValueOnce(new Promise((resolve) => { answer = resolve; }));
    await user.click(test);
    await fillIn(user, screen.getByLabelText('Base URL'), '8');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(mock.put).toHaveBeenCalledTimes(2));
    await act(async () => answer({ data: { success: true } }));
    expect(screen.queryByText(/connection successful/i)).not.toBeInTheDocument();
  });
});

describe('AI budget', () => {
  it('says that a budget of 0 allows no call', async () => {
    usage = { monthly_token_budget: 0, budget_remaining: 0 };
    renderWithProviders(<AISettingsPage embedded />);
    expect(await screen.findByText('The budget is 0, so no AI call is made.')).toBeInTheDocument();
    expect(screen.queryByText(/0% used/)).not.toBeInTheDocument();
  });

  it('makes no 100,000 of a cleared budget', async () => {
    usage = { monthly_token_budget: 5000 };
    const user = userEvent.setup();
    renderWithProviders(<AISettingsPage embedded />);
    const field = await screen.findByRole('spinbutton', { name: 'Monthly token budget' });
    await waitFor(() => expect(field).toHaveValue(5000));
    await user.clear(field);
    await user.click(screen.getByRole('button', { name: 'Update' }));
    expect(field).toHaveValue(5000);
    expect(mock.put).not.toHaveBeenCalled();
  });

  it('saves a budget of 0 as 0', async () => {
    const user = userEvent.setup();
    renderWithProviders(<AISettingsPage embedded />);
    const field = await screen.findByRole('spinbutton', { name: 'Monthly token budget' });
    await waitFor(() => expect(field).toHaveValue(100000));
    await user.clear(field);
    await user.type(field, '0');
    await user.click(screen.getByRole('button', { name: 'Update' }));
    await waitFor(() => expect(mock.put).toHaveBeenCalledWith('/ai/providers/ollama', { monthly_token_budget: 0 }));
  });

  it("gives the server's reason when the module is off, and names no permission", async () => {
    const off = "The 'ai' module is disabled for this organization. An administrator can re-enable it in Settings > Modules.";
    mock.get.mockRejectedValue({ isAxiosError: true, response: { status: 403, data: { error: { code: 403, type: 'module_disabled', message: off } } } });
    renderWithProviders(<AISettingsPage embedded />);
    expect(await screen.findByText(new RegExp("The 'ai' module is disabled"), undefined, { timeout: 5000 })).toBeInTheDocument();
    expect(screen.getAllByRole('alert').filter((one) => /module is disabled/.test(one.textContent ?? ''))).toHaveLength(1);
    expect(screen.queryByText('ai.admin')).toBeNull();
  });
});

describe('AI call log', () => {
  it('names the outcome of a call, and shows why one failed', async () => {
    const call = { provider: 'ollama', model: 'mistral', operation: 'chat', input_fields_sent: [], prompt_tokens: 1, completion_tokens: 2, latency_ms: 5, rule_id: null, created_at: '2026-12-01T00:00:00Z' };
    const read = mock.get.getMockImplementation()!;
    mock.get.mockImplementation(async (url: string) => url.startsWith('/ai/governance/logs')
      ? { data: { total: 2, logs: [{ ...call, id: 'a', success: true, error: null }, { ...call, id: 'b', success: false, error: 'Connection refused by 192.0.2.10' }] } }
      : read(url));
    renderWithProviders(<AISettingsPage embedded />);
    expect(await screen.findByText('Succeeded')).toBeInTheDocument();
    expect(screen.getByText('Failed')).toBeInTheDocument();
    expect(screen.getByText('Connection refused by 192.0.2.10')).toBeInTheDocument();
  });
});
