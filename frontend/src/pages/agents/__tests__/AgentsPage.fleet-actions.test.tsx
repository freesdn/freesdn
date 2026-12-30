// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Page review of 2026-12-21. Bulk "Disable" cut agents off without a question, called a failure done, and nothing on
 * the page showed or undid it. Failed counts read 0. "Register agent" created an entry and handed out settings no
 * agent reads: the agent registers itself, with the command shown now.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { formatDateTime } from '@/lib/formatLocale';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import AgentsPage from '../AgentsPage';

// Whole pages: a test takes longer than 5 s on a busy machine.
vi.setConfig({ testTimeout: 20_000 });

const oldAdapter = api.defaults.adapter;
let writes: Array<{ url: string; method: string; body: unknown }>;
let answers: Array<[RegExp, unknown]>;
const agent = (id: string, name: string, is_enabled = true) => ({ id, name, agent_type: 'site', status: 'online', is_approved: true, is_enabled });
const site = { id: '5b0b0c1e-0000-4000-8000-000000000001', name: 'Harbour depot' };

beforeEach(() => {
  writes = [];
  useSiteStore.setState({ selectedSiteId: null });
  answers = [
    [/^\/agents\/?$/, { items: [agent('a-1', 'branch-east'), agent('a-2', 'branch-west'), agent('a-3', 'lab-old', false)], total: 3, page: 1, per_page: 200, pages: 1 }],
    [/^\/sites\/?$/, { items: [site], total: 1, page: 1, per_page: 100, pages: 1 }],
  ];
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const url = String(config.url);
    const method = String(config.method);
    const make = (data: unknown, status = 200) => ({ config, data, status, statusText: '', headers: {} }) as AxiosResponse;
    const hit = answers.find(([re]) => re.test(method === 'get' ? url : `${method} ${url}`));
    if (method !== 'get') writes.push({ url, method, body: config.data ? JSON.parse(String(config.data)) : undefined });
    if (typeof hit?.[1] === 'number') throw Object.assign(new Error('failed'), { isAxiosError: true, config, response: make({ detail: 'x' }, hit[1]) });
    if (hit) return make(hit[1]);
    return method === 'get' ? demoAxiosAdapter(config) : make({});
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

const select = async (user: ReturnType<typeof userEvent.setup>, ...rows: number[]) => {
  await screen.findByText('branch-east');
  for (const row of rows) await user.click(screen.getAllByRole('checkbox')[row]);
};

it('the last run says how long ago in the card and the whole date below: the time was cut off', async () => {
  const at = new Date(Date.now() - 3 * 3_600_000);
  answers.unshift([/^\/agents\/fleet\/overview$/, { agents_total: 3, agents_online: 3, agents_offline: 0, schedules_total: 2, schedules_enabled: 1, runs_24h: 5, runs_24h_failed: 0, discovered_hosts_total: 12, discovered_hosts_unadopted: 3, last_run_at: at.toISOString() }]);
  renderWithProviders(<AgentsPage />);
  const card = within((await screen.findByText('Last run')).parentElement as HTMLElement);
  expect(await card.findByText('3h ago')).toBeInTheDocument();
  expect(card.getByText(formatDateTime(at))).toBeInTheDocument();
});

it('marks an agent that said something is wrong with it, although it is online (E1264)', async () => {
  answers.unshift([/^\/agents\/?$/, { items: [{ ...agent('a-1', 'branch-east'), needs_attention: true }, { ...agent('a-2', 'branch-west'), needs_attention: false }, agent('a-3', 'old-server')], total: 3, page: 1, per_page: 200, pages: 1 }]);
  renderWithProviders(<AgentsPage />);
  const rowOf = async (name: string) => within((await screen.findByText(name)).closest('tr') as HTMLElement);
  expect((await rowOf('branch-east')).getByText('Needs attention')).toBeInTheDocument();
  expect((await rowOf('branch-east')).getByText('Online')).toBeInTheDocument();
  expect((await rowOf('branch-east')).getByTitle(/clock is off or a listener is not running/)).toBeInTheDocument();
  expect((await rowOf('branch-west')).queryByText('Needs attention')).toBeNull();
  expect((await rowOf('old-server')).queryByText('Needs attention')).toBeNull();
});

it('a filter that no agent matches does not say that there are no agents, and can be cleared', async () => {
  const all = api.defaults.adapter as (config: InternalAxiosRequestConfig) => Promise<AxiosResponse>;
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => (
    config.params?.status === 'offline'
      ? { config, data: { items: [], total: 0, page: 1, per_page: 200, pages: 0 }, status: 200, statusText: '', headers: {} } as unknown as AxiosResponse
      : all(config)
  );
  const user = userEvent.setup();
  renderWithProviders(<AgentsPage />);
  await screen.findByText('branch-east');
  await user.click(screen.getByRole('combobox', { name: 'Status' }));
  await user.click(await screen.findByRole('option', { name: 'Offline' }));
  expect(await screen.findByText('No results found')).toBeInTheDocument();
  expect(screen.queryByText(/will appear here once added/)).not.toBeInTheDocument();
  await user.click(screen.getAllByRole('button', { name: 'Clear filters' }).pop()!);
  expect(await screen.findByText('branch-east')).toBeInTheDocument();
});

it('asks before it disables agents, naming them; Cancel sends nothing', async () => {
  const user = userEvent.setup();
  renderWithProviders(<AgentsPage />);
  await select(user, 1, 2);
  await user.click(screen.getByRole('button', { name: 'Disable' }));
  let dialog = await screen.findByRole('alertdialog');
  expect(within(dialog).getByText('branch-east')).toBeInTheDocument();
  expect(within(dialog).getByText(/disconnected and cannot reconnect/)).toBeInTheDocument();
  await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
  await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
  expect(writes).toEqual([]);
  await user.click(screen.getByRole('button', { name: 'Disable' }));
  dialog = await screen.findByRole('alertdialog');
  await user.click(within(dialog).getByRole('button', { name: 'Disable agents' }));
  await waitFor(() => expect(writes).toHaveLength(2));
  expect(writes.map((w) => w.body)).toEqual([{ is_enabled: false }, { is_enabled: false }]);
});

it('says when agents could not be disabled', async () => {
  answers.unshift([/^(put|patch) \/agents\/a-2$/, 503]);
  const user = userEvent.setup();
  renderWithProviders(<AgentsPage />);
  await select(user, 1, 2);
  await user.click(screen.getByRole('button', { name: 'Disable' }));
  await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Disable agents' }));
  expect(await screen.findByText('Not every agent was disabled')).toBeInTheDocument();
  expect(screen.getByText('1 disabled, 1 failed')).toBeInTheDocument();
});

it('marks a disabled agent, and enables it again from its menu', async () => {
  const user = userEvent.setup();
  renderWithProviders(<AgentsPage />);
  const row = (await screen.findByText('lab-old')).closest('tr') as HTMLElement;
  expect(within(row).getByText('Disabled')).toBeInTheDocument();
  await user.click(within(row).getByRole('button', { name: 'Actions for lab-old' }));
  await user.click(await screen.findByRole('menuitem', { name: 'Enable agent' }));
  await waitFor(() => expect(writes).toHaveLength(1));
  expect(writes[0]).toMatchObject({ url: '/agents/a-3', body: { is_enabled: true } });
});

it('failed counts say so instead of 0, "All succeeded" and "No runs yet"', async () => {
  answers.unshift([/^\/agents\/(stats|fleet\/overview)$/, 503]);
  renderWithProviders(<AgentsPage />);
  await screen.findByText('branch-east');
  await waitFor(() => expect(screen.getAllByText('Could not be read')).toHaveLength(8));
  expect(screen.queryByText('All succeeded')).toBeNull();
  expect(screen.queryByText('No runs yet')).toBeNull();
});

it('Register agent shows the command that registers it, and creates nothing itself', async () => {
  const user = userEvent.setup();
  renderWithProviders(<AgentsPage />);
  await screen.findByText('branch-east');
  await user.click(screen.getByRole('button', { name: 'Register agent' }));
  const form = await screen.findByRole('dialog');
  await user.click(within(form).getByRole('combobox', { name: 'Site' }));
  await user.click(await screen.findByRole('option', { name: 'Harbour depot' }));
  await user.type(within(form).getByRole('textbox', { name: 'Agent name' }), "Harbour's agent");
  await user.click(within(form).getByRole('button', { name: 'Show the command' }));

  const linux = await screen.findByText(/^sudo -u freesdn-agent env XDG_CONFIG_HOME=\/opt\/freesdn-agent\/config \/opt\/freesdn-agent\/bin\/freesdn-agent register /);
  expect(linux).toHaveTextContent(`--server ${window.location.origin} --site-id ${site.id} --name 'Harbour'\\''s agent'`);
  expect(screen.getByText(/^\.\/macos-freesdn-agent register /)).toHaveTextContent(`--site-id ${site.id}`);
  expect(screen.getByText(/^\.\\win64-freesdn-agent\.exe register /)).toHaveTextContent(`--site-id ${site.id} --name "Harbour's agent"`);
  expect(document.body.textContent).not.toContain('FREESDN_AGENT_KEY');
  expect(writes).toEqual([]);
});
