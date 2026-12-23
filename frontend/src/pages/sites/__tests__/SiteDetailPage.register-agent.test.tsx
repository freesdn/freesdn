// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Page review of 2026-12-21: the site's Agent tab created an entry and handed out an id and a key that no agent can
 * take, with a command whose options do not exist. It shows the command that registers the agent; the optional
 * WireGuard configuration stays, and a failure to make one is said.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { demoIds } from '@/demo/fixtures';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import SiteDetailPage from '../SiteDetailPage';

// A whole page with dialogs: a busy machine needs more than the usual 5 s.
vi.setConfig({ testTimeout: 20_000 });

const oldAdapter = api.defaults.adapter;
let writes: string[];
let wireguard: unknown;

beforeEach(() => {
  writes = [];
  wireguard = { agent_config: '[Interface]\nAddress = 10.100.0.5/32', server_peer_block: '[Peer]\nAllowedIPs = 10.100.0.5/32' };
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const make = (data: unknown, status = 200) => ({ config, data, status, statusText: '', headers: {} }) as AxiosResponse;
    if (/^\/agents\/site\//.test(String(config.url))) return make([]);
    if (config.method === 'get') return demoAxiosAdapter(config);
    if (/preflight/.test(String(config.url))) return demoAxiosAdapter(config);
    writes.push(String(config.url));
    if (wireguard === null) throw Object.assign(new Error('failed'), { isAxiosError: true, config, response: make({ detail: 'Bad server key' }, 422) });
    return make(wireguard);
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

const openDialog = async (user: ReturnType<typeof userEvent.setup>) => {
  renderWithProviders(<SiteDetailPage />, { initialPath: `/sites/${demoIds.branch}/agent`, routePath: '/sites/:siteId/:tab' });
  await user.click(await screen.findByRole('button', { name: 'Register agent' }));
  return screen.findByRole('dialog');
};

it('shows the command and creates no agent', async () => {
  const user = userEvent.setup();
  const dialog = await openDialog(user);
  expect(document.body.textContent).not.toMatch(/--agent-id|--agent-key/);
  await user.type(within(dialog).getByRole('textbox', { name: 'Agent name' }), 'dock-1');
  await user.click(within(dialog).getByRole('button', { name: 'Show the command' }));
  expect(await screen.findByText(/^sudo -u freesdn-agent env /)).toHaveTextContent(`--site-id ${demoIds.branch} --name 'dock-1'`);
  expect(writes).toEqual([]);
});

it('keeps the WireGuard configuration, and says when it could not be made', async () => {
  const user = userEvent.setup();
  const dialog = await openDialog(user);
  await user.click(within(dialog).getByRole('checkbox'));
  const submit = within(dialog).getByRole('button', { name: 'Show the command' });
  expect(submit).toBeDisabled();
  await user.type(within(dialog).getByRole('textbox', { name: 'Server public key' }), 'c2VydmVyLXB1YmxpYy1rZXk=');
  await user.type(within(dialog).getByRole('textbox', { name: 'Server endpoint' }), 'vpn.example.com:51820');
  await user.type(within(dialog).getByRole('textbox', { name: 'Agent VPN address' }), '10.100.0.5/32');
  wireguard = null;
  await user.click(submit);
  expect(await screen.findByText('Bad server key')).toBeInTheDocument();
  expect(screen.queryByText(/^sudo -u freesdn-agent env /)).toBeNull();
  wireguard = { agent_config: '[Interface]\nAddress = 10.100.0.5/32', server_peer_block: '[Peer]\nAllowedIPs = 10.100.0.5/32' };
  await user.click(submit);
  expect(await screen.findByText(/^sudo -u freesdn-agent env /)).toBeInTheDocument();
  expect(screen.getByText(/\[Interface\]/)).toBeInTheDocument();
  await waitFor(() => expect(writes.every((u) => /provision-agent/.test(u))).toBe(true));
});
