// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Until 2026-12-08 the VoIP page's phone counts, extension and ring group counts, the Voicemail page's message
 * counts, the discovery scan counts, and the phone list, PBX list and extensions pages' cards read 0 when their reads
 * failed (or, on the VoIP page, while they loaded):
 * "Total phones 0" about a fleet that could not be read. They read "-" now.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { AxiosError } from 'axios';
import { cleanup, screen } from '@testing-library/react';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import VoicemailPage from '../VoicemailPage';
import PhonesListPage from '../PhonesListPage';
import PBXPage from '../PBXPage';
import ExtensionsPage from '../ExtensionsPage';

const oldAdapter = api.defaults.adapter;
const FAILING = ['/voip/phones', '/voip/phones/stats', '/voip/extensions', '/voip/ring-groups', '/voip/pbx'];

beforeEach(() => {
  useAuthStore.setState({
    user: { id: 'u1', username: 'u', email: 'u@example.invalid', organization_id: 'o1', role: 'admin', is_active: true, permissions: ['*'], roles: ['admin'] } as unknown as User,
    isAuthenticated: true,
  });
  api.defaults.adapter = async (config) => {
    const url = String(config.url).replace(/\/$/, '');
    const reply = (status: number, data: unknown) => ({ config, data, status, statusText: String(status), headers: {} } as AxiosResponse);
    if (FAILING.includes(url)) throw new AxiosError('fail', 'ERR_BAD_RESPONSE', config, null, reply(502, { error: { code: 502, message: 'down' } }));
    return reply(200, { items: [], total: 0 });
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

/** The text of every stat card titled `title` (a page can show the same card twice), joined. */
const cardValue = async (title: string) => {
  const labels = await screen.findAllByText(title);
  return labels.map((l) => (l.closest('[class*="rounded"]') as HTMLElement).textContent ?? '').join(' | ');
};

it('the Voicemail page does not count messages it could not read', async () => {
  renderWithProviders(<VoicemailPage />, { initialPath: '/voip/voicemail' });
  await screen.findByRole('button', { name: /Try again|Retry/ });
  const text = await cardValue('New messages');
  expect(text).toContain('-');
  expect(text).not.toMatch(/\b0\b/);
});

it.each([
  ['the phone list', () => <PhonesListPage />, '/voip/phones', ['Total phones']],
  ['the PBX list', () => <PBXPage />, '/voip/pbx', ['Total PBX', 'Total extensions']],
  ['the extensions page', () => <ExtensionsPage />, '/voip/extensions', ['Ring groups']],
] as const)('%s does not count what it could not read', async (_name, page, path, titles) => {
  renderWithProviders(page(), { initialPath: path });
  await screen.findAllByText(/could not|couldn't|failed/i);
  for (const title of titles) {
    const text = await cardValue(title);
    expect(text, title).toContain('-');
    expect(text, title).not.toMatch(/\b0\b/);
  }
});

// Walk of 2026-12-29: "0 extensions, 0 ring groups" stood in the title line, and 0 on both tabs, until the lists came.
it('the extensions page does not count while its lists are still being read', async () => {
  const answering = api.defaults.adapter as (config: InternalAxiosRequestConfig) => Promise<AxiosResponse>;
  api.defaults.adapter = (config) => (/^\/voip\/(extensions|ring-groups)/.test(String(config.url)) ? new Promise<AxiosResponse>(() => {}) : answering(config));
  renderWithProviders(<ExtensionsPage />, { initialPath: '/voip/extensions' });
  expect(await screen.findByText('-, -')).toBeInTheDocument();
  for (const tab of screen.getAllByRole('tab')) expect(tab.textContent).not.toMatch(/\d/);
});

it('the line under the Voicemail title does not count them either', async () => {
  renderWithProviders(<VoicemailPage />, { initialPath: '/voip/voicemail' });
  await screen.findByRole('button', { name: /Try again|Retry/ });
  expect(screen.getByText('The mailboxes of your PBXs')).toBeInTheDocument();
  expect(screen.queryByText(/\b0 (mailbox|new)/)).not.toBeInTheDocument();
});
