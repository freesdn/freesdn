// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** What stops working at once is named in the question: the dialog covers the list, and every row button looked alike. */
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { APIKeysTab } from '../APIKeysTab';
import { OAuth2AppsTab } from '../OAuth2AppsTab';
import { api } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

const key = (id: string, name: string) => ({
  id, name, key_prefix: 'fsdn_ab', scopes: [], is_active: true, expires_at: null, last_used_at: null, created_at: '2026-12-01T00:00:00Z',
});
const app = (id: string, name: string) => ({
  id, name, client_id: id, client_secret_prefix: 'ab', redirect_uris: ['https://app.example.com/cb'], scopes: [], is_active: true, created_at: '2026-12-01T00:00:00Z',
});

beforeEach(() => {
  vi.spyOn(api, 'get').mockImplementation(async (url: string) => ({
    data: url.includes('oauth2') ? [app('a1', 'Dashboard'), app('a2', 'Ticket desk')] : [key('k1', 'Backup script'), key('k2', 'Monitoring bot')],
  }) as never);
});
afterEach(() => vi.restoreAllMocks());

it('names the API key that is revoked', async () => {
  renderWithProviders(<APIKeysTab />);
  await screen.findByText('Monitoring bot');
  await userEvent.click(screen.getAllByRole('button', { name: /^Delete/ })[1]);
  expect(await screen.findByRole('dialog')).toHaveTextContent('Monitoring bot');
});

it.each([['deleted', /^Delete/], ['given a new secret', /^Rotate/]])('names the app that is %s', async (_what, button) => {
  renderWithProviders(<OAuth2AppsTab />);
  await screen.findByText('Ticket desk');
  await userEvent.click(screen.getAllByRole('button', { name: button })[1]);
  expect(await screen.findByRole('dialog')).toHaveTextContent('Ticket desk');
});
