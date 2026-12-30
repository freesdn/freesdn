// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** A screen reader heard "Delete, Delete, Delete": each row's buttons name the key, app or provider they act on. */
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import { APIKeysTab } from '../APIKeysTab';
import { OAuth2AppsTab } from '../OAuth2AppsTab';
import SSOSettingsPage from '../SSOSettingsPage';
import AISettingsPage from '../AISettingsPage';
import { api } from '@/lib/api';
import { ssoApi } from '@/lib/ssoApi';
import { renderWithProviders } from '@/test-utils';

vi.setConfig({ testTimeout: 20_000 });

const key = (id: string, name: string, scopes: string[]) => ({
  id, name, key_prefix: 'fsdn_ab', scopes, is_active: true, expires_at: null, last_used: null, created_at: '2026-12-01T00:00:00Z',
});
const app = { id: 'a1', name: 'Ticket desk', client_id: 'a1', client_secret_prefix: 'ab', redirect_uris: ['https://app.example.com/cb'], scopes: [], is_active: true, created_at: '2026-12-01T00:00:00Z' };
const ai = (provider: string) => ({ provider, is_enabled: false, default_model: null, base_url: null, api_key_set: false, settings: {}, llm_org_policy: 'disabled', monthly_token_budget: 0, tokens_used_this_month: 0 });

beforeEach(() => {
  vi.spyOn(api, 'get').mockImplementation(async (url: string) => ({
    data: url.includes('oauth2') ? [app]
      : url.includes('api-keys') ? [key('k1', 'Backup script', []), key('k2', 'Camera kiosk', ['cameras.view'])]
        : url === '/ai/providers' ? [ai('openai'), ai('anthropic')]
          : {},
  }) as never);
});
afterEach(() => vi.restoreAllMocks());

it('API keys: Delete names the key, and a key without scopes says how much it may do', async () => {
  renderWithProviders(<APIKeysTab />);
  expect(await screen.findByRole('button', { name: 'Delete Backup script' })).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Delete Camera kiosk' })).toBeInTheDocument();
  expect(screen.getByText('1 scope')).toBeInTheDocument();
  expect(screen.getAllByText('All your permissions')).toHaveLength(1);
});

it('OAuth2 apps: Rotate and Delete name the app', async () => {
  renderWithProviders(<OAuth2AppsTab />);
  expect(await screen.findByRole('button', { name: 'Rotate the secret of Ticket desk' })).toHaveTextContent('Rotate');
  expect(screen.getByRole('button', { name: 'Delete Ticket desk' })).toBeInTheDocument();
});

it('SSO: test, edit and delete name the provider', async () => {
  vi.spyOn(ssoApi, 'listProviders').mockResolvedValue({ data: [{ id: 'p1', name: 'Branch directory', slug: 'b', protocol: 'ldap', status: 'active' }] } as never);
  renderWithProviders(<SSOSettingsPage embedded />);
  expect(await screen.findByRole('button', { name: 'Test the connection to Branch directory' })).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Edit Branch directory' })).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Delete Branch directory' })).toBeInTheDocument();
});

it('AI providers: the fields and buttons of a provider are a group with its name', async () => {
  renderWithProviders(<AISettingsPage embedded />);
  const group = await screen.findByRole('group', { name: 'Anthropic' });
  expect(group).toHaveTextContent('Test connection');
  expect(screen.getByRole('group', { name: 'OpenAI' })).not.toContainElement(group);
});
