// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A bad e-mail or address in the administration dialogs was answered by the browser's own bubble, in the browser's
 * language and not in the page's; the page's message under the field never showed.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import type { ReactElement } from 'react';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { fillIn, renderWithProviders } from '@/test-utils';
import AutomationPage from '@/pages/automation/AutomationPage';
import OrganizationsPage from '@/pages/organizations/OrganizationsPage';
import RolesPage from '@/pages/roles/RolesPage';
import UsersPage from '@/pages/users/UsersPage';
import WebhooksPage from '@/pages/webhooks/WebhooksPage';

const oldAdapter = api.defaults.adapter;
const oldUser = useAuthStore.getState().user;
let writes: string[];

beforeEach(() => {
  writes = [];
  useAuthStore.setState({ user: { id: 'u1', role: 'super_admin', is_superuser: true, is_org_admin: true } as never });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
    if (config.method !== 'get') writes.push(`${config.method} ${config.url}`);
    return { config, data: { items: [], total: 0 }, status: 200, statusText: 'OK', headers: {} };
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useAuthStore.setState({ user: oldUser });
});

async function openDialog(page: ReactElement, button: string) {
  const user = userEvent.setup();
  renderWithProviders(page);
  await user.click((await screen.findAllByRole('button', { name: button }))[0]);
  return { user, dialog: await screen.findByRole('dialog') };
}

it.each<[string, ReactElement, string, RegExp, string, RegExp, string]>([
  ['users', <UsersPage />, 'Add user', /^Email/, 'ana@', /^Create user$/, 'Valid email required'],
  ['organizations', <OrganizationsPage />, 'Add organization', /email/i, 'ana@', /^(Add|Create) organization$/, 'Valid email required'],
  ['webhooks', <WebhooksPage />, 'Add webhook', /^URL/, 'not an address', /^Create webhook$/, 'Must be a valid URL'],
])('%s: the message under the field is the page\'s own', async (_page, page, button, field, value, submit, message) => {
  const { user, dialog } = await openDialog(page, button);
  await fillIn(user, within(dialog).getByRole('textbox', { name: field }), value);
  await user.click(within(dialog).getByRole('button', { name: submit }));
  expect(await within(dialog).findByText(message)).toBeInTheDocument();
  expect(writes).toEqual([]);
});

it('roles: a missing name is said under the field', async () => {
  const { user, dialog } = await openDialog(<RolesPage />, 'Create role');
  await user.click(within(dialog).getByRole('button', { name: 'Create role' }));
  expect(await within(dialog).findByText('Name is required')).toBeInTheDocument();
  expect(writes).toEqual([]);
});

it('automation: a priority out of range is said under the field', async () => {
  const { user, dialog } = await openDialog(<AutomationPage />, 'Create rule');
  const priority = within(dialog).getByRole('spinbutton', { name: 'Priority' });
  await fillIn(user, priority, '2000');
  await user.click(within(dialog).getByRole('button', { name: 'Create rule' }));
  expect(await within(dialog).findByText('Must be 1000 or less')).toBeInTheDocument();
  expect(writes).toEqual([]);
});
