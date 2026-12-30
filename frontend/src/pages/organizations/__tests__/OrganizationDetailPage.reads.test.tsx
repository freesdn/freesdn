// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A failed read of the sites said "This organization has no sites yet.", one failed refresh of the page threw away the
 * settings being typed, and switching an organization off signed its members out without asking.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { fillIn, renderWithProviders } from '@/test-utils';
import OrganizationDetailPage from '../OrganizationDetailPage';

const ORG = '0f0f0f0f-1111-4111-8111-111111111111';
const DASHBOARD = {
  id: ORG, name: 'Branch office', slug: 'branch', description: null, contact_email: null,
  contact_phone: null, is_active: true, settings: {}, created_at: '2026-11-01T00:00:00Z',
  updated_at: '2026-11-01T00:00:00Z', site_count: 3, user_count: 1, controller_count: 0,
  device_count: 0, online_device_count: 0, recent_sites: [],
};
const oldAdapter = api.defaults.adapter;
const oldUser = useAuthStore.getState().user;
let failing: string[];
let patches: Record<string, unknown>[];

beforeEach(() => {
  failing = [];
  patches = [];
  useAuthStore.setState({ user: { id: 'u1', role: 'super_admin', is_superuser: true, is_org_admin: true } as never });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
    const path = (config.url ?? '').replace(/\/$/, '');
    if (failing.includes(path)) throw Object.assign(new Error('Request failed with status code 503'), { config });
    if (config.method === 'patch') patches.push(JSON.parse(String(config.data)));
    const data = path === `/organizations/${ORG}/dashboard` ? DASHBOARD : { items: [], total: 0 };
    return { config, data, status: 200, statusText: 'OK', headers: {} };
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useAuthStore.setState({ user: oldUser });
});

const open = (tab: string) =>
  renderWithProviders(<OrganizationDetailPage />, {
    initialPath: `/organizations/${ORG}/${tab}`,
    routePath: '/organizations/:orgId/:tab',
  });

it('a failed read of the sites is not "no sites"', async () => {
  failing = ['/sites'];
  const user = userEvent.setup();
  open('sites');
  const retry = await screen.findByRole('button', { name: 'Try again' });
  expect(screen.queryByText(/has no sites yet/)).toBeNull();
  failing = [];
  await user.click(retry);
  expect(await screen.findByText(/has no sites yet/)).toBeInTheDocument();
});

it('keeps the settings being typed when a refresh of the page fails', async () => {
  const user = userEvent.setup();
  const { queryClient } = open('settings');
  await fillIn(user, await screen.findByRole('textbox', { name: 'Phone' }), '555 0100');
  failing = [`/organizations/${ORG}/dashboard`];
  await act(async () => {
    await queryClient.refetchQueries({ queryKey: ['org-dashboard', ORG] });
  });
  expect(queryClient.getQueryState(['org-dashboard', ORG])?.status).toBe('error');
  // The failed read reaches the page a moment later.
  await act(() => new Promise((r) => setTimeout(r, 50)));
  expect(screen.getByRole('textbox', { name: 'Phone' })).toHaveValue('555 0100');
});

it('asks before switching the organization off', async () => {
  const user = userEvent.setup();
  open('settings');
  await user.click(await screen.findByRole('switch', { name: 'Status' }));
  await user.click(screen.getByRole('button', { name: 'Save' }));
  let ask = await screen.findByRole('alertdialog');
  expect(ask).toHaveTextContent('Its members are signed out and cannot sign in until it is active again.');
  expect(ask).toHaveTextContent('Super admins are not affected.');
  await user.click(within(ask).getByRole('button', { name: 'Cancel' }));
  await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
  expect(patches).toEqual([]);

  await user.click(screen.getByRole('button', { name: 'Save' }));
  ask = await screen.findByRole('alertdialog');
  await user.click(within(ask).getByRole('button', { name: 'Deactivate' }));
  await waitFor(() => expect(patches).toHaveLength(1));
  expect(patches[0].is_active).toBe(false);
});

it('leaves the devices nobody has asked yet out of the share online', async () => {
  const counts = { device_count: 5, online_device_count: 3, unknown_device_count: 2 };
  const answer = api.defaults.adapter as (config: InternalAxiosRequestConfig) => Promise<AxiosResponse>;
  api.defaults.adapter = async (config) => {
    const reply = await answer(config);
    return reply.data === DASHBOARD ? { ...reply, data: { ...DASHBOARD, ...counts } } : reply;
  };
  open('overview');
  expect(await screen.findByText('100% online · 2 unknown')).toBeInTheDocument();
});

it('a page that could not be read still has its heading', async () => {
  failing = [`/organizations/${ORG}/dashboard`];
  open('overview');
  await screen.findByRole('button', { name: 'Try again' });
  expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Organizations');
});

it('says at the field why the settings cannot be saved', async () => {
  const user = userEvent.setup();
  open('settings');
  const name = await screen.findByRole('textbox', { name: 'Organization name' });
  await user.clear(name);
  expect(name).toBeInvalid();
  expect(name).toHaveAccessibleDescription('Enter a name.');
  await fillIn(user, name, 'Branch office');
  expect(name).toBeValid();

  const email = screen.getByRole('textbox', { name: 'Owner email' });
  await fillIn(user, email, 'ana at example.com');
  await user.click(screen.getByRole('button', { name: 'Save' }));
  expect(email).toHaveAccessibleDescription('Enter an email address, for example ana@example.com.');
  expect(email).toHaveFocus();
  expect(patches).toEqual([]);
  await user.clear(email);
  await fillIn(user, email, 'ana@example.com');
  expect(email).toBeValid();
  await user.click(screen.getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(patches).toHaveLength(1));
});
