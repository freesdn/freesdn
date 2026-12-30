// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The roles page: the row menu opened nothing (its trigger was wrapped around a tooltip), Export only said "not yet
 * implemented", a bulk delete never asked, and the permission list named rights that no server code checks. A custom
 * role keeps the ids that are no longer listed: they are its stored data, not something the form may drop.
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import RolesPage from '../RolesPage';

const download = vi.hoisted(() => vi.fn());
vi.mock('@/lib/csv', async () => ({ ...(await vi.importActual<object>('@/lib/csv')), downloadCsv: download }));

const role = (id: string, name: string, over: Record<string, unknown> = {}) => ({
  id, organization_id: 'o-1', name, slug: id, description: `${name} text`, permissions: ['user:read'], level: 30,
  is_system: false, is_default: false, user_count: 0, ...over,
});
const ROLES = [
  role('viewer', 'Server viewer name', { is_system: true, level: 10, permissions: ['device:read'] }),
  role('night', 'Night shift', { permissions: ['user:read', 'device:actions', 'settings:update'] }),
  role('operator', 'Field crew'),
];

let writes: { method: string; path: string; body?: Record<string, unknown> }[];
let rolesReply: Promise<void> | null;
const oldAdapter = api.defaults.adapter;

beforeEach(() => {
  writes = [];
  rolesReply = null;
  download.mockClear();
  useAuthStore.setState({ user: { ...makeUser({ role: 'super_admin' }), is_superuser: true } as never });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
    const method = config.method ?? 'get';
    const path = (config.url ?? '').replace(/\/$/, '');
    const reply = (data: unknown): AxiosResponse => ({ config, data, status: 200, statusText: '', headers: {} });
    if (method !== 'get') {
      writes.push({ method, path, ...(config.data ? { body: JSON.parse(String(config.data)) } : {}) });
      return reply({});
    }
    if (path === '/roles') {
      await rolesReply;
      return reply({ items: ROLES, total: ROLES.length });
    }
    return reply({ items: [], total: 0 });
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
});

const open = (path = '/roles', routePath = '/roles') =>
  renderWithProviders(<RolesPage />, { initialPath: path, routePath });

it('says that a user without an assigned site reaches every site, as the server has it', async () => {
  open();
  expect(await screen.findByText(/A user with no site assigned can use every site of the organization/)).toHaveTextContent(/Organization admins are never limited to sites/);
  // The rule itself: no grant means no limit, and an administrator of the organization has none.
  const deps = readFileSync(resolve(process.cwd(), '../backend/app/core/dependencies.py'), 'utf8').replace(/\r\n/g, '\n');
  const rule = deps.slice(deps.indexOf('    def is_site_limited(self)'));
  expect(rule.slice(0, rule.indexOf('\n    def ', 10))).toMatch(
    /if self\.is_superuser or self\.is_org_admin:\n\s+return False\n\s+return bool\(self\._accessible_site_ids\)/,
  );
});

it('opens the row menu, and Edit opens the form', async () => {
  const user = userEvent.setup();
  open();
  await user.click(await screen.findByRole('button', { name: 'Actions for Night shift' }));
  await user.click(await screen.findByRole('menuitem', { name: 'Edit' }));
  expect(await screen.findByRole('dialog', { name: 'Edit role' })).toBeInTheDocument();
});

it('names the role that was deleted', async () => {
  const user = userEvent.setup();
  open();
  await user.click(await screen.findByRole('button', { name: 'Actions for Night shift' }));
  await user.click(await screen.findByRole('menuitem', { name: 'Delete' }));
  await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Delete' }));
  expect(await screen.findByText('"Night shift" deleted')).toBeInTheDocument();
  expect(writes).toEqual([{ method: 'delete', path: '/roles/night' }]);
});

it('asks before a bulk delete, for the custom roles only', async () => {
  const user = userEvent.setup();
  open();
  await screen.findByText('Night shift');
  await user.click(screen.getByRole('checkbox', { name: 'Select all rows' }));
  const bar = () => screen.getByText(/^3 selected$/).closest('.fixed') as HTMLElement;
  await user.click(within(bar()).getByRole('button', { name: 'Delete' }));
  let ask = await screen.findByRole('alertdialog');
  expect(writes).toEqual([]);
  expect(within(ask).getByRole('heading', { name: 'Delete 2 custom roles?' })).toBeInTheDocument();
  expect(within(ask).getAllByRole('listitem').map((li) => li.textContent)).toEqual(['Night shift', 'Field crew']);
  await user.click(within(ask).getByRole('button', { name: 'Cancel' }));
  await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
  expect(writes).toEqual([]);

  await user.click(within(bar()).getByRole('button', { name: 'Delete' }));
  ask = await screen.findByRole('alertdialog');
  await user.click(within(ask).getByRole('button', { name: 'Delete' }));
  await waitFor(() =>
    expect(writes.map((w) => `${w.method} ${w.path}`)).toEqual(['delete /roles/night', 'delete /roles/operator']),
  );
});

it('exports the roles as a file', async () => {
  const user = userEvent.setup();
  open();
  await screen.findByText('Night shift');
  await user.click(screen.getByRole('button', { name: 'Export' }));
  expect(download).toHaveBeenCalledTimes(1);
  const [filename, csv] = download.mock.calls[0] as [string, string];
  expect(filename).toMatch(/^roles-\d{4}-\d{2}-\d{2}\.csv$/);
  const lines = csv.split('\n');
  expect(lines).toHaveLength(4);
  expect(lines[2]).toContain('Night shift');
  expect(lines[2]).toContain('user:read device:actions settings:update');
  expect(screen.queryByText(/not yet implemented/)).toBeNull();
});

it("names a built-in role in the reader's language and leaves a custom role its own name", async () => {
  open();
  expect(await screen.findByText('Viewer', { selector: '.font-medium' })).toBeInTheDocument();
  expect(screen.queryByText('Server viewer name')).toBeNull();
  expect(screen.getByText('Field crew')).toBeInTheDocument();
});

describe('permissions', () => {
  it('lists only rights the server checks, and says which come with the role', async () => {
    open('/roles/matrix', '/roles/:tab');
    expect(await screen.findByText('device:update')).toBeInTheDocument();
    for (const id of [
      'device:create', 'device:actions', 'controller:sync', 'site:create', 'site:update', 'site:delete',
      'alert:acknowledge', 'audit:export', 'audit:security', 'security:manage', 'settings:update',
      'integration:read', 'integration:manage',
    ]) {
      expect(screen.queryByText(id)).toBeNull();
    }
    expect(screen.getByText(/Some rights come with the role itself/)).toBeInTheDocument();
  });

  it('counts only the listed rights of a stored role and sends the others back on save', async () => {
    const user = userEvent.setup();
    open();
    await user.click(await screen.findByText('Night shift'));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Edit role' }));
    const form = await screen.findByRole('dialog', { name: 'Edit role' });
    expect(within(form).getByText(/^1 of \d+$/)).toBeInTheDocument();
    await user.click(within(form).getByRole('checkbox', { name: /View devices/ }));
    await user.click(within(form).getByRole('button', { name: 'Update role' }));
    await waitFor(() => expect(writes).toHaveLength(1));
    expect(writes[0].body?.permissions).toEqual(['user:read', 'device:actions', 'settings:update', 'device:read']);
  });

  it('shows a group of rights as a checkbox: none, some or all of them', async () => {
    const user = userEvent.setup();
    open();
    await user.click(await screen.findByText('Night shift'));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Edit role' }));
    const form = await screen.findByRole('dialog', { name: 'Edit role' });
    const group = () => within(form).getAllByRole('checkbox', { name: /\d+\/\d+$/ })[0];
    const before = group().getAttribute('aria-checked');
    expect(['false', 'mixed']).toContain(before);
    await user.click(group());
    expect(group()).toHaveAttribute('aria-checked', 'true');
    await user.click(group());
    expect(group()).toHaveAttribute('aria-checked', 'false');
  });

  it('shows that the roles are loading instead of a table without roles', async () => {
    let arrive = () => {};
    rolesReply = new Promise<void>((r) => {
      arrive = r;
    });
    open('/roles/matrix', '/roles/:tab');
    await screen.findByRole('tab', { name: 'Permission matrix' });
    expect(screen.queryByText('device:read')).toBeNull();
    arrive();
    expect(await screen.findByText('device:read')).toBeInTheDocument();
  });
});

// The server refuses a role that holds more than its author (`_require_grantable` in roles.py). An organization admin has no
// user:delete, role:create, role:update or role:delete in its list, although the role itself lets it do those things.
describe('an organization admin', () => {
  beforeEach(() => {
    useAuthStore.setState({
      user: makeUser({
        permissions: ['site:*', 'controller:*', 'device:*', 'user:read', 'user:create', 'user:update', 'role:read', 'audit:read', 'settings:read', 'alert:*'],
      }) as never,
    });
  });

  it('cannot tick a right it does not hold, and is told why', async () => {
    const user = userEvent.setup();
    open();
    await user.click(await screen.findByRole('button', { name: 'Create role' }));
    const form = within(await screen.findByRole('dialog', { name: 'Create role' }));
    const box = form.getByRole('checkbox', { name: /^Delete users/ });
    await user.click(box);
    expect(box).toHaveAttribute('aria-checked', 'false');
    expect(box).toHaveAttribute('aria-disabled', 'true');
    expect(form.getByText('You can give only permissions that you hold yourself.')).toBeInTheDocument();
    // The box of the group takes the ones that can be given.
    await user.click(form.getAllByRole('checkbox', { name: /\d+\/\d+$/ })[0]);
    await user.type(form.getByLabelText('Name *'), 'Help desk');
    await user.click(form.getByRole('button', { name: 'Create role' }));
    await waitFor(() => expect(writes).toHaveLength(1));
    expect(writes[0].body?.permissions).toEqual(['user:read', 'user:create', 'user:update', 'role:read']);
  });

  it('can rename a role that holds more than it does: untouched permissions are not sent', async () => {
    const user = userEvent.setup();
    open();
    await user.click(await screen.findByRole('button', { name: 'Actions for Night shift' }));
    await user.click(await screen.findByRole('menuitem', { name: 'Edit' }));
    const form = within(await screen.findByRole('dialog', { name: 'Edit role' }));
    await user.clear(form.getByLabelText('Name *'));
    await user.type(form.getByLabelText('Name *'), 'Late shift');
    await user.click(form.getByRole('button', { name: 'Update role' }));
    await waitFor(() => expect(writes).toHaveLength(1));
    expect(writes[0].body?.name).toBe('Late shift');
    expect(writes[0].body).not.toHaveProperty('permissions');
  });
});
