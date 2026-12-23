// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * "Manage site access" replaces ALL grants of a user, and a user with no grant reaches every site. The dialog filled
 * its boxes before the grants had arrived (or from five minutes ago), so Save could send an empty list nobody chose:
 * the site limit was gone. It also dropped a grant's read-only level without a word. The boxes now come only from a
 * grants read made after this opening, and a save that widens access is asked first.
 *
 * Unticking the last site used to mean "every site". That is a choice of its own now, named in the request, and no
 * ticked site cannot be saved. A newer server marks the grants on deleted sites (`site_deleted`), refuses an empty list
 * without `all_sites` and keeps the levels; an older one lists those grants unmarked and drops the levels.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { QueryClient } from '@tanstack/react-query';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import { UsersPage } from '../UsersPage';

const ORG = '11111111-1111-4111-8111-111111111111';
const account = (id: string, name: string) => ({
  id, email: `${id}@example.invalid`, username: id, full_name: name, role: 'operator', organization_id: ORG,
  is_active: true, is_verified: true, mfa_enabled: false, last_login: null, language: 'en',
  created_at: '2026-11-01T00:00:00Z', updated_at: null,
});
const USERS = [account('ana', 'Ana Ruiz'), account('ben', 'Ben Ode')];
const site = (id: string, name: string) => ({ id, name, slug: id });
type Grant = { id: string; site_id: string; access_level: string | null; site_deleted?: boolean };
/** A row as the older server sends it. */
const grant = (site_id: string, access_level: string | null = null): Grant => ({ id: `g-${site_id}`, site_id, access_level });
/** A row as the newer server sends it: always marked. */
const marked = (site_id: string, access_level: string | null = null, site_deleted = false): Grant =>
  ({ ...grant(site_id, access_level), site_deleted });

let SITES: ReturnType<typeof site>[];
let grants: Record<string, Grant[]>;
let grantsReply: 'ok' | 'fail' | Promise<void>;
let puts: Record<string, unknown>[];
const oldAdapter = api.defaults.adapter;

beforeEach(() => {
  SITES = [site('s-hq', 'HQ'), site('s-branch', 'Branch'), site('s-dc', 'Datacenter')];
  grants = { ana: [grant('s-hq'), grant('s-branch')], ben: [grant('s-dc')] };
  grantsReply = 'ok';
  puts = [];
  api.defaults.adapter = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
    const method = config.method ?? 'get';
    const path = (config.url ?? '').replace(/\/$/, '');
    const reply = (data: unknown, status = 200): AxiosResponse => ({ config, data, status, statusText: '', headers: {} });
    if (method === 'put' && path === `/organizations/${ORG}/site-access/bulk`) {
      puts.push(JSON.parse(String(config.data)));
      return reply([]);
    }
    if (path === '/users') return reply({ items: USERS, total: USERS.length, page: 1, per_page: 200, pages: 1 });
    if (path === '/sites') {
      const { page = 1, per_page = 20 } = config.params ?? {};
      return reply({ items: SITES.slice((page - 1) * per_page, page * per_page), total: SITES.length, page, per_page });
    }
    if (path === `/organizations/${ORG}/site-access`) {
      if (grantsReply === 'fail') {
        throw Object.assign(new Error('Request failed with status code 500'), {
          isAxiosError: true, config, response: reply({ detail: 'Internal server error' }, 500),
        });
      }
      const now = structuredClone(grants[config.params.user_id] ?? [])
        .filter((g) => config.params.include_deleted === true || !g.site_deleted);
      if (grantsReply !== 'ok') await grantsReply;
      return reply(now);
    }
    return reply({ items: [], total: 0 });
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
});

/** The app's cache, not the tests' empty one: answers stay fresh for five minutes. */
const appClient = () => new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 300_000 } } });

async function openFor(user: ReturnType<typeof userEvent.setup>, username: string) {
  await user.click(await screen.findByRole('button', { name: `Actions for ${username}` }));
  await user.click(await screen.findByRole('menuitem', { name: 'Manage site access' }));
  return screen.findByRole('dialog');
}
const choice = (dialog: HTMLElement, name: RegExp) => within(dialog).getByRole('radio', { name });
const box = (dialog: HTMLElement, name: RegExp) => within(dialog).getByRole('checkbox', { name });
const saveButton = (dialog: HTMLElement) => within(dialog).getByRole('button', { name: 'Save access' });
const dialogGone = () => waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());

describe('site access: what the boxes start from', () => {
  it('waits for the grants: no save before they are there, then the granted sites are ticked', async () => {
    let arrive = () => {};
    grantsReply = new Promise<void>((r) => { arrive = r; });
    const user = userEvent.setup();
    renderWithProviders(<UsersPage />, { queryClient: appClient() });
    const dialog = await openFor(user, 'ana');
    // The sites are cached long before the grants on a slow server.
    await new Promise((r) => setTimeout(r, 50));
    expect(saveButton(dialog)).toBeDisabled();
    arrive();
    await waitFor(() => expect(box(dialog, /HQ/)).toBeChecked());
    expect(box(dialog, /Branch/)).toBeChecked();
    expect(box(dialog, /Datacenter/)).not.toBeChecked();
    expect(saveButton(dialog)).toBeEnabled();
  });

  it('ticks the sites of the second user opened in a session too', async () => {
    const user = userEvent.setup();
    renderWithProviders(<UsersPage />, { queryClient: appClient() });
    let dialog = await openFor(user, 'ana');
    await waitFor(() => expect(box(dialog, /HQ/)).toBeChecked());
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await dialogGone();
    dialog = await openFor(user, 'ben');
    await waitFor(() => expect(box(dialog, /Datacenter/)).toBeChecked());
    expect(box(dialog, /HQ/)).not.toBeChecked();
  });

  it('shows what is granted now, not what was granted when the dialog was last open', async () => {
    const user = userEvent.setup();
    renderWithProviders(<UsersPage />, { queryClient: appClient() });
    let dialog = await openFor(user, 'ana');
    await waitFor(() => expect(box(dialog, /HQ/)).toBeChecked());
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await dialogGone();
    grants.ana = [grant('s-dc')]; // another admin, meanwhile
    dialog = await openFor(user, 'ana');
    await waitFor(() => expect(box(dialog, /Datacenter/)).toBeChecked());
    expect(box(dialog, /HQ/)).not.toBeChecked();
  });

  it('a failed read of the grants says so, offers a retry and cannot be saved', async () => {
    grantsReply = 'fail';
    const user = userEvent.setup();
    renderWithProviders(<UsersPage />, { queryClient: appClient() });
    const dialog = await openFor(user, 'ana');
    const retry = await within(dialog).findByRole('button', { name: 'Try again' });
    expect(saveButton(dialog)).toBeDisabled();
    grantsReply = 'ok';
    await user.click(retry);
    await waitFor(() => expect(box(dialog, /HQ/)).toBeChecked());
    expect(saveButton(dialog)).toBeEnabled();
  });

  it('lists every site, past the first page of 100', async () => {
    SITES = Array.from({ length: 130 }, (_, i) => site(`s-${i}`, `Site ${String(i).padStart(3, '0')}`));
    grants.ana = [grant('s-129')];
    const user = userEvent.setup();
    renderWithProviders(<UsersPage />, { queryClient: appClient() });
    const dialog = await openFor(user, 'ana');
    await waitFor(() => expect(box(dialog, /Site 129/)).toBeChecked());
  });
});

describe('site access: what a save sends', () => {
  it('sends nothing when nothing changed', async () => {
    const user = userEvent.setup();
    renderWithProviders(<UsersPage />, { queryClient: appClient() });
    const dialog = await openFor(user, 'ana');
    await waitFor(() => expect(box(dialog, /HQ/)).toBeChecked());
    await user.click(saveButton(dialog));
    await dialogGone();
    expect(puts).toEqual([]);
  });

  it('keeps and counts a grant for a site the list does not have, until it is unticked', async () => {
    grants.ana = [grant('s-hq'), grant('s-gone')];
    const user = userEvent.setup();
    renderWithProviders(<UsersPage />, { queryClient: appClient() });
    let dialog = await openFor(user, 'ana');
    await waitFor(() => expect(box(dialog, /HQ/)).toBeChecked());
    expect(box(dialog, /1 granted site is not in this list/)).toBeChecked();
    await user.click(box(dialog, /HQ/));
    await user.click(box(dialog, /Branch/));
    await user.click(saveButton(dialog));
    await dialogGone();
    expect(puts).toEqual([{ user_id: 'ana', site_ids: ['s-gone', 's-branch'] }]);

    dialog = await openFor(user, 'ana');
    await waitFor(() => expect(box(dialog, /HQ/)).toBeChecked());
    await user.click(box(dialog, /1 granted site is not in this list/));
    await user.click(saveButton(dialog));
    await dialogGone();
    expect(puts[1]).toEqual({ user_id: 'ana', site_ids: ['s-hq'] });
  });

  it('cannot save without a site: unticking the last one gives nothing away', async () => {
    const user = userEvent.setup();
    renderWithProviders(<UsersPage />, { queryClient: appClient() });
    const dialog = await openFor(user, 'ana');
    await waitFor(() => expect(box(dialog, /HQ/)).toBeChecked());
    expect(choice(dialog, /Only the sites ticked below/)).toBeChecked();
    await user.click(within(dialog).getByRole('button', { name: 'Clear' }));
    expect(within(dialog).getByText(/Choose at least one site/)).toBeInTheDocument();
    expect(saveButton(dialog)).toBeDisabled();
    await user.click(box(dialog, /Branch/));
    await user.click(saveButton(dialog));
    await dialogGone();
    expect(puts).toEqual([{ user_id: 'ana', site_ids: ['s-branch'] }]);
  });

  it('asks before it gives every site, and says so in the request', async () => {
    const user = userEvent.setup();
    renderWithProviders(<UsersPage />, { queryClient: appClient() });
    const dialog = await openFor(user, 'ana');
    await waitFor(() => expect(box(dialog, /HQ/)).toBeChecked());
    expect(within(dialog).getByText('limited to 2 sites.', { exact: false })).toBeInTheDocument();
    await user.click(choice(dialog, /All sites/));
    // With every site there is nothing to tick.
    expect(within(dialog).queryByRole('checkbox')).toBeNull();
    await user.click(saveButton(dialog));
    let ask = await screen.findByRole('alertdialog', { name: 'Give Ana Ruiz every site?' });
    expect(within(ask).getByText(/also sites added later/)).toBeInTheDocument();
    await user.click(within(ask).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
    expect(puts).toEqual([]);

    await user.click(saveButton(await screen.findByRole('dialog')));
    ask = await screen.findByRole('alertdialog');
    await user.click(within(ask).getByRole('button', { name: 'Give every site' }));
    await waitFor(() => expect(puts).toEqual([{ user_id: 'ana', site_ids: [], all_sites: true }]));
  });

  it('shows a user without a limit as one with every site, and limits them to what is ticked', async () => {
    grants.ana = [];
    const user = userEvent.setup();
    renderWithProviders(<UsersPage />, { queryClient: appClient() });
    let dialog = await openFor(user, 'ana');
    await waitFor(() => expect(choice(dialog, /All sites/)).toBeChecked());
    expect(within(dialog).getByText('every site.', { exact: false })).toBeInTheDocument();
    await user.click(saveButton(dialog));
    await dialogGone();
    expect(puts).toEqual([]);

    dialog = await openFor(user, 'ana');
    await waitFor(() => expect(choice(dialog, /All sites/)).toBeChecked());
    await user.click(choice(dialog, /Only the sites ticked below/));
    expect(saveButton(dialog)).toBeDisabled();
    await user.click(box(dialog, /HQ/));
    // What the new grant gives is said before it is saved.
    expect(within(dialog).getByText("Role's full rights")).toBeInTheDocument();
    await user.click(saveButton(dialog));
    await dialogGone();
    expect(puts).toEqual([{ user_id: 'ana', site_ids: ['s-hq'] }]);
  });

  it('a user whose only site was deleted is limited to none, not free of a limit', async () => {
    grants.ana = [marked('s-gone', null, true)];
    const user = userEvent.setup();
    renderWithProviders(<UsersPage />, { queryClient: appClient() });
    const dialog = await openFor(user, 'ana');
    await waitFor(() => expect(choice(dialog, /Only the sites ticked below/)).toBeChecked());
    expect(within(dialog).getByText(/no site\. The user is limited/)).toBeInTheDocument();
    expect(saveButton(dialog)).toBeDisabled();
    await user.click(box(dialog, /HQ/));
    await user.click(saveButton(dialog));
    await dialogGone();
    // The deleted site is not sent back: the server refuses a site that is gone.
    expect(puts).toEqual([{ user_id: 'ana', site_ids: ['s-hq'] }]);
  });

  it('says that a deleted site is still listed, and does not send it', async () => {
    grants.ana = [marked('s-hq'), marked('s-gone', null, true)];
    const user = userEvent.setup();
    renderWithProviders(<UsersPage />, { queryClient: appClient() });
    let dialog = await openFor(user, 'ana');
    await waitFor(() => expect(box(dialog, /HQ/)).toBeChecked());
    expect(within(dialog).getByText(/1 deleted site is still listed for this user/)).toBeInTheDocument();
    expect(within(dialog).queryByRole('checkbox', { name: /not in this list/ })).toBeNull();
    // Nothing chosen differently, nothing sent.
    await user.click(saveButton(dialog));
    await dialogGone();
    expect(puts).toEqual([]);
    dialog = await openFor(user, 'ana');
    await waitFor(() => expect(box(dialog, /HQ/)).toBeChecked());
    await user.click(box(dialog, /Branch/));
    await user.click(saveButton(dialog));
    await dialogGone();
    expect(puts).toEqual([{ user_id: 'ana', site_ids: ['s-hq', 's-branch'] }]);
  });

  it('does not warn about levels a newer server keeps', async () => {
    grants.ana = [marked('s-hq', 'read'), marked('s-branch')];
    const user = userEvent.setup();
    renderWithProviders(<UsersPage />, { queryClient: appClient() });
    const dialog = await openFor(user, 'ana');
    await waitFor(() => expect(box(dialog, /HQ/)).toBeChecked());
    await user.click(box(dialog, /Datacenter/));
    await user.click(saveButton(dialog));
    await dialogGone();
    expect(puts).toEqual([{ user_id: 'ana', site_ids: ['s-hq', 's-branch', 's-dc'] }]);
  });

  it('shows each level, and warns before a change that resets the levels of the kept sites', async () => {
    grants.ana = [grant('s-hq', 'read'), grant('s-branch')];
    const user = userEvent.setup();
    renderWithProviders(<UsersPage />, { queryClient: appClient() });
    const dialog = await openFor(user, 'ana');
    await waitFor(() => expect(box(dialog, /HQ/)).toBeChecked());
    expect(within(dialog).getByText('Read only')).toBeInTheDocument();
    expect(within(dialog).getByText("Role's full rights")).toBeInTheDocument();
    await user.click(box(dialog, /Datacenter/));
    await user.click(saveButton(dialog));
    let ask = await screen.findByRole('alertdialog');
    expect(within(ask).getByText(/full rights of their role/)).toBeInTheDocument();
    expect(within(ask).getAllByRole('listitem').map((li) => li.textContent)).toEqual(['HQ (Read only)']);
    await user.click(within(ask).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
    expect(puts).toEqual([]);

    await user.click(saveButton(await screen.findByRole('dialog')));
    ask = await screen.findByRole('alertdialog');
    await user.click(within(ask).getByRole('button', { name: 'Save and reset levels' }));
    await waitFor(() => expect(puts).toEqual([{ user_id: 'ana', site_ids: ['s-hq', 's-branch', 's-dc'] }]));
  });

  it('does not ask when the only site with a level is the one taken away', async () => {
    grants.ana = [grant('s-hq', 'read'), grant('s-branch')];
    const user = userEvent.setup();
    renderWithProviders(<UsersPage />, { queryClient: appClient() });
    const dialog = await openFor(user, 'ana');
    await waitFor(() => expect(box(dialog, /HQ/)).toBeChecked());
    await user.click(box(dialog, /HQ/));
    await user.click(saveButton(dialog));
    await dialogGone();
    expect(puts).toEqual([{ user_id: 'ana', site_ids: ['s-branch'] }]);
  });
});
