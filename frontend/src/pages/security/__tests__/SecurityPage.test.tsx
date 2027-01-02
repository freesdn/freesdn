// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The page called every successful event "Reviewed" (a permission escalation at risk 95 too), counted 0 while it
 * loaded or could not read, stopped at the first 50 rows, downloaded the audit log from the events tab without saying
 * so, and its "Create" filter left out new users, which are recorded as "user.create".
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { fillIn, renderWithProviders } from '@/test-utils';
import { savedFiles } from '@/test-utils/savedFiles';
import SecurityPage from '../SecurityPage';
import { actionNames } from '../auditActionNames';

const event = (id: string, extra: object) => ({
  id, timestamp: '2026-12-20T10:00:00Z', event_type: 'permission_change', user_email: `${id}@example.com`,
  ip_address: '192.0.2.10', success: true, risk_score: 95, details: {}, ...extra,
});
const EVENTS = [event('granted', {}), event('refused', { event_type: 'login_failed', success: false, risk_score: 0 })];
const LOG = {
  id: 'l1', timestamp: '2026-12-20T10:00:00Z', actor_type: 'user', actor_name: 'Ana', action: 'user.create',
  resource_type: 'user', resource_name: 'ben@example.com', status: 'success', changes: {},
};

const oldAdapter = api.defaults.adapter;
const oldUser = useAuthStore.getState().user;
let answer: 'data' | 'never' | 'fail' | 'nothing';
let reads: string[];
let exports: unknown[];
let exportHeaders: Record<string, string>;

beforeEach(() => {
  answer = 'data';
  reads = [];
  exports = [];
  exportHeaders = {};
  window.URL.createObjectURL = vi.fn(() => 'blob:x');
  window.URL.revokeObjectURL = vi.fn();
  useAuthStore.setState({ user: { id: 'u1', role: 'org_admin', is_superuser: false, is_org_admin: true } as never });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
    const reply = (data: unknown) => ({ config, data, status: 200, statusText: 'OK', headers: {} });
    if (config.url === '/audit/export') {
      exports.push(JSON.parse(String(config.data)));
      return { ...reply(new Blob(['a,b'])), headers: exportHeaders };
    }
    if (config.url?.startsWith('/audit/')) {
      reads.push(api.getUri(config).replace(/^.*(?=\/audit\/)/, ''));
      if (answer === 'never') return new Promise(() => {});
      if (answer === 'fail') throw Object.assign(new Error('down'), { config, response: { status: 403, data: {} } });
      if (answer === 'nothing') return reply({ items: [], total: 0, page: 1, per_page: 50, pages: 0 });
    }
    if (config.url === '/audit/security-events') return reply({ items: EVENTS, total: 734, page: 1, per_page: 50, pages: 15 });
    if (config.url === '/audit/logs') return reply({ items: [LOG], total: 1, page: 1, per_page: 50, pages: 1 });
    return reply({});
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useAuthStore.setState({ user: oldUser });
});

const open = (tab = '') =>
  renderWithProviders(<SecurityPage />, {
    initialPath: `/security${tab && `/${tab}`}`,
    routePath: tab ? '/security/:tab' : '/security',
  });
const card = (title: string) => screen.getByText(title).closest('[class*="rounded"]')!.parentElement as HTMLElement;
const choose = async (user: ReturnType<typeof userEvent.setup>, field: string, option: string) => {
  await user.click(screen.getByRole('combobox', { name: field }));
  await user.click(await screen.findByRole('option', { name: option }));
};

describe('security events', () => {
  it('says whether an event succeeded, never that somebody reviewed it', async () => {
    const user = userEvent.setup();
    open();
    await user.click((await screen.findByText('Event from granted@example.com')).closest('[role="button"]')!);
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText('Succeeded')).toBeInTheDocument();
    await user.keyboard('{Escape}');
    const failed = screen.getByText('Event from refused@example.com').closest('[role="button"]') as HTMLElement;
    expect(within(failed).getByText('Failed')).toBeInTheDocument();
    expect(screen.queryByText(/review/i)).toBeNull();
    // A risk of 0 left a bare "0" behind.
    expect(within(failed).queryByText('0')).toBeNull();
  });

  it('counts every event, not the 50 it read, and can read the next ones', async () => {
    const user = userEvent.setup();
    open();
    await screen.findByText('Event from granted@example.com');
    expect(within(card('Total events')).getByText('734')).toBeInTheDocument();
    // Critical, high and failed can only be counted among the rows received, and say so.
    expect(screen.getAllByText('Among the 2 events shown')).toHaveLength(3);
    await user.click(screen.getByRole('button', { name: 'Next page' }));
    await waitFor(() => expect(reads[reads.length - 1]).toMatch(/[?&]page=2(&|$)/));
  });

  it('comes back to the page it was on, and steps back when that page is past the end', async () => {
    const user = userEvent.setup();
    const first = open();
    await screen.findByText('Event from granted@example.com');
    await user.click(screen.getByRole('button', { name: 'Next page' }));
    await waitFor(() => expect(reads[reads.length - 1]).toMatch(/[?&]page=2(&|$)/));
    first.unmount();
    reads.length = 0;
    const again = open();
    await waitFor(() => expect(reads).toHaveLength(1));
    expect(reads[0]).toMatch(/[?&]page=2(&|$)/);
    again.unmount();
    // Page 40 of 15.
    const key = Object.keys(sessionStorage).find((k) => k.endsWith(':state:eventsPage'))!;
    sessionStorage.setItem(key, '40');
    open();
    await waitFor(() => expect(reads[reads.length - 1]).toMatch(/[?&]page=15(&|$)/));
  });

  it('does not say that nothing was ever recorded when a filter leaves nothing', async () => {
    const user = userEvent.setup();
    open();
    await screen.findByText('734');
    answer = 'nothing';
    await choose(user, 'Severity', 'Critical');
    expect(await screen.findByText('No event has the severity you chose.')).toBeInTheDocument();
    expect(screen.queryByText(/have been recorded yet/)).toBeNull();
    answer = 'data';
    await user.click(screen.getByRole('button', { name: 'Show all' }));
    expect(await screen.findByText('734')).toBeInTheDocument();
    expect(screen.getByRole('combobox', { name: 'Severity' })).toHaveTextContent('All severities');
  });

  it('a search that could not be read has no "No results"', async () => {
    const user = userEvent.setup();
    open();
    await screen.findByText('734');
    answer = 'fail';
    await fillIn(user, screen.getByRole('textbox', { name: 'Search events…' }), 'ben');
    await screen.findByRole('button', { name: /Try again|Retry/ });
    await new Promise((resolve) => setTimeout(resolve, 800));
    expect(screen.getByTestId('search-results-status')).toBeEmptyDOMElement();
  });

  it('shows no count while it reads, nor after a failed read', async () => {
    answer = 'never';
    const { unmount } = open();
    await waitFor(() => expect(reads).toHaveLength(1));
    expect(screen.queryByText('0')).toBeNull();
    unmount();
    answer = 'fail';
    open();
    expect((await screen.findAllByText('Could not be read')).length).toBe(4);
    expect(screen.queryByText('0')).toBeNull();
  });
});

describe('audit logs', () => {
  it('does not say that nothing was ever recorded when a filter leaves nothing', async () => {
    const user = userEvent.setup();
    open('audit');
    await screen.findByText('ben@example.com');
    answer = 'nothing';
    await choose(user, 'Action', 'Delete');
    expect(await screen.findByText('No entry matches the action or the site you chose.')).toBeInTheDocument();
    expect(screen.queryByText(/have been recorded yet/)).toBeNull();
    answer = 'data';
    await user.click(screen.getByRole('button', { name: 'Show all' }));
    expect(await screen.findByText('ben@example.com')).toBeInTheDocument();
  });

  it('"Create" also finds new users', async () => {
    const user = userEvent.setup();
    open('audit');
    await screen.findByText('ben@example.com');
    await choose(user, 'Action', 'Create');
    await waitFor(() => expect(reads[reads.length - 1]).toContain('actions='));
    expect(new URLSearchParams(reads[reads.length - 1].split('?')[1]).getAll('actions')).toEqual(actionNames('create'));
  });

  it('exports the rows on show: action, search and site, and says which', async () => {
    const user = userEvent.setup();
    useSiteStore.setState({ selectedSiteId: null });
    open('audit');
    await screen.findByText('ben@example.com');
    await user.click(screen.getByRole('button', { name: 'Export audit log' }));
    await waitFor(() => expect(exports).toEqual([{ format: 'csv' }]));
    await choose(user, 'Action', 'Delete');
    await user.click(await screen.findByRole('button', { name: 'Export audit log' }));
    await waitFor(() => expect(exports[1]).toEqual({ format: 'csv', actions: actionNames('delete') }));
    await fillIn(user, screen.getByPlaceholderText('Search audit logs…'), 'ben');
    act(() => useSiteStore.setState({ selectedSiteId: '6a1f0c52-0000-4000-8000-000000000001' }));
    await user.click(await screen.findByRole('button', { name: 'Export audit log' }));
    await waitFor(() => expect(exports[2]).toEqual({ format: 'csv', actions: actionNames('delete'), search: 'ben', site_id: '6a1f0c52-0000-4000-8000-000000000001' }));
    act(() => useSiteStore.setState({ selectedSiteId: null }));
  });

  it('exports the whole audit log from the other tab, and says so', async () => {
    const user = userEvent.setup();
    renderWithProviders(<SecurityPage />, { initialPath: '/security/audit', routePath: '/security/:tab?' });
    await screen.findByText('ben@example.com');
    await choose(user, 'Action', 'Delete');
    await user.click(screen.getByRole('tab', { name: 'Security events' }));
    await screen.findByText('Event from granted@example.com');
    await user.click(await screen.findByRole('button', { name: 'Export audit log' }));
    await waitFor(() => expect(exports).toEqual([{ format: 'csv' }]));
  });

  it('a cut file says so in its name, and a spreadsheet reads its accents', async () => {
    exportHeaders = { 'content-disposition': 'attachment; filename=audit_export_20261231_090102.csv', 'x-result-truncated': 'true', 'x-result-total': '12000', 'x-result-limit': '10000' };
    const saved = savedFiles();
    open('audit');
    await screen.findByText('ben@example.com');
    await userEvent.click(screen.getByRole('button', { name: 'Export audit log' }));
    expect(await saved.one()).toMatchObject({ name: 'audit_export_20261231_090102-first-10000-of-12000.csv', text: '\uFEFFa,b' });
  });

  it('opens an entry under the name the list gives it', async () => {
    const user = userEvent.setup();
    open('audit');
    await user.click((await screen.findByText('ben@example.com')).closest('[role="button"]')!);
    expect(await screen.findByRole('dialog', { name: 'Create' })).toBeInTheDocument();
  });
});
