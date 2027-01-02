// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Page review of 2026-12-21: an org admin read a green 0 for numbers the server withholds, a critical security event
 * opened the Alerts page, filter chips showed raw words and only the mouse could remove one, an export cut at 10,000
 * rows said "Success", and the hourly chart did not say it adds all days up in UTC. The server of 27.01 says itself
 * when an export ends early, may send null for what it withholds, and has a bar for every hour of the period.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import { savedFiles } from '@/test-utils/savedFiles';
import { useEffect } from 'react';
import { useLocation } from 'react-router-dom';
import LogsPage from '../LogsPage';

function Where({ onChange }: { onChange: (path: string) => void }) {
  const { pathname, search } = useLocation();
  useEffect(() => onChange(pathname + search), [pathname, search, onChange]);
  return null;
}

const oldAdapter = api.defaults.adapter;
const oldUser = useAuthStore.getState().user;
let total: number;
let exported: { rows: number; headers: Record<string, string> };
let overview: Record<string, unknown>;
let hours: string[];
const now = new Date().toISOString();
const health = {
  total_events_24h: 10, total_events_7d: 20, error_count_24h: 0, warning_count_24h: 0, critical_count_24h: 0, success_rate: 100,
  failed_logins_24h: 0, active_ip_blocks: 0, unresolved_anomalies: 3, open_incidents: 0, event_trend: 0, error_trend: 0,
  avg_response_ms: null, p95_response_ms: null, daily_histogram: [{ date: '2026-12-09', total: 5, errors: 0, warnings: 0 }],
  needs_attention: [
    { type: 'security', id: 's-1', title: 'Account Locked', severity: 'critical', timestamp: now },
    { type: 'error', id: 'e-1', title: 'Backup upload refused', severity: 'error', timestamp: now },
  ],
};

beforeEach(() => {
  total = 1;
  exported = { rows: 1, headers: {} };
  overview = health;
  hours = ['00:00', '09:00', '14:00'];
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const url = String(config.url);
    const make = (data: unknown, headers = {}) => ({ config, data, status: 200, statusText: '', headers }) as AxiosResponse;
    if (url === '/logs/health') return make(overview);
    if (url.startsWith('/logs/stats')) {
      return make({ total: 3, by_level: { info: 3 }, by_source: {}, by_hour: hours.map((at) => ({ hour: at.slice(-5), ...(at.length > 5 ? { start: `${at}:00+00:00` } : {}), count: 1, errors: 0 })), error_rate: 0, avg_duration_ms: null });
    }
    if (url.startsWith('/logs/export')) {
      const row = url.includes('/json') ? '{"message":"x"}' : `${now},warning,auth,"two\nlines, and ""quotes"""\r\n`;
      const rows = Array.from({ length: exported.rows }, () => row);
      return make(new Blob([url.includes('/json') ? `[${rows.join(',')}]` : `timestamp,level,source,message\r\n${rows.join('')}`]), exported.headers);
    }
    if (url.startsWith('/logs?')) {
      return make({ items: [{ id: 'l-1', timestamp: now, level: 'warning', source: 'auth', message: 'Sign-in refused', duration_ms: 46 }], total, page: 1, per_page: 50, pages: 1 });
    }
    return demoAxiosAdapter(config);
  };
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useAuthStore.setState({ user: oldUser });
  vi.restoreAllMocks();
});

const signIn = (is_superuser: boolean) => useAuthStore.setState({ user: { id: 'u', email: 'a@example.com', is_superuser, permissions: [] } as unknown as User });
const card = (title: string) => screen.getByText(title).parentElement as HTMLElement;

it('an org admin reads who may see the sign-in numbers, not 0', async () => {
  signIn(false);
  const { unmount } = renderWithProviders(<LogsPage />, { initialPath: '/logs', routePath: '/logs' });
  await screen.findByText('Failed logins (24h)');
  for (const title of ['Failed logins (24h)', 'IP blocks active']) {
    expect(card(title)).toHaveTextContent('Platform admins only');
    expect(within(card(title)).queryByText('0')).toBeNull();
  }
  unmount();
  signIn(true);
  renderWithProviders(<LogsPage />, { initialPath: '/logs', routePath: '/logs' });
  await screen.findByText('Failed logins (24h)');
  expect(within(card('Failed logins (24h)')).getByText('0')).toBeInTheDocument();
});

it.each([
  ['Account Locked', '/security'],
  ['Backup upload refused', '/logs/all-logs?level=error'],
])('"%s" under "Needs attention" opens %s', async (title, path) => {
  signIn(true);
  const user = userEvent.setup();
  const where = vi.fn();
  renderWithProviders(<><LogsPage /><Where onChange={where} /></>, { initialPath: '/logs', routePath: '*' });
  await user.click(await screen.findByText(title));
  await waitFor(() => expect(where).toHaveBeenLastCalledWith(path));
});

it('filter chips are in the page language, and a keyboard removes one', async () => {
  const user = userEvent.setup();
  renderWithProviders(<LogsPage />, { initialPath: '/logs/all-logs?level=warning&source=auth', routePath: '/logs/:tab' });
  await screen.findByText('Sign-in refused');
  expect(screen.getByText('Level: Warning')).toBeInTheDocument();
  expect(screen.getByText('Source: Authentication')).toBeInTheDocument();
  screen.getByRole('button', { name: 'Remove filter: Source: Authentication' }).focus();
  await user.keyboard('{Enter}');
  await waitFor(() => expect(screen.queryByText('Source: Authentication')).toBeNull());
  expect(screen.getByText('Level: Warning')).toBeInTheDocument();
});

it('offers no source that never has a row', async () => {
  renderWithProviders(<LogsPage />, { initialPath: '/logs/all-logs', routePath: '/logs/:tab' });
  await screen.findByText('Sign-in refused');
  expect(screen.queryByRole('option', { name: 'Database' })).toBeNull();
});

it('a number the server withholds (null) reads "-", also for an account that looks allowed', async () => {
  signIn(true);
  overview = { ...health, failed_logins_24h: null, active_ip_blocks: null };
  renderWithProviders(<LogsPage />, { initialPath: '/logs', routePath: '/logs' });
  await screen.findByText('Failed logins (24h)');
  for (const title of ['Failed logins (24h)', 'IP blocks active']) expect(within(card(title)).getByText('-')).toBeInTheDocument();
});

async function exportAs(name: 'CSV' | 'JSON') {
  vi.stubGlobal('URL', Object.assign(URL, { createObjectURL: () => 'blob:x', revokeObjectURL: () => undefined }));
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
  const user = userEvent.setup();
  renderWithProviders(<LogsPage />, { initialPath: '/logs/all-logs', routePath: '/logs/:tab' });
  await screen.findByText('Sign-in refused');
  await user.click(screen.getByRole('button', { name }));
}

it.each(['CSV', 'JSON'] as const)('an export that cannot hold every row says so (%s)', async (name) => {
  total = 48213;
  exported = { rows: 10_000, headers: {} };
  await exportAs(name);
  expect(await screen.findByText('Not every row is in the file (10,000 of 48,213)')).toBeInTheDocument();
});

it.each(['CSV', 'JSON'] as const)('an export of more than 10,000 rows that is whole says no such thing (%s)', async (name) => {
  total = 10_400;
  exported = { rows: 10_400, headers: {} };
  await exportAs(name);
  expect(await screen.findByText('Export downloaded')).toBeInTheDocument();
  expect(screen.queryByText(/Not every row|does not hold every row/)).toBeNull();
});

it('an export the server ended early says so, whatever the number of rows', async () => {
  total = 700;
  exported = { rows: 600, headers: { 'x-export-truncated': 'true' } };
  await exportAs('CSV');
  expect(await screen.findByText('The file does not hold every row')).toBeInTheDocument();
  expect(screen.queryByText('Export downloaded')).toBeNull();
});

it.each([
  ['the rows it holds of all', 48_213, 10_000, {}, /^freesdn-logs-\d{4}-\d\d-\d\d-first-10000-of-48213\.csv$/],
  ['the rows it holds, of a number nobody knows', 0, 600, { 'x-export-truncated': 'true' }, /^freesdn-logs-\d{4}-\d\d-\d\d-first-600\.csv$/],
  ['nothing of it when it is whole', 2, 2, {}, /^freesdn-logs-\d{4}-\d\d-\d\d\.csv$/],
] as const)('the name of the file says %s, and a spreadsheet reads its accents', async (_name, all, rows, headers, name) => {
  total = all;
  exported = { rows, headers };
  const saved = savedFiles();
  renderWithProviders(<LogsPage />, { initialPath: '/logs/all-logs', routePath: '/logs/:tab' });
  await screen.findByText('Sign-in refused');
  await userEvent.click(screen.getByRole('button', { name: 'CSV' }));
  const file = await saved.one();
  expect(file.name).toMatch(name);
  expect(file.text).toMatch(/^\uFEFFtimestamp,/);
});

it('the keyboard reads the bars one after the other, as the mouse does', async () => {
  renderWithProviders(<LogsPage />, { initialPath: '/logs/all-logs', routePath: '/logs/:tab' });
  const chart = await screen.findByRole('slider');
  expect(chart).toHaveAttribute('aria-valuetext', expect.stringMatching(/^14:00 · 1 event/));
  const shown = () => [...chart.querySelectorAll('.opacity-100')].map((el) => el.textContent);
  expect(shown()).toEqual([]);
  chart.focus();
  await waitFor(() => expect(shown()).toEqual([expect.stringMatching(/^14:00/)]));
  await userEvent.keyboard('{ArrowLeft}');
  expect(shown()).toEqual([expect.stringMatching(/^09:00/)]);
  await userEvent.keyboard('{Home}{ArrowLeft}');
  expect(chart).toHaveAttribute('aria-valuetext', expect.stringMatching(/^00:00 · 1 event/));
  await userEvent.keyboard('{End}');
  expect(chart).toHaveAttribute('aria-valuenow', '3');
  await userEvent.tab();
  expect(shown()).toEqual([]);
});

it('a click on a bar does not show the numbers of the newest one as well', async () => {
  renderWithProviders(<LogsPage />, { initialPath: '/logs/all-logs', routePath: '/logs/:tab' });
  const chart = await screen.findByRole('slider');
  const shown = () => [...chart.querySelectorAll('.opacity-100')].map((el) => el.textContent);
  // A focus that came by the mouse is not drawn, and jsdom does not tell the two apart
  const byMouse = vi.spyOn(chart, 'matches').mockImplementation((s) => s !== ':focus-visible' && Element.prototype.matches.call(chart, s));
  await userEvent.click(chart.firstElementChild!);
  expect(document.activeElement).toBe(chart);
  expect(shown()).toEqual([]);
  byMouse.mockRestore();
  await userEvent.keyboard('{Home}');
  expect(shown()).toEqual([expect.stringMatching(/^00:00/)]);
});

it('says what the hourly bars are, and keeps the duration in the opened row', async () => {
  const user = userEvent.setup();
  renderWithProviders(<LogsPage />, { initialPath: '/logs/all-logs', routePath: '/logs/:tab' });
  await user.click(await screen.findByText('Sign-in refused'));
  expect(screen.getByText('Duration:').parentElement).toHaveTextContent(/46/);
  expect(await screen.findByText('Activity by hour of the day (UTC)')).toBeInTheDocument();
});

it('hours that follow each other are not called hours of the day', async () => {
  hours = ['22:00', '23:00', '00:00', '01:00'];
  renderWithProviders(<LogsPage />, { initialPath: '/logs/all-logs', routePath: '/logs/:tab' });
  expect(await screen.findByText('Activity by hour (UTC)')).toBeInTheDocument();
  expect(screen.getByText(/oldest first/)).toBeInTheDocument();
  expect(screen.queryByText(/added together/)).toBeNull();
});

it('names the day of an hour when the server says which one it is', async () => {
  hours = ['2026-12-20T09:00', '2026-12-21T10:00'];
  renderWithProviders(<LogsPage />, { initialPath: '/logs/all-logs', routePath: '/logs/:tab' });
  expect(await screen.findByText(/Dec 20, 09:00 · 1 event/)).toBeInTheDocument();
  expect(screen.getByText(/Dec 21, 10:00 · 1 event/)).toBeInTheDocument();
  expect(screen.getByText('Activity by hour (UTC)')).toBeInTheDocument();
});

it('adds the hours of a long range up by day', async () => {
  hours = ['2026-12-01T17:00', '2026-12-01T18:00', '2026-12-04T17:00', '2026-12-20T18:00'];
  renderWithProviders(<LogsPage />, { initialPath: '/logs/all-logs', routePath: '/logs/:tab' });
  expect(await screen.findByText('Activity by day')).toBeInTheDocument();
  expect(screen.getByText('Dec 1 · 2 events')).toBeInTheDocument();
  expect(screen.getByText('Dec 4 · 1 event')).toBeInTheDocument();
  expect(screen.getByText('Dec 20 · 1 event')).toBeInTheDocument();
  expect(screen.queryByText(/hour \(UTC\)|hour of the day/)).toBeNull();
});
