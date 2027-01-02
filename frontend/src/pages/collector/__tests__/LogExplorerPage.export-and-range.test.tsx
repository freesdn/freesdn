// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Page review of 2026-12-21: "Export CSV" next to "1,234 results" wrote the 50 rows on screen, a reload kept the page
 * number while the filters it belonged to were gone, and an emptied start time silently meant the last hour.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { downloadCsv } from '@/lib/csv';
import { renderWithProviders } from '@/test-utils';
import LogExplorerPage from '../LogExplorerPage';

vi.mock('@/lib/csv', async (original) => ({ ...(await original<typeof import('@/lib/csv')>()), downloadCsv: vi.fn() }));

const oldAdapter = api.defaults.adapter;
let total: number;
let failFrom: number;
let asked: Array<Record<string, unknown>>;

beforeEach(() => {
  total = 1234;
  failFrom = Infinity;
  asked = [];
  vi.mocked(downloadCsv).mockClear();
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if (config.url !== '/collector/logs') return { config, status: 200, statusText: '', headers: {}, data: {} } as AxiosResponse;
    const params = config.params as { page: number; size: number };
    asked.push(params);
    const { page, size } = params;
    if (size > 50 && page >= failFrom) throw Object.assign(new Error('failed'), { isAxiosError: true, config, response: { status: 503, data: { detail: 'Log database away' } } });
    const from = (page - 1) * size;
    const logs = Array.from({ length: Math.max(0, Math.min(size, total - from)) }, (_, i) => ({
      id: `l-${from + i}`, source_type: 'syslog', source_ip: '10.0.0.1', device_id: null, severity: 'warning', facility: null,
      hostname: 'sw-1', app_name: null, message: `line ${from + i}`, enterprise_oid: null, trap_type: null, varbinds: null, timestamp: '2026-12-21T08:00:00Z',
    }));
    return { config, status: 200, statusText: '', headers: {}, data: { logs, total, page, size, pages: Math.ceil(total / size) } } as AxiosResponse;
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

const lines = () => vi.mocked(downloadCsv).mock.calls[0][1].split('\n');

it('exports every result of the filter, not the page', async () => {
  const user = userEvent.setup();
  renderWithProviders(<LogExplorerPage />);
  await screen.findByText('1,234 results');
  await user.click(screen.getByRole('button', { name: 'Export CSV' }));
  await waitFor(() => expect(downloadCsv).toHaveBeenCalledTimes(1));
  expect(lines()).toHaveLength(1235);
  expect(new Set(lines()).size).toBe(1235);
});

it('says so when there are more results than one export holds', async () => {
  total = 10_500;
  const user = userEvent.setup();
  renderWithProviders(<LogExplorerPage />);
  await screen.findByText('10,500 results');
  await user.click(screen.getByRole('button', { name: 'Export CSV' }));
  await waitFor(() => expect(downloadCsv).toHaveBeenCalledTimes(1));
  expect(lines()).toHaveLength(10_001);
  expect(vi.mocked(downloadCsv).mock.calls[0][0]).toMatch(/^collector-logs-[\d-]+-first-10000-of-10500$/);
  expect(await screen.findByText(/newest 10,000 of 10,500/)).toBeInTheDocument();
});

it('a failed export says so and writes no half file', async () => {
  failFrom = 2;
  const user = userEvent.setup();
  renderWithProviders(<LogExplorerPage />);
  await screen.findByText('1,234 results');
  await user.click(screen.getByRole('button', { name: 'Export CSV' }));
  expect(await screen.findByText('Export failed')).toBeInTheDocument();
  expect(downloadCsv).not.toHaveBeenCalled();
});

it('opens at page 1 again, because the filters are not kept either', async () => {
  const user = userEvent.setup();
  const first = renderWithProviders(<LogExplorerPage />);
  await user.click(await screen.findByRole('button', { name: 'Next' }));
  await waitFor(() => expect(asked[asked.length - 1]?.page).toBe(2));
  first.unmount();
  asked = [];
  renderWithProviders(<LogExplorerPage />);
  await screen.findByText('1,234 results');
  expect(asked.map((a) => a.page)).toEqual([1]);
});

it('an emptied start time goes back to one hour before the end', async () => {
  renderWithProviders(<LogExplorerPage />);
  await screen.findByText('1,234 results');
  const start = screen.getByLabelText('Start time') as HTMLInputElement;
  fireEvent.change(start, { target: { value: '' } });
  fireEvent.blur(start);
  await waitFor(() => expect(start.value).not.toBe(''));
  const end = screen.getByLabelText('End time') as HTMLInputElement;
  expect(new Date(end.value).getTime() - new Date(start.value).getTime()).toBe(3_600_000);
});

it('a search that failed says why', async () => {
  const answer = api.defaults.adapter as (config: InternalAxiosRequestConfig) => Promise<AxiosResponse>;
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if (config.url !== '/collector/logs') return answer(config);
    throw Object.assign(new Error('failed'), { isAxiosError: true, config, response: { status: 503, data: { detail: 'Log database away' } } });
  };
  renderWithProviders(<LogExplorerPage />);
  expect(await screen.findByText('Log database away')).toBeInTheDocument();
});
