// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** System info says what the server measured: a worker whose count did not arrive still runs, and an unread part is not red. */
import { beforeEach, describe, expect, it, vi, type Mock } from 'vitest';
import { screen, within } from '@testing-library/react';
import { SettingsPage } from '@/pages/settings/SettingsPage';
import { AboutSettingsTab } from '@/pages/settings/AboutSettingsTab';
import { api } from '@/lib/api';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';

vi.setConfig({ testTimeout: 20_000 });
vi.mock('@/components/auth', () => ({ UserProfile: () => null }));
vi.mock('@/lib/api', async (original) => ({
  ...(await original<typeof import('@/lib/api')>()),
  api: { get: vi.fn(), patch: vi.fn(), post: vi.fn(), put: vi.fn(), delete: vi.fn() },
}));
const get = api.get as unknown as Mock;

const versions = { python_version: '3.14.4', fastapi_version: '0.141.1', sqlalchemy_version: '2.1.8', pydantic_version: '2.14.3', cryptography_version: '50.0.2' };
const health = (celery: object, platform: object = versions) => ({
  status: 'healthy',
  uptime_seconds: 7200,
  components: [{ name: 'database', status: 'healthy', latency_ms: 3 }, { name: 'redis', status: 'healthy', latency_ms: 1 }, { name: 'celery', latency_ms: 2, ...celery }],
  platform: { app_version: '27.01.0', node_version: null, redis_version: null, postgres_version: null, ...platform },
  database: { logdb_configured: false },
});
const open = (read: () => Promise<unknown>) => {
  get.mockImplementation((url?: string) => (String(url).includes('/health/infrastructure') ? read() : Promise.resolve({ data: {} })));
  useAuthStore.setState({
    user: { id: 'u', organization_id: 'o1', is_superuser: false, is_org_admin: true, permissions: ['settings:read'] } as unknown as User,
    isAuthenticated: true,
  });
  renderWithProviders(<SettingsPage />, { initialPath: '/settings/system', routePath: '/settings/:tab' });
};
const row = async (label: string) => (await screen.findByText(label)).parentElement as HTMLElement;

beforeEach(() => { get.mockReset(); });

describe('System info', () => {
  it('says that the workers run when the server could not count them', async () => {
    open(() => Promise.resolve({ data: health({ status: 'healthy', details: { last_heartbeat: 'x' } }) }));
    const workers = await row('Celery workers');
    expect(await within(workers).findByText('Running')).toBeInTheDocument();
    expect(within(workers).queryByText('Unknown')).not.toBeInTheDocument();
  });

  it('counts them when it could', async () => {
    open(() => Promise.resolve({ data: health({ status: 'healthy', details: { workers: 4 } }) }));
    expect(await within(await row('Celery workers')).findByText('4 active')).toBeInTheDocument();
  });

  it('calls nothing failed after a read that failed', async () => {
    open(() => Promise.reject({ response: { status: 503, data: {} } }));
    expect(await screen.findByRole('alert', {}, { timeout: 8000 })).toHaveTextContent('could not be read');
    expect((await row('PostgreSQL')).querySelector('.bg-destructive')).toBeNull();
    expect((await row('Celery workers')).querySelector('.bg-destructive')).toBeNull();
  });

  it('leaves out the versions that the server keeps from this account', async () => {
    open(() => Promise.resolve({ data: health({ status: 'healthy', details: { workers: 1 } }, Object.fromEntries(Object.keys(versions).map((k) => [k, null]))) }));
    expect(await screen.findByText('27.01.0')).toBeInTheDocument();
    expect(screen.queryByText('Python')).not.toBeInTheDocument();
    expect(screen.queryByText('Cryptography')).not.toBeInTheDocument();
  });
});

it('About does not call the version unknown while it is still being read', async () => {
  let answer: (value: unknown) => void = () => {};
  get.mockImplementation(() => new Promise((resolve) => { answer = resolve; }));
  renderWithProviders(<AboutSettingsTab />);
  const version = screen.getByText('Version').parentElement as HTMLElement;
  expect(version).not.toHaveTextContent('Unknown');
  answer({ data: health({ status: 'healthy' }) });
  expect(await within(version).findByText('27.01.0')).toBeInTheDocument();
});
