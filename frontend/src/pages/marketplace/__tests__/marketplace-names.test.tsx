// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Every card's button was called "Install", a review's stars had no text, and a failed search was read out as "no results". */
import { beforeEach, expect, it, vi } from 'vitest';
import { act, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { api } from '@/lib/api';
import { useAuthStore } from '@/stores/authStore';
import { fillIn, renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import MarketplacePage from '../MarketplacePage';
import PluginDetailPage from '../PluginDetailPage';

vi.setConfig({ testTimeout: 20_000 });
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, api: { ...actual.api, get: vi.fn(), post: vi.fn() } };
});

const plugin = (id: string, name: string, version = '1.0.1') => ({
  plugin_id: id, slug: id, name, short_description: '', description: '', author_name: 'FreeSDN', category: 'monitoring', tags: [], latest_version: version,
  icon_url: null, download_count: 0, rating: 0, rating_count: 0, is_verified: true, is_featured: false, status: 'published', screenshots: [],
});
const refused = (status: number) => Object.assign(new Error('no'), { isAxiosError: true, response: { status, data: { detail: 'no' } } });
let list: () => unknown;

beforeEach(() => {
  vi.clearAllMocks();
  useAuthStore.setState({ user: { ...makeUser({ role: 'super_admin' }), is_superuser: true } as never });
  list = () => ({ plugins: [plugin('a', 'Port Hygiene'), plugin('b', 'Ticket bridge')], total: 2, page: 1, per_page: 20, pages: 1 });
  vi.mocked(api.get).mockImplementation(async (url) => ({
    data: url === '/plugins' ? [{ plugin_id: 'b', version: '1.0.0', status: 'installed' }]
      : url.endsWith('/categories') ? { categories: [] }
        : url.includes('/reviews') ? { reviews: [{ id: 'r', rating: 3, title: 'Useful', body: null, created_at: '2026-12-01T00:00:00Z' }], total: 1 }
          : url.includes('/versions') ? { versions: [] } : url === '/marketplace/plugins' ? list() : plugin('a', 'Port Hygiene'),
  } as Awaited<ReturnType<typeof api.get>>));
});

it('the button of a card says for which plugin it is', async () => {
  renderWithProviders(<MarketplacePage />);
  expect(await screen.findByRole('button', { name: 'Install: Port Hygiene' })).toBeEnabled();
  expect(screen.getByRole('button', { name: 'Update to v1.0.1: Ticket bridge' })).toBeEnabled();
});

it('a search that failed is not read out as "no results"', async () => {
  renderWithProviders(<MarketplacePage />);
  await screen.findByText('Port Hygiene');
  list = () => { throw refused(503); };
  await fillIn(userEvent.setup(), screen.getByRole('textbox'), 'port');
  await screen.findByText('Failed to load marketplace plugins', undefined, { timeout: 8000 });
  await act(async () => { await new Promise((done) => setTimeout(done, 900)); });
  expect(screen.getByTestId('search-results-status')).toBeEmptyDOMElement();
});

it('the stars of a review have a text', async () => {
  renderWithProviders(<PluginDetailPage />, { initialPath: '/marketplace/a', routePath: '/marketplace/:slug' });
  expect(await screen.findByRole('img', { name: '3 of 5 stars' })).toBeInTheDocument();
});

it('a refused review is announced', async () => {
  vi.mocked(api.post).mockRejectedValue(refused(403));
  renderWithProviders(<PluginDetailPage />, { initialPath: '/marketplace/a', routePath: '/marketplace/:slug' });
  await userEvent.setup().click(await screen.findByRole('button', { name: 'Submit review' }));
  await waitFor(() => expect(screen.getByRole('alert')).toBeInTheDocument());
});

it('a plugin that is not there has a main heading', async () => {
  vi.mocked(api.get).mockRejectedValue(refused(404));
  renderWithProviders(<PluginDetailPage />, { initialPath: '/marketplace/gone', routePath: '/marketplace/:slug' });
  expect(await screen.findByRole('heading', { level: 1 })).toHaveTextContent(/not found/i);
});
