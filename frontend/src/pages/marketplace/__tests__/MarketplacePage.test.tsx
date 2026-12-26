// SPDX-License-Identifier: AGPL-3.0-only
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { api } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';
import MarketplacePage from '../MarketplacePage';

vi.mock('@/stores/authStore', () => ({
  useAuthStore: (selector: (s: { user: { is_superuser: boolean } }) => unknown) =>
    selector({ user: { is_superuser: true } }),
}));
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, api: { ...actual.api, get: vi.fn(), post: vi.fn() } };
});

beforeEach(() => {
  vi.mocked(api.get).mockReset();
  vi.mocked(api.post).mockReset();
  vi.mocked(api.get).mockImplementation(async (url) => ({
    data: url === '/plugins' ? [] : url.endsWith('/categories') ? { categories: [] }
      : { plugins: [], total: 0, page: 1, per_page: 20, pages: 0 },
  } as Awaited<ReturnType<typeof api.get>>));
});

describe('marketplace catalog feedback', () => {
  it.each([
    'Marketplace catalog rollback refused: serial is older than the accepted catalog.',
    'Marketplace catalog has expired. Sync a newly signed catalog.',
  ])('shows the backend refusal: %s', async (message) => {
    vi.mocked(api.post).mockRejectedValue({ response: { status: 409, data: { error: { message } } } });
    renderWithProviders(<MarketplacePage />);
    await userEvent.click(await screen.findByRole('button', { name: 'Sync registry' }));
    expect(await screen.findByText(message)).toBeInTheDocument();
  });

  it('shows that an offline sync retained the old snapshot', async () => {
    const message = 'Registry unavailable; retained the accepted catalog without changes.';
    vi.mocked(api.post).mockResolvedValue({ data: { message } });
    renderWithProviders(<MarketplacePage />);
    await userEvent.click(await screen.findByRole('button', { name: 'Sync registry' }));
    expect(await screen.findByText(message)).toBeInTheDocument();
  });
});

describe('ratings and installs', () => {
  const plugin = (over: Record<string, unknown>) => ({
    plugin_id: 'p', slug: 'p', name: 'Port Hygiene', short_description: 'Finds unused ports.', author_name: 'FreeSDN', category: 'monitoring',
    tags: [], latest_version: '1.0.1', icon_url: null, download_count: 0, rating: 0, rating_count: 0, is_verified: false, is_featured: false,
    status: 'published', ...over,
  });
  const answer = (row: Record<string, unknown>) => vi.mocked(api.get).mockImplementation(async (url) => ({
    data: url === '/plugins' ? [] : url.endsWith('/categories') ? { categories: [] } : { plugins: [row], total: 1, page: 1, per_page: 20, pages: 1 },
  } as Awaited<ReturnType<typeof api.get>>));

  it('shows no 0.0 stars for a plugin nobody rated', async () => {
    answer(plugin({}));
    renderWithProviders(<MarketplacePage />);
    expect(await screen.findByText('Port Hygiene')).toBeInTheDocument();
    expect(screen.queryByText('(0)')).not.toBeInTheDocument();
    expect(screen.queryByTitle(/Installed/)).not.toBeInTheDocument();
  });

  it('shows what this server counted', async () => {
    answer(plugin({ rating: 4, rating_count: 2, download_count: 3 }));
    renderWithProviders(<MarketplacePage />);
    expect(await screen.findByText('(2)')).toBeInTheDocument();
    expect(screen.getByTitle('Installed 3 times on this FreeSDN')).toBeInTheDocument();
  });
});

describe('a plugin that is installed but does not run', () => {
  const show = (status: string) => {
    vi.mocked(api.get).mockImplementation(async (url) => ({
      data: url === '/plugins' ? [{ plugin_id: 'p', version: '1.0.0', status }] : url.endsWith('/categories') ? { categories: [] } : {
        plugins: [{
          plugin_id: 'p', slug: 'p', name: 'Port Hygiene', short_description: 'Finds unused ports.', author_name: 'FreeSDN', category: 'monitoring',
          tags: [], latest_version: '1.0.1', icon_url: null, download_count: 0, rating: 0, rating_count: 0, is_verified: false, is_featured: false, status: 'published',
        }],
        total: 1, page: 1, per_page: 20, pages: 1,
      },
    } as Awaited<ReturnType<typeof api.get>>));
    renderWithProviders(<MarketplacePage />);
  };

  // The server updates one that is turned off and leaves it off (E1247); the card asked to enable it first.
  it('a disabled one can be updated, and the card says that it stays off', async () => {
    show('disabled');
    expect(await screen.findByRole('button', { name: /update to/i })).toBeEnabled();
    expect(screen.getByText('Installed, disabled. It stays off after an update.')).toBeInTheDocument();
    expect(screen.queryByText(/Enable the plugin first/)).not.toBeInTheDocument();
  });

  // An update that failed leaves it in "error", and updating it again is the way out (E904).
  it('one in error can be installed again', async () => {
    show('error');
    expect(await screen.findByRole('button', { name: 'Install v1.0.1 again' })).toBeEnabled();
    expect(screen.getByText('Installed, not running')).toBeInTheDocument();
    expect(screen.queryByText(/Enable the plugin first/)).not.toBeInTheDocument();
  });

  it('offers the update of one that runs', async () => {
    show('installed');
    expect(await screen.findByRole('button', { name: /update to/i })).toBeEnabled();
  });
});
