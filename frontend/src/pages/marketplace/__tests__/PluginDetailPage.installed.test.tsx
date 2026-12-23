// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The server updates only a plugin that runs: a disabled one read "Installed" beside an update it refused. */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import { api } from '@/lib/api';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import PluginDetailPage from '../PluginDetailPage';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, api: { ...actual.api, get: vi.fn(), post: vi.fn() } };
});

const plugin = {
  plugin_id: 'p', slug: 'p', name: 'Port Hygiene', short_description: 'Finds unused ports.', description: 'Finds unused ports.', author_name: 'FreeSDN',
  category: 'monitoring', tags: [], latest_version: '1.0.1', icon_url: null, download_count: 0, rating: 0, rating_count: 0, is_verified: true,
  is_featured: false, status: 'published', screenshots: [], min_core_version: '27.01.0', package_size: null,
};
function show(status: string) {
  vi.mocked(api.get).mockImplementation(async (url) => ({
    data: url === '/plugins' ? [{ plugin_id: 'p', version: '1.0.0', status }]
      : url.includes('/reviews') ? { reviews: [], total: 0 } : url.includes('/versions') ? { versions: [] } : plugin,
  } as Awaited<ReturnType<typeof api.get>>));
  renderWithProviders(<PluginDetailPage />, { initialPath: '/marketplace/p', routePath: '/marketplace/:slug' });
}
beforeEach(() => {
  vi.clearAllMocks();
  useAuthStore.setState({ user: { ...makeUser({ role: 'super_admin' }), is_superuser: true } as never });
});

it.each([['disabled', 'Installed (1.0.0), disabled'], ['error', 'Installed (1.0.0), not running']])(
  'a plugin in the state %s is shown as such, and names the way to its update',
  async (status, label) => {
    show(status);
    expect(await screen.findByRole('button', { name: label })).toBeDisabled();
    expect(screen.getByText(/Version 1\.0\.1 is available\. Enable the plugin first/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /update to/i })).not.toBeInTheDocument();
  },
);

it('one that runs offers the update', async () => {
  show('installed');
  expect(await screen.findByRole('button', { name: /update to/i })).toBeEnabled();
});
