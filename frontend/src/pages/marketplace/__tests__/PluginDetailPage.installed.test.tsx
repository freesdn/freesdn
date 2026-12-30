// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A disabled plugin can be updated and stays off (E1247); the page asked to enable it first. One left in
 * "error" by a failed update is repaired by updating it again, also to the same version (E904); the page hid the button.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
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
function show(status: string, version = '1.0.0') {
  vi.mocked(api.get).mockImplementation(async (url) => ({
    data: url === '/plugins' ? [{ plugin_id: 'p', version, status }]
      : url.includes('/reviews') ? { reviews: [], total: 0 } : url.includes('/versions') ? { versions: [] } : plugin,
  } as Awaited<ReturnType<typeof api.get>>));
  renderWithProviders(<PluginDetailPage />, { initialPath: '/marketplace/p', routePath: '/marketplace/:slug' });
}
beforeEach(() => {
  vi.clearAllMocks();
  useAuthStore.setState({ user: { ...makeUser({ role: 'super_admin' }), is_superuser: true } as never });
});

it('a disabled one can be updated, and the question does not speak of a restart', async () => {
  vi.mocked(api.post).mockResolvedValue({ data: {} } as never);
  show('disabled');
  const user = userEvent.setup();
  await user.click(await screen.findByRole('button', { name: /update to/i }));
  expect(screen.getByText('Installed, disabled. It stays off after an update.')).toBeInTheDocument();
  const question = await screen.findByRole('alertdialog');
  expect(question).toHaveTextContent(/stays off/);
  expect(question).not.toHaveTextContent(/restarted/);
  await user.click(within(question).getByRole('button', { name: /^Update/ }));
  await waitFor(() => expect(String(vi.mocked(api.post).mock.calls[0]?.[0])).toMatch(/\/marketplace\/plugins\/p\/(update|upgrade)$/));
});

it('a disabled one that has the version of the catalogue is shown as such', async () => {
  show('disabled', '1.0.1');
  expect(await screen.findByRole('button', { name: 'Installed (1.0.1), disabled' })).toBeDisabled();
});

it.each(['1.0.0', '1.0.1'])('one in error (%s) can be installed again', async (version) => {
  vi.mocked(api.post).mockResolvedValue({ data: {} } as never);
  show('error', version);
  const user = userEvent.setup();
  await user.click(await screen.findByRole('button', { name: 'Install v1.0.1 again' }));
  expect(screen.getByText(`Installed (${version}), not running`)).toBeInTheDocument();
  expect(await screen.findByRole('alertdialog')).toHaveTextContent(/Port Hygiene does not run/);
  await user.click(screen.getByRole('button', { name: 'Install again' }));
  await waitFor(() => expect(api.post).toHaveBeenCalled());
  expect(String(vi.mocked(api.post).mock.calls[0][0])).toMatch(/\/marketplace\/plugins\/p\/(update|upgrade)$/);
});

it('one in error that is newer than the catalogue has no way back there', async () => {
  show('error', '1.0.2');
  expect(await screen.findByRole('button', { name: 'Installed (1.0.2), not running' })).toBeDisabled();
});

it('one that runs offers the update', async () => {
  show('installed');
  expect(await screen.findByRole('button', { name: /update to/i })).toBeEnabled();
});

it('forgets a failed install once installing it again went well', async () => {
  let status: string | null = null;
  vi.mocked(api.get).mockImplementation(async (url) => ({
    data: url === '/plugins' ? (status ? [{ plugin_id: 'p', version: '1.0.1', status }] : [])
      : url.includes('/reviews') ? { reviews: [], total: 0 } : url.includes('/versions') ? { versions: [] } : plugin,
  } as Awaited<ReturnType<typeof api.get>>));
  vi.mocked(api.post).mockImplementationOnce(async () => {
    status = 'error';
    throw { response: { status: 500, data: { error: { message: 'The plugin did not start.' } } } };
  }).mockImplementationOnce(async () => {
    status = 'installed';
    return { data: {} } as never;
  });
  renderWithProviders(<PluginDetailPage />, { initialPath: '/marketplace/p', routePath: '/marketplace/:slug' });
  const user = userEvent.setup();
  const confirm = async (open: RegExp) => {
    await user.click(await screen.findByRole('button', { name: open }));
    await user.click(within(await screen.findByRole('alertdialog')).getAllByRole('button').pop()!);
  };
  await confirm(/^Install/);
  expect(await screen.findByText('The plugin did not start.')).toBeInTheDocument();
  await confirm(/again$/);
  expect(await screen.findByRole('button', { name: /^Installed/ })).toBeInTheDocument();
  expect(screen.queryByText('The plugin did not start.')).not.toBeInTheDocument();
});

it('shows the new average once a review was sent', async () => {
  let sent = false;
  vi.mocked(api.get).mockImplementation(async (url) => ({
    data: url === '/plugins' ? [{ plugin_id: 'p', version: '1.0.1', status: 'installed' }]
      : url.includes('/reviews') ? { reviews: [], total: 0 } : url.includes('/versions') ? { versions: [] }
        : { ...plugin, ...(sent ? { rating: 4.5, rating_count: 2 } : { rating: 4, rating_count: 1 }) },
  } as Awaited<ReturnType<typeof api.get>>));
  vi.mocked(api.post).mockImplementation(async () => {
    sent = true;
    return { data: {} } as never;
  });
  renderWithProviders(<PluginDetailPage />, { initialPath: '/marketplace/p', routePath: '/marketplace/:slug' });
  expect(await screen.findByText(/\(1 review\)/)).toBeInTheDocument();
  await userEvent.setup().click(screen.getByRole('button', { name: 'Submit review' }));
  expect(await screen.findByText(/4\.5 \(2 reviews\)/)).toBeInTheDocument();
});

it('a plugin that is not there leaves a way back to the marketplace', async () => {
  vi.mocked(api.get).mockRejectedValue(Object.assign(new Error('Not found'), { isAxiosError: true, response: { status: 404, data: { detail: 'Not found' } } }));
  renderWithProviders(<PluginDetailPage />, { initialPath: '/marketplace/gone', routePath: '/marketplace/:slug' });
  expect(await screen.findByRole('link', { name: 'Back to marketplace' })).toHaveAttribute('href', '/marketplace');
});
