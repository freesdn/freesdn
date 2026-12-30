// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Every plugin read only "NOT verified by FreeSDN", one from the signed catalog too. The server says now which
 * entries came from a catalogue whose signature was checked (`signed_catalog`). That is about the entry and the
 * download, not a review and not about a copy that is installed, so the warning stays and an installed plugin with
 * nothing to download has no note.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { api } from '@/lib/api';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import MarketplacePage from '../MarketplacePage';
import PluginDetailPage from '../PluginDetailPage';
import en from '../../../../public/locales/en/marketplace.json';
import es from '../../../../public/locales/es/marketplace.json';
import zh from '../../../../public/locales/zh/marketplace.json';

vi.setConfig({ testTimeout: 20_000 });
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, api: { ...actual.api, get: vi.fn(), post: vi.fn() } };
});

const NOTE = 'Listed in the signed catalog. The download is checked against it.';
const WARNING = 'This plugin is NOT verified by FreeSDN.';
let signed: boolean | undefined;
let installed: { plugin_id: string; version: string; status: string }[];

beforeEach(() => {
  vi.clearAllMocks();
  installed = [];
  useAuthStore.setState({ user: { ...makeUser({ role: 'super_admin' }), is_superuser: true } as never });
  vi.mocked(api.get).mockImplementation(async (url) => {
    const plugin = {
      plugin_id: 'a', slug: 'a', name: 'Port Hygiene', short_description: '', description: '', author_name: 'FreeSDN',
      category: 'monitoring', tags: [], latest_version: '1.0.1', icon_url: null, download_count: 0, rating: 0,
      rating_count: 0, is_verified: false, is_featured: false, status: 'published', screenshots: [], signed_catalog: signed,
    };
    return {
      data: url === '/plugins' ? installed
        : url.endsWith('/categories') ? { categories: [] }
          : url.includes('/reviews') ? { reviews: [], total: 0 }
            : url.includes('/versions') ? { versions: [] }
              : url === '/marketplace/plugins' ? { plugins: [plugin], total: 1, page: 1, per_page: 20, pages: 1 } : plugin,
    } as Awaited<ReturnType<typeof api.get>>;
  });
});

const PAGES = [
  ['the list', () => renderWithProviders(<MarketplacePage />)],
  ['the page of a plugin', () => renderWithProviders(<PluginDetailPage />, { initialPath: '/marketplace/a', routePath: '/marketplace/:slug' })],
] as const;

describe.each(PAGES)('%s', (_name, open) => {
  it('says that the entry is in the signed catalog, before an install too, and keeps the warning', async () => {
    signed = true;
    open();
    const install = await screen.findByRole('button', { name: /^Install/ });
    expect(screen.getAllByText(NOTE)).toHaveLength(1);
    await userEvent.setup().click(install);
    const ask = await screen.findByRole('alertdialog');
    expect(within(ask).getByText(NOTE)).toBeInTheDocument();
    expect(within(ask).getByText(WARNING)).toBeInTheDocument();
  });

  it.each([[false], [undefined]])('says nothing about it when the server answers %s', async (value) => {
    signed = value;
    open();
    const install = await screen.findByRole('button', { name: /^Install/ });
    expect(screen.queryByText(/signed/i)).toBeNull();
    await userEvent.setup().click(install);
    const ask = await screen.findByRole('alertdialog');
    expect(ask).not.toHaveTextContent(/signed|catalogue/i);
    expect(within(ask).getByText(WARNING)).toBeInTheDocument();
  });

  it('is no property of a copy that is installed: the note comes with an update only', async () => {
    signed = true;
    installed = [{ plugin_id: 'a', version: '1.0.1', status: 'installed' }];
    const { unmount } = open();
    await screen.findByRole('button', { name: /^Installed/ });
    expect(screen.queryByText(NOTE)).toBeNull();
    unmount();
    installed = [{ plugin_id: 'a', version: '1.0.0', status: 'installed' }];
    open();
    await screen.findByRole('button', { name: /^Update to v1\.0\.1/ });
    expect(screen.getByText(NOTE)).toBeInTheDocument();
  });
});

it('claims no review in any language and names no owner of the catalogue', () => {
  for (const texts of [en, es, zh]) {
    expect(texts.MarketplacePage.signedCatalog).toBeTruthy();
    expect(texts.MarketplacePage.signedCatalog).not.toMatch(/review|verif|revisad|验证|审核|FreeSDN/i);
  }
});
