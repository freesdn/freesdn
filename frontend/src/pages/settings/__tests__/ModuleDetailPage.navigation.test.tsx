// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** On a phone the order, parent and permission of a page were printed over its name: beside it there is no room. */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import ModuleDetailPage from '@/pages/settings/ModuleDetailPage';
import { modulesApi } from '@/lib/api';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';

vi.setConfig({ testTimeout: 20_000 });
vi.mock('@/lib/api', async (original) => {
  const real = await original<typeof import('@/lib/api')>();
  return { ...real, modulesApi: { ...real.modulesApi, getAll: vi.fn(), getOrgModules: vi.fn() } };
});

beforeEach(() => {
  useAuthStore.setState({ user: { id: 'u', organization_id: 'o1', is_superuser: true, permissions: [] } as unknown as User });
  vi.mocked(modulesApi.getAll).mockResolvedValue({
    data: [{
      id: 'network', name: 'Network', version: '1.0.0', category: 'core', dependencies: [], capabilities: [],
      nav_items: [{ label: 'WiFi Networks', path: '/network/wifi', order: 3, parent: '/network', permission: 'network.wifi.manage' }],
    }],
  } as never);
  vi.mocked(modulesApi.getOrgModules).mockResolvedValue({ data: [] } as never);
});

it('puts what belongs to a page below its name on a phone', async () => {
  renderWithProviders(<ModuleDetailPage />, { initialPath: '/settings/modules/network/navigation', routePath: '/settings/modules/:moduleId/:tab?' });
  const badges = (await screen.findByText('network.wifi.manage')).parentElement!;
  expect(badges).toHaveTextContent('order: 3');
  expect(badges).toHaveClass('flex-wrap');
  expect(badges.parentElement).toHaveClass('flex-col', 'sm:flex-row');
  expect(badges.parentElement).toHaveTextContent('WiFi Networks');
});
