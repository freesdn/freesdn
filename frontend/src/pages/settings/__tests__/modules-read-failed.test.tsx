// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** What is switched on was not read: no module is called disabled, counted as such, or offered to be enabled. */
import { beforeEach, describe, expect, it, vi, type Mock } from 'vitest';
import { screen, within } from '@testing-library/react';
import { ModulesSettingsTab } from '@/pages/settings/ModulesSettingsTab';
import ModuleDetailPage from '@/pages/settings/ModuleDetailPage';
import { modulesApi } from '@/lib/api';
import { useAuthStore, type User } from '@/stores/authStore';
import { useModuleStore } from '@/stores/moduleStore';
import { renderWithProviders } from '@/test-utils';

// Whole pages: the first render takes longer than 5 s on a busy machine.
vi.setConfig({ testTimeout: 20_000 });

const modules = [{ id: 'voip', name: 'VoIP', version: '1.0.0', category: 'communication', dependencies: [], capabilities: [] }];
vi.mock('@/lib/api', async (original) => {
  const real = await original<typeof import('@/lib/api')>();
  return { ...real, modulesApi: { ...real.modulesApi, getAll: vi.fn(), getOrgModules: vi.fn() } };
});
const api = modulesApi as unknown as Record<'getAll' | 'getOrgModules', Mock>;
const failure = { response: { status: 503, data: {} } };

beforeEach(() => {
  localStorage.clear();
  useModuleStore.setState({ modules: [], orgModules: [], enabledModules: [] });
  useAuthStore.setState({ user: { id: 'u', organization_id: 'o1', is_superuser: true, is_org_admin: false, permissions: [] } as unknown as User });
  api.getAll.mockReset().mockResolvedValue({ data: modules });
  api.getOrgModules.mockReset().mockRejectedValue(failure);
});

const card = (title: string) => screen.getByText(title).closest<HTMLElement>('[data-slot="card"], .rounded-lg, .rounded-xl')!;

describe('modules whose state could not be read', () => {
  it('list: no count and no switch', async () => {
    renderWithProviders(<ModulesSettingsTab />);
    expect(await screen.findByText(/some data failed to load/i)).toBeInTheDocument();
    expect(screen.queryByRole('switch')).not.toBeInTheDocument();
    expect(within(card('Enabled')).queryByText('0')).not.toBeInTheDocument();
    expect(within(card('Disabled')).queryByText('1')).not.toBeInTheDocument();
  });

  it('page of one module: neither enabled nor disabled, and no button to enable it', async () => {
    renderWithProviders(<ModuleDetailPage />, { initialPath: '/settings/modules/voip', routePath: '/settings/modules/:moduleId' });
    expect(await screen.findByText(/some data failed to load/i)).toBeInTheDocument();
    expect(screen.queryByText('Disabled')).not.toBeInTheDocument();
    expect(screen.getAllByText('Unknown').length).toBeGreaterThan(0);
    expect(screen.queryByRole('button', { name: /^(disable|enable)$/i })).not.toBeInTheDocument();
  });

  it('page of one module: a failed read does not say that the module does not exist', async () => {
    api.getAll.mockRejectedValue(failure);
    renderWithProviders(<ModuleDetailPage />, { initialPath: '/settings/modules/voip', routePath: '/settings/modules/:moduleId' });
    expect(await screen.findByRole('button', { name: /retry|try again/i })).toBeInTheDocument();
    expect(screen.queryByText(/module not found/i)).not.toBeInTheDocument();
  });

  it('list: a list that could not be read is a failure, not a filter that matches nothing', async () => {
    api.getAll.mockRejectedValue(failure);
    renderWithProviders(<ModulesSettingsTab />);
    expect(await screen.findByRole('button', { name: /retry|try again/i })).toBeInTheDocument();
    expect(screen.queryByText(/no modules match/i)).not.toBeInTheDocument();
  });
});
