// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Controls the server refuses to a role are locked for that role, with the reason beside them. */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import { AccessSettingsTab } from '@/pages/settings/AccessSettingsTab';
import { ModulesSettingsTab } from '@/pages/settings/ModulesSettingsTab';
import ModuleDetailPage from '@/pages/settings/ModuleDetailPage';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';

// Whole pages: the first render takes longer than 5 s on a busy machine.
vi.setConfig({ testTimeout: 20_000 });

const modules = [{ id: 'voip', name: 'VoIP', version: '1.0.0', category: 'communication', dependencies: [], capabilities: [] }];
vi.mock('@/lib/api', async (original) => {
  const real = await original<typeof import('@/lib/api')>();
  return {
    ...real,
    systemApi: { ...real.systemApi, getAdapterReadOnly: vi.fn(async () => ({ data: { read_only: false } })) },
    modulesApi: {
      ...real.modulesApi,
      getAll: vi.fn(async () => ({ data: modules })),
      getOrgModules: vi.fn(async () => ({ data: [{ module_id: 'voip', is_enabled: true }] })),
    },
  };
});

const as = (roles: Partial<User>) =>
  useAuthStore.setState({ user: { id: 'u', organization_id: 'o1', is_superuser: false, is_org_admin: false, permissions: [], ...roles } as unknown as User });

describe('read-only switch', () => {
  it.each([
    ['an organization administrator', { is_org_admin: true }, true],
    ['a super administrator', { is_superuser: true }, false],
  ])('for %s', async (_who, roles, locked) => {
    as(roles);
    renderWithProviders(<AccessSettingsTab />);
    await screen.findByText(/write access is on/i);
    const control = screen.getByRole('switch');
    if (locked) expect(control).toBeDisabled();
    else expect(control).toBeEnabled();
    expect(screen.queryAllByText(/only a super administrator/i)).toHaveLength(locked ? 1 : 0);
  });
});

describe('modules', () => {
  beforeEach(() => localStorage.clear());

  it.each([
    ['an operator', {}, true],
    ['an organization administrator', { is_org_admin: true }, false],
    ['a super administrator', { is_superuser: true }, false],
  ])('list, for %s', async (_who, roles, locked) => {
    as(roles);
    renderWithProviders(<ModulesSettingsTab />);
    const [control] = await screen.findAllByRole('switch', { name: /voip/i });
    if (locked) expect(control).toBeDisabled();
    else expect(control).toBeEnabled();
    expect(screen.queryAllByText(/only an organization administrator/i)).toHaveLength(locked ? 1 : 0);
  });

  it('page of one module, for an operator', async () => {
    as({});
    renderWithProviders(<ModuleDetailPage />, { initialPath: '/settings/modules/voip', routePath: '/settings/modules/:moduleId' });
    expect(await screen.findByRole('button', { name: /^(disable|enable)$/i })).toBeDisabled();
    expect(screen.getByText(/only an organization administrator/i)).toBeInTheDocument();
  });
});
