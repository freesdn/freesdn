// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Keyboard walk of 2026-12-30: that a module is part of the core, and which module it still needs, stood only in the
 * note of a drawing under the mouse.
 */
import { beforeEach, expect, it, vi, type Mock } from 'vitest';
import { screen } from '@testing-library/react';
import { ModulesSettingsTab } from '@/pages/settings/ModulesSettingsTab';
import { modulesApi } from '@/lib/api';
import { useAuthStore, type User } from '@/stores/authStore';
import { useModuleStore } from '@/stores/moduleStore';
import { renderWithProviders } from '@/test-utils';

const base = { version: '1.0.0', category: 'network', capabilities: [] };
const modules = [
  { ...base, id: 'devices', name: 'Devices', is_core: true, dependencies: [] },
  { ...base, id: 'wifi', name: 'WiFi', dependencies: [{ module_id: 'voip', optional: false }] },
  { ...base, id: 'voip', name: 'VoIP', dependencies: [] },
];
vi.mock('@/lib/api', async (original) => {
  const real = await original<typeof import('@/lib/api')>();
  return { ...real, modulesApi: { ...real.modulesApi, getAll: vi.fn(), getOrgModules: vi.fn() } };
});
const api = modulesApi as unknown as Record<'getAll' | 'getOrgModules', Mock>;

beforeEach(() => {
  localStorage.clear();
  useModuleStore.setState({ modules: [], orgModules: [], enabledModules: [] });
  useAuthStore.setState({ user: { id: 'u', organization_id: 'o1', is_superuser: true, is_org_admin: false, permissions: [] } as unknown as User });
  api.getAll.mockReset().mockResolvedValue({ data: modules });
  api.getOrgModules.mockReset().mockResolvedValue({ data: [] });
});

it('the notes of a module can be reached and read with the keyboard', async () => {
  renderWithProviders(<ModulesSettingsTab />);
  // One for each layout of the row; the page shows one of them.
  for (const name of [/core module/i, /voip/]) {
    const notes = await screen.findAllByRole('img', { name });
    for (const note of notes) expect(note).toHaveAttribute('tabindex', '0');
  }
});
