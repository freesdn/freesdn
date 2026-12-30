// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** What a settings page did or refused is announced, and the page of a module that does not exist has a main heading. */
import { beforeEach, expect, it, vi, type Mock } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { modulesApi } from '@/lib/api';
import { api } from '@/lib/api/client';
import { demoAxiosAdapter } from '@/demo/mockApi';
import ModuleDetailPage from '@/pages/settings/ModuleDetailPage';
import { ModulesSettingsTab } from '@/pages/settings/ModulesSettingsTab';
import { NotificationsSettingsTab } from '@/pages/settings/NotificationsSettingsTab';
import { useAuthStore, type User } from '@/stores/authStore';
import { useModuleStore } from '@/stores/moduleStore';
import { renderWithProviders } from '@/test-utils';

vi.setConfig({ testTimeout: 20_000 });
vi.mock('@/lib/api', async (original) => {
  const real = await original<typeof import('@/lib/api')>();
  return { ...real, modulesApi: { ...real.modulesApi, getAll: vi.fn(), getOrgModules: vi.fn(), enableModule: vi.fn() } };
});
const mocked = modulesApi as unknown as Record<'getAll' | 'getOrgModules' | 'enableModule', Mock>;
const voip = { id: 'voip', name: 'VoIP', version: '1.0.0', category: 'communication', dependencies: [], capabilities: [] };

beforeEach(() => {
  localStorage.clear();
  useModuleStore.setState({ modules: [], orgModules: [], enabledModules: [] });
  useAuthStore.setState({ user: { id: 'u', organization_id: 'o1', is_superuser: true, is_org_admin: false, permissions: [] } as unknown as User });
  mocked.getAll.mockReset().mockResolvedValue({ data: [voip] });
  mocked.getOrgModules.mockReset().mockResolvedValue({ data: [] });
  mocked.enableModule.mockReset().mockRejectedValue(Object.assign(new Error('no'), { isAxiosError: true, response: { status: 409, data: { detail: 'Not now' } } }));
});

const openPage = (id: string) => renderWithProviders(<ModuleDetailPage />, { initialPath: `/settings/modules/${id}`, routePath: '/settings/modules/:moduleId' });

it('a module that does not exist', async () => {
  openPage('nope');
  expect(await screen.findByRole('heading', { level: 1, name: 'Module not found' })).toBeInTheDocument();
});

it('a refused switch on the page of a module', async () => {
  const user = userEvent.setup();
  openPage('voip');
  await user.click(await screen.findByRole('button', { name: 'Enable' }));
  await user.click(await screen.findByRole('button', { name: /enable/i }));
  expect(await screen.findByRole('alert')).toHaveTextContent('Not now');
});

it('a refused switch in the list of modules', async () => {
  const user = userEvent.setup();
  renderWithProviders(<ModulesSettingsTab />);
  await user.click((await screen.findAllByRole('switch', { name: /^Enable VoIP/ }))[0]);
  const confirm = screen.queryByRole('alertdialog') ?? screen.queryByRole('dialog');
  if (confirm) await user.click(screen.getByRole('button', { name: /enable/i }));
  expect(await screen.findByRole('alert')).toHaveTextContent('Not now');
});

it('saved notification preferences', async () => {
  const before = api.defaults.adapter;
  api.defaults.adapter = async (config) => (config.method === 'put' ? { data: {}, status: 200, statusText: 'OK', headers: {}, config } : demoAxiosAdapter(config)) as never;
  try {
    renderWithProviders(<NotificationsSettingsTab />);
    await userEvent.setup().click(await screen.findByRole('button', { name: 'Save preferences' }));
    expect((await screen.findByText(/preferences saved/i)).closest('[role="status"]')).not.toBeNull();
  } finally { api.defaults.adapter = before; }
});
