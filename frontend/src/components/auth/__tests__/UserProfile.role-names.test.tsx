// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The profile card names the user's roles from the users namespace, but loaded only common. Namespaces load lazily
 * per page, so on Settings > Security the role showed in English ("Super admin") in Spanish and Chinese (locale
 * pass of 2026-12-19). This instance loads namespaces only when asked, as the app's http backend does.
 */
import type { ReactNode } from 'react';
import { render, screen } from '@testing-library/react';
import { createInstance, type BackendModule } from 'i18next';
import { I18nextProvider } from 'react-i18next';
import { beforeAll, beforeEach, expect, it, vi } from 'vitest';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import zhCommon from '../../../../public/locales/zh/common.json';
import zhUsers from '../../../../public/locales/zh/users.json';
import { UserProfile } from '@/components/auth/UserProfile';
import { useAuthStore } from '@/stores/authStore';

vi.mock('@/lib/api', () => ({ api: { post: vi.fn(), patch: vi.fn() } }));

const files: Record<string, unknown> = { common: zhCommon, users: zhUsers };
const lazy: BackendModule = {
  type: 'backend',
  init: () => {},
  read: (_lng, ns, cb) => cb(null, (files[ns] ?? {}) as never),
};
const i18n = createInstance();

beforeAll(async () => {
  await i18n.use(lazy).init({ lng: 'zh', fallbackLng: 'zh', ns: ['common'], defaultNS: 'common',
    interpolation: { escapeValue: false }, react: { useSuspense: false } });
});

beforeEach(() => {
  useAuthStore.setState({
    user: { id: 'u-1', email: 'admin@example.com', full_name: 'Ada Admin', first_name: 'Ada', last_name: 'Admin',
      organization_id: 'org-1', roles: ['super_admin'], mfa_enabled: false },
    isAuthenticated: true, logout: vi.fn(), fetchCurrentUser: vi.fn(),
  } as unknown as Parameters<typeof useAuthStore.setState>[0]);
});

const wrap = (ui: ReactNode) => (
  <QueryClientProvider client={new QueryClient()}>
    <I18nextProvider i18n={i18n}><MemoryRouter>{ui}</MemoryRouter></I18nextProvider>
  </QueryClientProvider>
);

it('names the role in the page language', async () => {
  render(wrap(<UserProfile />));
  expect(await screen.findByText((zhUsers as { UsersPage: { roles: Record<string, string> } }).UsersPage.roles.super_admin)).toBeInTheDocument();
  expect(screen.queryByText('Super admin')).not.toBeInTheDocument();
});
