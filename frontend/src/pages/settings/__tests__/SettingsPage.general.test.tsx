// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** General settings: nothing is saved over an organization that was not read, and only what has an effect is offered. */
import { beforeEach, describe, expect, it, vi, type Mock } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { SettingsPage } from '@/pages/settings/SettingsPage';
import { api } from '@/lib/api';
import i18n from '@/lib/i18n';
import { useAuthStore, type User } from '@/stores/authStore';
import { fillIn, renderWithProviders } from '@/test-utils';

// Whole pages: the first render takes longer than 5 s on a busy machine.
vi.setConfig({ testTimeout: 20_000 });

vi.mock('@/components/auth', () => ({ UserProfile: () => null }));
vi.mock('@/lib/api', async (original) => ({
  ...(await original<typeof import('@/lib/api')>()),
  api: { get: vi.fn(), patch: vi.fn(), post: vi.fn(), put: vi.fn(), delete: vi.fn() },
}));
const get = api.get as unknown as Mock;
const patch = api.patch as unknown as Mock;

const org = { id: 'o1', name: 'Acme networks', description: 'Two sites', settings: { timezone: 'Asia/Tokyo', date_format: 'DD/MM/YYYY', language: 'zh' } };
const open = (user: Partial<User> = { is_org_admin: true }) => {
  useAuthStore.setState({
    user: { id: 'u', organization_id: 'o1', is_superuser: false, is_org_admin: false, permissions: ['settings:read'], ...user } as unknown as User,
    isAuthenticated: true,
  });
  renderWithProviders(<SettingsPage />, { initialPath: '/settings/general', routePath: '/settings/:tab' });
};
const answer = (read: () => Promise<unknown>) =>
  get.mockImplementation((url: string) =>
    url === '/auth/me' ? Promise.resolve({ data: { organization_id: 'o1' } }) : url.startsWith('/organizations/') ? read() : Promise.resolve({ data: {} }));
const save = () => screen.queryByRole('button', { name: 'Save changes' });

beforeEach(() => {
  get.mockReset();
  patch.mockReset().mockImplementation((_url: string, body: object) => Promise.resolve({ data: { ...org, ...body } }));
});

describe('General settings', () => {
  it('offers no Save before the organization was read', async () => {
    let done!: (value: unknown) => void;
    answer(() => new Promise((resolve) => { done = resolve; }));
    open();
    await waitFor(() => expect(get).toHaveBeenCalledWith('/organizations/o1'));
    expect(save() === null || (save() as HTMLButtonElement).disabled).toBe(true);
    done({ data: org });
    expect(await screen.findByDisplayValue('Acme networks')).toBeInTheDocument();
    expect(save()).toBeEnabled();
  });

  it('offers no Save after a failed read, and a retry that brings the values', async () => {
    answer(() => Promise.reject({ response: { status: 503, data: {} } }));
    open();
    expect(await screen.findByRole('alert')).toBeInTheDocument();
    expect(save() === null || (save() as HTMLButtonElement).disabled).toBe(true);
    expect(screen.queryByDisplayValue('FreeSDN')).not.toBeInTheDocument();
    answer(() => Promise.resolve({ data: org }));
    await userEvent.click(screen.getByRole('button', { name: /retry|try again/i }));
    expect(await screen.findByDisplayValue('Acme networks')).toBeInTheDocument();
  });

  it('says it renames the organization, and saves the name and description only', async () => {
    answer(() => Promise.resolve({ data: org }));
    open();
    const user = userEvent.setup();
    const name = await screen.findByLabelText('Organization name');
    await user.clear(name);
    await fillIn(user, name, 'Acme north');
    await user.click(save()!);
    await waitFor(() => expect(patch).toHaveBeenCalled());
    expect(patch).toHaveBeenCalledWith('/organizations/o1', { name: 'Acme north', description: 'Two sites' });
    expect(screen.queryByLabelText(/time ?zone|date format/i)).not.toBeInTheDocument();
  });

  it('shows the language in use, not a stored one that is not', async () => {
    answer(() => Promise.resolve({ data: org }));
    await i18n.changeLanguage('en');
    open();
    await screen.findByDisplayValue('Acme networks');
    expect(screen.getByRole('combobox', { name: /language/i })).toHaveTextContent('English');
  });

  it('tells a user who is not an administrator why the fields are locked', async () => {
    answer(() => Promise.resolve({ data: org }));
    open({ is_org_admin: false });
    expect(await screen.findByDisplayValue('Acme networks')).toBeDisabled();
    expect(save()).toBeDisabled();
    expect(screen.getByText(/only an organization administrator/i)).toBeInTheDocument();
  });
});
