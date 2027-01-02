// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Templates are records only (project decision, 2026-12-10) and the page says so. The cards count every template
 * whatever the filter shows, and the target is picked by name: the server refuses an organization template with one.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import ConfigTemplatesPage from '../ConfigTemplatesPage';
import { enterpriseApi, sitesApi } from '@/lib/api';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  sitesApi: { getAll: vi.fn() },
  enterpriseApi: {
    listTemplates: vi.fn(), createTemplate: vi.fn(), updateTemplate: vi.fn(), listSiteGroups: vi.fn(), listDeviceGroups: vi.fn(),
  },
}));

const template = (id: string, name: string, scope: string, scope_id: string | null) => ({
  id, organization_id: 'org-1', name, description: null, scope, scope_id, device_type: null, config: {}, priority: 100,
  is_active: true, created_at: '2026-12-01T00:00:00Z', updated_at: '2026-12-01T00:00:00Z',
});
const templates = [template('t-1', 'Org baseline', 'organization', null), template('t-2', 'HQ wireless', 'site', 'site-1')];

beforeEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  sessionStorage.clear();
  vi.mocked(enterpriseApi.listTemplates).mockImplementation(async (params?: { scope?: string }) =>
    ({ data: templates.filter((x) => !params?.scope || x.scope === params.scope) }) as never);
  vi.mocked(enterpriseApi.createTemplate).mockResolvedValue({ data: {} } as never);
  vi.mocked(enterpriseApi.updateTemplate).mockResolvedValue({ data: {} } as never);
  vi.mocked(sitesApi.getAll).mockResolvedValue({ data: { items: [{ id: 'site-1', name: 'HQ Campus' }], total: 1 } } as never);
});

async function renderPage() {
  const user = userEvent.setup();
  renderWithProviders(<ConfigTemplatesPage />, { initialPath: '/templates', routePath: '/templates' });
  await screen.findByText('Org baseline');
  return user;
}

describe('ConfigTemplatesPage', () => {
  it('says a template changes no device and points to Orchestration', async () => {
    await renderPage();
    const note = screen.getByRole('note');
    expect(note).toHaveTextContent(/changes no device/);
    expect(within(note).getByRole('link', { name: /Orchestration/ })).toHaveAttribute('href', '/firewall/orchestration');
  });

  it('counts every template on the cards while the table is filtered', async () => {
    const user = await renderPage();
    await user.click(screen.getByRole('combobox', { name: /scope/i }));
    await user.click(await screen.findByRole('option', { name: 'Site' }));
    await waitFor(() => expect(screen.queryByText('Org baseline')).not.toBeInTheDocument());
    expect(await screen.findByText('HQ wireless')).toBeInTheDocument();
    expect(screen.getByText('Total templates').closest('[data-testid="stat-card-body"]')).toHaveTextContent('2');
  });

  // The server gives 500 at the most and no total: the cards wrote "500" for a network with more.
  it('says that the list is cut when the server gave as many as it can', async () => {
    const many = [templates[0], ...Array.from({ length: 499 }, (_, i) => template(`x-${i}`, `Template ${i}`, 'site', 'site-1'))];
    vi.mocked(enterpriseApi.listTemplates).mockResolvedValue({ data: many } as never);
    await renderPage();
    const card = (title: string) => screen.getByText(title).closest('[data-testid="stat-card-body"]');
    expect(card('Total templates')).toHaveTextContent('500+');
    expect(card('Site / device')).toHaveTextContent('499+');
    expect(screen.getByText(/Showing the first 500\. There may be more\./)).toBeInTheDocument();
  });

  it('writes no plus and no note for a list that is whole', async () => {
    await renderPage();
    expect(screen.getByText('Total templates').closest('[data-testid="stat-card-body"]')).not.toHaveTextContent('+');
    expect(screen.queryByText(/There may be more/)).not.toBeInTheDocument();
  });

  it('asks for no target for the organization, and for a site by its name', async () => {
    const user = await renderPage();
    await user.click(screen.getByRole('button', { name: 'New template' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).queryByLabelText(/Scope ID/i)).not.toBeInTheDocument();
    await user.type(within(dialog).getByRole('textbox', { name: /Name/ }), 'Edge');
    await user.click(within(dialog).getByRole('combobox', { name: 'Scope' }));
    await user.click(await screen.findByRole('option', { name: 'Site' }));
    // A target is needed: nothing is sent without one.
    await user.click(within(dialog).getByRole('button', { name: /Create/ }));
    expect(await within(dialog).findByText('Choose what the template is for')).toBeInTheDocument();
    expect(enterpriseApi.createTemplate).not.toHaveBeenCalled();
    await user.click(await within(dialog).findByRole('combobox', { name: 'Site' }));
    await user.click(await screen.findByRole('option', { name: 'HQ Campus' }));
    await user.click(within(dialog).getByRole('button', { name: /Create/ }));
    await waitFor(() => expect(enterpriseApi.createTemplate).toHaveBeenCalledTimes(1));
    expect(vi.mocked(enterpriseApi.createTemplate).mock.calls[0][0]).toMatchObject({ scope: 'site', scope_id: 'site-1' });
  });

  it('sends no target when a site template becomes an organization one', async () => {
    const user = await renderPage();
    await user.click(screen.getByRole('button', { name: 'Edit HQ wireless' }));
    const dialog = await screen.findByRole('dialog');
    await user.click(within(dialog).getByRole('combobox', { name: 'Scope' }));
    await user.click(await screen.findByRole('option', { name: 'Organization' }));
    await user.click(within(dialog).getByRole('button', { name: /Save/ }));
    await waitFor(() => expect(enterpriseApi.updateTemplate).toHaveBeenCalledTimes(1));
    expect(vi.mocked(enterpriseApi.updateTemplate).mock.calls[0][1]).toMatchObject({ scope: 'organization', scope_id: null });
  });
});

it('offers no change to an account that may only look', async () => {
  const before = useAuthStore.getState().user;
  useAuthStore.setState({ user: { id: 'u-1', email: 'viewer@example.com', is_superuser: false, permissions: ['config:read'] } as unknown as User });
  try {
    const user = await renderPage();
    expect(screen.getByText('Your access lets you view this page, but not change anything on it.')).toBeInTheDocument();
    expect(screen.queryAllByRole('checkbox')).toHaveLength(0);
    for (const name of ['New template', 'Edit Org baseline', 'Delete Org baseline']) expect(screen.getByRole('button', { name })).toBeDisabled();
    await user.click(screen.getByRole('button', { name: 'View Org baseline' }));
    expect(await screen.findByRole('dialog')).toBeInTheDocument();
  } finally {
    useAuthStore.setState({ user: before });
  }
});

it('shows the device type of a stored template that is not one of the usual four', async () => {
  // The field was empty, as if the template had no type.
  vi.mocked(enterpriseApi.listTemplates).mockResolvedValue({ data: [{ ...templates[0], device_type: 'voip_phone' }] } as never);
  const user = await renderPage();
  await user.click(screen.getByRole('button', { name: /^Edit/ }));
  const dialog = await screen.findByRole('dialog');
  expect(within(dialog).getByRole('combobox', { name: 'Device type' })).toHaveTextContent(/phone/i);
});
