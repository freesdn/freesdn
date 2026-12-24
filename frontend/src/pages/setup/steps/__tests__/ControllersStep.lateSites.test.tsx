// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The sites of one Omada controller are not offered for the address of another one, typed while they were read. */
import { act, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api, sitesApi } from '@/lib/api';
import { ControllersStep } from '@/pages/setup/steps/ControllersStep';
import { useSetupStore } from '@/stores/setupStore';
import { fillIn, renderWithProviders } from '@/test-utils';

vi.setConfig({ testTimeout: 30_000 });

let answer: (reply: unknown) => void;
beforeEach(() => {
  useSetupStore.getState().reset();
  useSetupStore.setState({ siteId: '22222222-2222-4222-8222-222222222222' });
  vi.spyOn(sitesApi, 'getAll').mockResolvedValue({ data: { items: [], total: 0 } } as never);
  vi.spyOn(api, 'get').mockResolvedValue({ data: [{ adapter_id: 'omada', name: 'TP-Link Omada', vendor: 'TP-Link', description: '', requires_controller: true }] });
  vi.spyOn(api, 'post').mockImplementation(async (path) => {
    if (String(path).includes('probe-remote-sites')) return new Promise((resolve) => { answer = (data) => resolve({ data }); });
    return { data: { success: true, devices_found: 1 } };
  });
});
afterEach(() => vi.restoreAllMocks());

it('stays on the form when the address was changed while the sites were read', async () => {
  const user = userEvent.setup();
  renderWithProviders(<ControllersStep onNext={vi.fn()} onPrevious={vi.fn()} />);
  await user.click(await screen.findByRole('button', { name: /add controller/i }));
  await user.click(screen.getByRole('combobox', { name: /controller type/i }));
  await user.click(await screen.findByRole('option', { name: /omada/i }));
  await fillIn(user, screen.getByLabelText(/display name/i), 'Main');
  await fillIn(user, screen.getByLabelText(/host\/url/i), '192.0.2.7');
  await fillIn(user, screen.getByLabelText(/username/i), 'reader');
  await fillIn(user, screen.getByLabelText(/password/i), 'made-up');
  await user.click(screen.getByRole('button', { name: /test connection/i }));
  const next = await waitFor(() => {
    const button = document.querySelector('svg.lucide-map-pin')!.closest('button')!;
    expect(button).toBeEnabled();
    return button;
  });
  await user.click(next);
  await fillIn(user, screen.getByLabelText(/host\/url/i), '8');
  await act(async () => answer({ remote_sites: [{ id: 'a', name: 'Site of the first address' }], freesdn_sites: [] }));
  expect(screen.getByLabelText(/host\/url/i)).toHaveValue('192.0.2.78');
  expect(screen.queryByText('Site of the first address')).not.toBeInTheDocument();
});
