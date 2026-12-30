// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** ControllersStep: what is sent when a controller is tested, probed and added. */
import { describe, it, expect, beforeEach, vi, type Mock } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { ControllersStep } from '@/pages/setup/steps/ControllersStep';
import { useSetupStore } from '@/stores/setupStore';
import { setupApi, type ControllerType } from '@/lib/setup-api';
import { sitesApi } from '@/lib/api';
import { fillIn, renderWithProviders } from '@/test-utils';

// Whole pages: the first render takes longer than 5 s on a busy machine.
vi.setConfig({ testTimeout: 20_000 });

vi.mock('@/lib/setup-api', () => ({
  setupApi: { getControllerTypes: vi.fn(), testController: vi.fn(), addController: vi.fn(), probeRemoteSites: vi.fn() },
}));

const api = setupApi as unknown as Record<'getControllerTypes' | 'testController' | 'addController' | 'probeRemoteSites', Mock>;
const SITE = '22222222-2222-4222-8222-222222222222';
const type = (adapter_id: string, name: string) => ({ adapter_id, name, vendor: name, description: '', requires_controller: true }) as ControllerType;

beforeEach(() => {
  useSetupStore.getState().reset();
  useSetupStore.setState({ siteId: SITE });
  Object.values(api).forEach((mock) => mock.mockReset());
  api.getControllerTypes.mockResolvedValue([type('omada', 'TP-Link Omada'), type('mikrotik', 'MikroTik RouterOS')]);
  api.testController.mockResolvedValue({ success: true, adapter_id: 'x', host: 'x', devices_found: 2 });
  api.addController.mockResolvedValue({ success: true, controller_id: 'c1' });
  api.probeRemoteSites.mockResolvedValue({ remote_sites: [], freesdn_sites: [] });
  vi.spyOn(sitesApi, 'getAll').mockResolvedValue({ data: { items: [{ id: SITE, name: 'Main site' }], total: 1 } } as never);
});

async function fillForm(name: RegExp, host: string) {
  const user = userEvent.setup();
  renderWithProviders(<ControllersStep onNext={vi.fn()} onPrevious={vi.fn()} />);
  await user.click(await screen.findByRole('button', { name: /add controller/i }));
  await user.click(screen.getByRole('combobox', { name: /controller type/i }));
  await user.click(await screen.findByRole('option', { name }));
  await fillIn(user, screen.getByLabelText(/display name/i), 'Edge');
  await fillIn(user, screen.getByLabelText(/host\/url/i), host);
  await fillIn(user, screen.getByLabelText(/username/i), 'reader');
  await fillIn(user, screen.getByLabelText(/password/i), 'made-up');
  await user.click(screen.getByRole('button', { name: /test connection/i }));
  await waitFor(() => expect(api.testController).toHaveBeenCalledTimes(1));
  return user;
}

describe('ControllersStep', () => {
  it('asks for the controller types again when the form is opened after a failed read', async () => {
    api.getControllerTypes.mockReset().mockRejectedValueOnce(new Error('down')).mockResolvedValue([type('mikrotik', 'MikroTik RouterOS')]);
    const user = userEvent.setup();
    renderWithProviders(<ControllersStep onNext={vi.fn()} onPrevious={vi.fn()} />);
    await user.click(await screen.findByRole('button', { name: /add controller/i }));
    await waitFor(() => expect(api.getControllerTypes).toHaveBeenCalledTimes(2));
    await user.click(screen.getByRole('combobox', { name: /controller type/i }));
    expect(await screen.findByRole('option', { name: /mikrotik/i })).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('tests without a site and adds the controller to the site made by the wizard', async () => {
    const user = await fillForm(/mikrotik/i, '192.0.2.1');
    // The server takes a UUID or nothing: an empty text is refused with 422.
    expect(api.testController.mock.calls[0][0]).not.toHaveProperty('site_id');

    const add = screen.getByRole('button', { name: /add controller/i });
    await waitFor(() => expect(add).toBeEnabled());
    await user.click(add);
    await waitFor(() => expect(api.addController).toHaveBeenCalledTimes(1));
    expect(api.addController.mock.calls[0][0]).toMatchObject({ site_id: SITE, host: '192.0.2.1' });
  });

  it('asks for the name before it tests, because the server refuses an empty one', async () => {
    const user = userEvent.setup();
    renderWithProviders(<ControllersStep onNext={vi.fn()} onPrevious={vi.fn()} />);
    await user.click(await screen.findByRole('button', { name: /add controller/i }));
    await user.click(screen.getByRole('combobox', { name: /controller type/i }));
    await user.click(await screen.findByRole('option', { name: /mikrotik/i }));
    await fillIn(user, screen.getByLabelText(/host\/url/i), '192.0.2.1');
    await fillIn(user, screen.getByLabelText(/username/i), 'reader');
    await fillIn(user, screen.getByLabelText(/password/i), 'made-up');
    await user.click(screen.getByRole('button', { name: /test connection/i }));
    expect(await screen.findByText('Please fill in all required fields')).toBeInTheDocument();
    expect(api.testController).not.toHaveBeenCalled();
  });

  it('does not ask for a site ID', async () => {
    await fillForm(/mikrotik/i, '192.0.2.1');
    expect(screen.queryByLabelText(/site id/i)).not.toBeInTheDocument();
  });

  it.each([
    ['192.0.2.1', '192.0.2.1', 8043],
    ['https://192.0.2.1:8443/', '192.0.2.1', 8443],
    ['omada.example:29443', 'omada.example', 29443],
  ])('asks the controller for its sites where it was tested (%s)', async (typed, host, port) => {
    const user = await fillForm(/omada/i, typed);
    const next = screen.getByRole('button', { name: /bind sites/i });
    await waitFor(() => expect(next).toBeEnabled());
    await user.click(next);
    await waitFor(() => expect(api.probeRemoteSites).toHaveBeenCalledTimes(1));
    expect(api.probeRemoteSites.mock.calls[0][0]).toMatchObject({ host, port });

    await user.click(await screen.findByRole('button', { name: /add controller/i }));
    await waitFor(() => expect(api.addController).toHaveBeenCalledTimes(1));
    expect(api.addController.mock.calls[0][0]).toMatchObject({ host, port, site_id: SITE });
  });

  it('shows why the sites could not be read after a good test', async () => {
    api.probeRemoteSites.mockRejectedValue({ response: { status: 502, data: { detail: 'The controller refused the connection' } } });
    const user = await fillForm(/omada/i, '192.0.2.1');
    const next = screen.getByRole('button', { name: /bind sites/i });
    await waitFor(() => expect(next).toBeEnabled());
    await user.click(next);
    expect(await screen.findByText(/the controller refused the connection/i)).toBeInTheDocument();
  });
});

it('does not say that none was added when the step is opened again', async () => {
  useSetupStore.setState({ controllersAdded: 1, totalDevices: 2 });
  renderWithProviders(<ControllersStep onNext={vi.fn()} onPrevious={vi.fn()} />);
  expect(await screen.findByText('Add another controller?')).toBeInTheDocument();
  expect(screen.queryByText('No controllers added yet')).not.toBeInTheDocument();
  expect(screen.getByRole('button', { name: /continue/i })).toBeInTheDocument();
});
