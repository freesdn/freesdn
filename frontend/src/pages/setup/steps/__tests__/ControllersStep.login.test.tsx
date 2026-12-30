// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The setup wizard offers OPNsense and TrueNAS, which take an API key, and asked for a username and password. */
import { beforeEach, describe, expect, it, vi, type Mock } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { ControllersStep } from '@/pages/setup/steps/ControllersStep';
import { useSetupStore } from '@/stores/setupStore';
import { setupApi, type ControllerType } from '@/lib/setup-api';
import { sitesApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

vi.setConfig({ testTimeout: 20_000 });
vi.mock('@/lib/setup-api', () => ({
  setupApi: { getControllerTypes: vi.fn(), testController: vi.fn(), addController: vi.fn(), probeRemoteSites: vi.fn() },
}));

const type = (adapter_id: string, name: string) => ({ adapter_id, name, vendor: name, description: '', requires_controller: true }) as ControllerType;

beforeEach(() => {
  useSetupStore.getState().reset();
  (setupApi.getControllerTypes as unknown as Mock).mockResolvedValue([type('omada', 'TP-Link Omada'), type('opnsense', 'OPNsense'), type('truenas', 'TrueNAS'), type('proxmox', 'Proxmox VE'), type('openwrt', 'OpenWrt'), type('hikvision', 'Hikvision'), type('onvif', 'ONVIF camera'), type('freepbx', 'FreePBX'), type('grandstream', 'Grandstream')]);
  vi.spyOn(sitesApi, 'getAll').mockResolvedValue({ data: { items: [], total: 0 } } as never);
});

describe('the login fields of the setup wizard', () => {
  it.each([
    ['OPNsense', /^API key \*/, /^API secret/, /System → Access → Users/],
    ['TrueNAS', /^API key owner/, /^API key \*/, /truenas_admin/],
    ['TP-Link Omada', /^Username/, /^Password/, /not your TP-Link ID/],
    ['Proxmox VE', /^Username/, /^Password/, /root for root@pam/],
    ['OpenWrt', /^Username/, /^Password/, /rpcd ACL/],
  ])('names what %s takes', async (name, first, second, hint) => {
    const user = userEvent.setup();
    renderWithProviders(<ControllersStep onNext={vi.fn()} onPrevious={vi.fn()} />);
    await user.click(await screen.findByRole('button', { name: /add controller/i }));
    await user.click(screen.getByRole('combobox', { name: /controller type/i }));
    await user.click(await screen.findByRole('option', { name: new RegExp(name) }));
    const field = await screen.findByLabelText(first);
    expect(screen.getByLabelText(second)).toHaveAttribute('type', 'password');
    expect(field).toHaveAccessibleDescription(hint);
  });

  /** The example was Omada's address for every vendor; port 8043 on an OPNsense answers nothing. */
  it.each([
    ['TP-Link Omada', 'https://192.168.1.1:8043'],
    ['Proxmox VE', 'https://192.168.1.1:8006'],
    ['OPNsense', 'https://192.168.1.1'],
  ])('shows an address of %s as the example', async (name, example) => {
    const user = userEvent.setup();
    renderWithProviders(<ControllersStep onNext={vi.fn()} onPrevious={vi.fn()} />);
    await user.click(await screen.findByRole('button', { name: /add controller/i }));
    await user.click(screen.getByRole('combobox', { name: /controller type/i }));
    await user.click(await screen.findByRole('option', { name: new RegExp(name) }));
    expect(await screen.findByLabelText(/^Host/)).toHaveAttribute('placeholder', example);
  });

  /** They were saved as controllers, which the Cameras and VoIP pages never read. */
  it('leaves cameras, phones and PBX systems to their own pages, and says so', async () => {
    const user = userEvent.setup();
    renderWithProviders(<ControllersStep onNext={vi.fn()} onPrevious={vi.fn()} />);
    await user.click(await screen.findByRole('button', { name: /add controller/i }));
    expect(screen.getByText(/Cameras, phones and PBX systems are added on their own pages/)).toBeInTheDocument();
    await user.click(screen.getByRole('combobox', { name: /controller type/i }));
    await screen.findByRole('option', { name: /OPNsense/ });
    expect(screen.getAllByRole('option')).toHaveLength(5);
  });

  it('says what to check after a refused login, in the words of the form', async () => {
    (setupApi.testController as unknown as Mock).mockResolvedValue({ success: false, adapter_id: 'opnsense', host: '198.51.100.1', error: 'Authentication failed. Verify your username and password are correct and the account has admin privileges.' });
    const user = userEvent.setup();
    renderWithProviders(<ControllersStep onNext={vi.fn()} onPrevious={vi.fn()} />);
    await user.click(await screen.findByRole('button', { name: /add controller/i }));
    await user.click(screen.getByRole('combobox', { name: /controller type/i }));
    await user.click(await screen.findByRole('option', { name: /OPNsense/ }));
    await user.type(await screen.findByLabelText(/^Display name/), 'Edge');
    await user.type(screen.getByLabelText(/^Host/), '198.51.100.1');
    await user.type(screen.getByLabelText(/^API key \*/), 'key');
    await user.type(screen.getByLabelText(/^API secret/), 'synthetic');
    await user.click(screen.getByRole('button', { name: /test connection/i }));
    expect(await screen.findByText(/Check the API key and its secret/)).toBeInTheDocument();
  });
});
