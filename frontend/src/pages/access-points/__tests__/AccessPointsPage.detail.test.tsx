// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The access point page. A failed read showed as "no clients", 0% and "Disabled"; actions that worked said nothing; a
 * rename the controller refused looked done and the title kept the old name; client link rates were 1000 times too
 * small; and values the server does not know showed as "null" or as fact.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { act, configure, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import AccessPointsPage from '../AccessPointsPage';
import { accessPointsApi } from '@/lib/api';
import { controllersApi } from '@/lib/api/controllers';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import { useAuthStore } from '@/stores/authStore';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    accessPointsApi: Object.fromEntries(Object.keys(actual.accessPointsApi).map((k) => [k, vi.fn()])),
  };
});
vi.mock('@/lib/api/controllers', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api/controllers')>('@/lib/api/controllers');
  return { ...actual, controllersApi: { ...actual.controllersApi, getRadioSettings: vi.fn() } };
});

configure({ asyncUtilTimeout: 5000 });
const aps = vi.mocked(accessPointsApi);

const AP = {
  id: '1', name: 'Lobby', model: 'EAP670', vendor: 'omada', mac_address: 'aa:bb:cc:00:00:01', ip_address: '10.0.0.1',
  site_id: 's1', site_name: 'HQ', controller_id: 'c1', status: 'online', firmware_version: '1.0', clients: 2,
  uptime: 7200, cpu_usage: 11, memory_usage: 22, mesh_enabled: false, led_enabled: true, update_available: false,
  radios: [{ band: '2g', channel: 3, channel_width: 40, tx_power: 20, clients: 1 }],
};
const DETAIL = { ...AP, ssid_overrides: [], lan_port_vlan_enabled: false, lan_port_vlan_id: null, lan_port_poe_enabled: null };

beforeEach(() => {
  vi.clearAllMocks();
  aps.listAccessPoints.mockResolvedValue({ data: { items: [AP] } } as never);
  aps.getAccessPoint.mockResolvedValue({ data: DETAIL } as never);
  aps.getClients.mockResolvedValue({ data: [] } as never);
  for (const action of ['reboot', 'locate', 'upgrade', 'forget', 'updateRadio'] as const) aps[action].mockResolvedValue({ data: { success: true } } as never);
});

const open = (tab = 'overview') =>
  renderWithProviders(<AccessPointsPage />, { initialPath: `/access-points/1/${tab}`, routePath: '/access-points/:deviceId?/:tab?' });

describe('access point: what could not be read', { timeout: 20_000 }, () => {
  it('shows the reason, no zeros and no switches when the detail read failed', async () => {
    aps.getAccessPoint.mockRejectedValue(new Error('Controller error'));
    open();
    expect(await screen.findByText(/Controller error/)).toBeInTheDocument();
    expect(document.body).not.toHaveTextContent('0%');
    expect(screen.queryByText('No SSID overrides reported')).toBeNull();
    expect(screen.getByRole('switch', { name: 'LED' })).toBeDisabled();
    expect(screen.getByRole('switch', { name: 'Mesh' })).toBeDisabled();
    expect(screen.queryByText('Disabled')).toBeNull();
  });

  it('shows the reason and a retry when the clients could not be read', async () => {
    aps.getClients.mockRejectedValue(new Error('Controller error'));
    open('clients');
    expect(await screen.findByText('Controller error')).toBeInTheDocument();
    expect(screen.queryByText(/No clients/)).toBeNull();
    expect(screen.getByRole('button', { name: /try again|retry/i })).toBeInTheDocument();
  });

  it('shows link rates in Mbps and a dash for what a client row lacks', async () => {
    aps.getClients.mockResolvedValue({ data: [
      { mac_address: 'm1', name: 'phone', ip_address: '10.0.0.9', ssid: 'Guest', band: '5g', signal: -50, rx_rate: 866700, tx_rate: 1200000, uptime: 60 },
      { mac_address: 'm2', name: null, band: null, signal: null, rx_rate: null, tx_rate: null, uptime: 60 },
    ] } as never);
    open('clients');
    const [phone, bare] = (await screen.findAllByRole('row')).slice(1);
    expect(phone).toHaveTextContent('866.7 Mbps');
    expect(phone).toHaveTextContent('1.2 Gbps');
    expect(bare).not.toHaveTextContent(/null|dBm|0 B/);
  });

  it('writes no "null" and no "up to date" that nobody checked', async () => {
    aps.listAccessPoints.mockResolvedValue({ data: { items: [{ ...AP, model: null, ip_address: null, radios: [{ band: '5g', channel: 36, channel_width: null, tx_power: null, clients: null }] }] } } as never);
    aps.getAccessPoint.mockResolvedValue({ data: { ...DETAIL, radios: [] , led_enabled: null } } as never);
    const { unmount } = open('radios');
    await screen.findByRole('heading', { name: 'Lobby' });
    expect(document.body).not.toHaveTextContent(/null/);
    unmount();
    open('config');
    expect(await screen.findByText('No update reported')).toBeInTheDocument();
    expect(screen.queryByText('Up to date')).toBeNull();
  });
});

describe('access point: radio values the server does not know', { timeout: 20_000 }, () => {
  it('shows a width in MHz, for a code of the controller too, and a dash for a code nobody knows', async () => {
    aps.getAccessPoint.mockResolvedValue({ data: { ...DETAIL, radios: [
      { band: '5g', channel: 36, channel_width: 5, tx_power: 20, clients: 0 }, { band: '6g', channel: 37, channel_width: 160, tx_power: 18, clients: 0 },
      { band: '2g', channel: 6, channel_width: 4, tx_power: 17, clients: 0 }, { band: '5g2', channel: 100, channel_width: 1, tx_power: 16, clients: 0 },
    ] } } as never);
    open('radios');
    expect(await screen.findByText(/37 • 160 MHz/)).toBeInTheDocument();
    expect(screen.getByText(/36 • 80 MHz • 20 dBm/)).toBeInTheDocument();
    expect(screen.getByText(/6 • 20\/40 MHz • 17 dBm/)).toBeInTheDocument();
    expect(screen.getByText(/100 • - • 16 dBm/)).toBeInTheDocument();
  });

  it('leaves an unknown channel empty in the radio dialog and sends only what was chosen', async () => {
    aps.getAccessPoint.mockResolvedValue({ data: { ...DETAIL, radios: [{ band: '5g', channel: null, channel_width: null, tx_power: null, clients: 0 }] } } as never);
    const user = userEvent.setup();
    open('radios');
    // The list's radio (2.4 GHz) stands there until the detail is read.
    await screen.findByText('5 GHz Radio');
    await user.click(screen.getByRole('button', { name: 'Configure' }));
    const dialog = await screen.findByRole('dialog');
    const channel = within(dialog).getByRole('combobox', { name: 'Channel' });
    expect(channel).toHaveTextContent('-');
    expect(within(dialog).getByRole('button', { name: 'Apply' })).toBeDisabled();
    await user.click(channel);
    await user.click(await screen.findByRole('option', { name: 'Auto' }));
    await user.click(within(dialog).getByRole('button', { name: 'Apply' }));
    await waitFor(() => expect(aps.updateRadio).toHaveBeenCalledWith('1', expect.any(String), { channel: 0 }));
  });
});

describe('access point: actions', { timeout: 20_000 }, () => {
  async function menu(item: RegExp) {
    const user = userEvent.setup();
    open();
    await user.click(await screen.findByRole('button', { name: 'More actions' }));
    await user.click(await screen.findByRole('menuitem', { name: item }));
    return user;
  }
  const rename = async () => {
    const user = await menu(/Rename/);
    const dialog = await screen.findByRole('dialog');
    await user.clear(within(dialog).getByRole('textbox'));
    await user.type(within(dialog).getByRole('textbox'), 'Entrance');
    aps.listAccessPoints.mockResolvedValue({ data: { items: [{ ...AP, name: 'Entrance' }] } } as never);
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
  };

  it('says that a reboot and a locate were sent', async () => {
    const user = await menu(/Reboot/);
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Reboot' }));
    expect(await screen.findByText('Reboot sent to Lobby')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'More actions' }));
    await user.click(await screen.findByRole('menuitem', { name: /Locate/ }));
    expect(await screen.findByText('Lobby is flashing its LED')).toBeInTheDocument();
  });

  it('shows the new name after a rename', async () => {
    aps.rename.mockResolvedValue({ data: { success: true, name: 'Entrance', controller_synced: true, controller_warning: null } } as never);
    await rename();
    expect(await screen.findByRole('heading', { name: 'Entrance' })).toBeInTheDocument();
    expect(await screen.findByText('Renamed to Entrance')).toBeInTheDocument();
  });

  it('says when the controller did not take the new name', async () => {
    aps.rename.mockResolvedValue({ data: { success: true, name: 'Entrance', controller_synced: false, controller_warning: 'read-only mode is on' } } as never);
    await rename();
    expect(await screen.findByText('Renamed in FreeSDN only')).toBeInTheDocument();
    expect(screen.getByText(/read-only mode is on/)).toBeInTheDocument();
  });
});

describe('access point: radios', { timeout: 20_000 }, () => {
  it('offers the channel in use and sends only what was changed', async () => {
    const user = userEvent.setup();
    open('radios');
    await user.click(await screen.findByRole('button', { name: 'Configure' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByRole('combobox', { name: 'Channel' })).toHaveTextContent('Channel 3');
    const apply = within(dialog).getByRole('button', { name: 'Apply' });
    expect(apply).toBeDisabled();
    await user.click(within(dialog).getByRole('combobox', { name: 'Channel' }));
    await user.click(await screen.findByRole('option', { name: 'Channel 6' }));
    await user.click(apply);
    await waitFor(() => expect(aps.updateRadio).toHaveBeenCalledTimes(1));
    expect(aps.updateRadio.mock.calls[0]).toEqual(['1', '2g', { channel: 6 }]);
    expect(await screen.findByText('Radio settings sent to Lobby')).toBeInTheDocument();
  });

  it('has no fast roaming switches: no controller answer or write knows them', async () => {
    vi.mocked(controllersApi.getRadioSettings).mockResolvedValue({ data: { '2g': { beaconInterval: 77 } } } as never);
    open('radio-settings');
    expect(await screen.findByText('77')).toBeInTheDocument();
    expect(screen.queryByRole('switch', { name: /802\.11/ })).toBeNull();
  });
});

describe('access point list', { timeout: 20_000 }, () => {
  it('offers to clear the filters when they hide everything, and names the bands', async () => {
    const user = userEvent.setup();
    renderWithProviders(<AccessPointsPage />, { initialPath: '/access-points', routePath: '/access-points/:deviceId?/:tab?' });
    expect(within(await screen.findByRole('table')).getByText(/2\.4 GHz Ch 3/)).toBeInTheDocument();
    await user.click(screen.getByRole('combobox', { name: 'Status' }));
    await user.click(await screen.findByRole('option', { name: 'Offline' }));
    expect(await screen.findByText('No results found')).toBeInTheDocument();
    expect(screen.queryByText(/discovery/i)).toBeNull();
  });
});

it('offers an account only what the server takes from it', { timeout: 30_000 }, async () => {
  const before = useAuthStore.getState().user;
  const user = userEvent.setup();
  const note = 'Your access lets you view this page, but not change anything on it.';
  try {
    useAuthStore.setState({ user: makeUser({ role: 'operator', is_org_admin: false, permissions: ['network:read', 'device:read'] }) });
    const page = open('config');
    expect(await screen.findByText(note)).toBeInTheDocument();
    await waitFor(() => expect(aps.getAccessPoint).toHaveBeenCalled());
    for (const name of ['Locate', 'Reboot', 'Re-Adopt']) expect(screen.getByRole('button', { name })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Refresh' })).toBeEnabled();
    page.unmount();
    // A site admin changes an access point, but its firmware has a permission of its own.
    useAuthStore.setState({ user: makeUser({ role: 'site_admin', is_org_admin: false, permissions: ['network:*', 'firmware:read'] }) });
    open('config');
    expect(await screen.findByRole('button', { name: 'Reboot' })).toBeEnabled();
    expect(screen.queryByText(note)).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'More actions' }));
    expect(await screen.findByRole('menuitem', { name: 'Upgrade firmware' })).toHaveAttribute('data-disabled');
    expect(screen.getByRole('menuitem', { name: 'Rename' })).not.toHaveAttribute('data-disabled');
  } finally {
    act(() => useAuthStore.setState({ user: before }));
  }
});
