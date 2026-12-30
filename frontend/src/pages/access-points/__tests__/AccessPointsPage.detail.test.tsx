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
import i18n from 'i18next';
import { I18nextProvider } from 'react-i18next';

import AccessPointsPage from '../AccessPointsPage';
import { accessPointsApi } from '@/lib/api';
import { controllersApi } from '@/lib/api/controllers';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import { useAuthStore } from '@/stores/authStore';
import es from '../../../../public/locales/es/accessPoints.json';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    accessPointsApi: Object.fromEntries(Object.keys(actual.accessPointsApi).map((k) => [k, vi.fn()])),
  };
});
vi.mock('@/lib/api/controllers', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api/controllers')>('@/lib/api/controllers');
  return { ...actual, controllersApi: { ...actual.controllersApi, getRadioSettings: vi.fn(), getRemoteSites: vi.fn(), getRogueAps: vi.fn(), getChannelUtilization: vi.fn() } };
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

  it('claims no missing location when the detail read failed', async () => {
    aps.getAccessPoint.mockRejectedValueOnce(new Error('Controller error'));
    const { unmount } = open('config');
    expect(await screen.findByText(/Controller error/)).toBeInTheDocument();
    expect(screen.queryByText('No location set')).toBeNull();
    unmount();
    open('config');
    expect(await screen.findByText('No location set')).toBeInTheDocument();
  });

  it('tells overrides that were not read from an access point without any, and stored values from live ones', async () => {
    aps.getAccessPoint.mockResolvedValue({ data: { ...DETAIL, ssid_overrides: null, is_live: false } } as never);
    const { unmount } = open();
    expect(await screen.findByText('The overrides were not read from the controller.')).toBeInTheDocument();
    expect(screen.getByText(/This is what FreeSDN has on record/)).toBeInTheDocument();
    expect(screen.queryByText('No SSID overrides reported')).toBeNull();
    unmount();
    aps.getAccessPoint.mockResolvedValue({ data: { ...DETAIL, is_live: true } } as never);
    open();
    expect(await screen.findByText('No SSID overrides reported')).toBeInTheDocument();
    expect(screen.queryByText(/on record/)).toBeNull();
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

// "Online" was blue here and green in the list this page opens from; degraded was grey.
it.each([['online', 'Online', 'text-success'], ['degraded', 'Degraded', 'text-warning'], ['offline', 'Offline', 'text-destructive']])(
  'gives the state in its header the colour of the list (%s)', async (status, text, tone) => {
    aps.listAccessPoints.mockResolvedValue({ data: { items: [{ ...AP, status }] } } as never);
    aps.getAccessPoint.mockResolvedValue({ data: { ...DETAIL, status } } as never);
    open();
    await screen.findByRole('heading', { level: 1, name: 'Lobby' });
    expect(screen.getAllByText(text)[0]).toHaveClass(tone);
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
    await screen.findByText('5 GHz radio');
    await user.click(screen.getByRole('button', { name: 'Configure 5 GHz radio' }));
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
    // One button per radio: each says which.
    await user.click(await screen.findByRole('button', { name: 'Configure 2.4 GHz radio' }));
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

  it.each([
    [2, 'Omada'], [1, null],
  ])('names the site of the controller the settings are from when it has several (%s)', async (count, shown) => {
    vi.mocked(controllersApi.getRadioSettings).mockResolvedValue({ data: { '2g': { beaconInterval: 77 } }, headers: { 'x-controller-site': 'site-1' } } as never);
    const sites = [{ id: 'site-1', name: 'Omada' }, { id: 'site-2', name: 'Branch' }].slice(0, count);
    vi.mocked(controllersApi.getRemoteSites).mockResolvedValue({ data: { remote_sites: sites } } as never);
    open('radio-settings');
    expect(await screen.findByText('77')).toBeInTheDocument();
    await waitFor(() => expect(controllersApi.getRemoteSites).toHaveBeenCalled());
    if (shown) expect(await screen.findByText(/settings of “Omada”/)).toBeInTheDocument();
    else expect(screen.queryByText(/several sites/)).toBeNull();
  });

  it('says that there are no radio settings when the server sends none', async () => {
    vi.mocked(controllersApi.getRadioSettings).mockResolvedValue({ data: {} } as never);
    open('radio-settings');
    expect(await screen.findByText('No radio settings')).toBeInTheDocument();
  });

  it('gives the server’s reason when it refuses the site-wide settings, and asks for no site', async () => {
    const detail = "This controller's live data cannot be confined to your granted site; an operator must map the controller's sites";
    vi.mocked(controllersApi.getRadioSettings).mockRejectedValue(Object.assign(new Error('403'), { isAxiosError: true, response: { status: 403, data: { detail } } }));
    open('radio-settings');
    expect(await screen.findByText(detail)).toBeInTheDocument();
    expect(controllersApi.getRemoteSites).not.toHaveBeenCalled();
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
    for (const name of ['Locate', 'Reboot']) expect(screen.getByRole('button', { name })).toBeDisabled();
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
    // The page has no view-only note for this account, so the menu says why one entry is grey.
    expect(within(screen.getByRole('menu')).getByText('Your access does not include the actions that are off.')).toBeInTheDocument();
  } finally {
    act(() => useAuthStore.setState({ user: before }));
  }
});

describe('adoption of an access point', () => {
  const button = () => screen.queryByRole('button', { name: 'Adopt' });

  it('is offered only where the server takes it: one in use has no such button', async () => {
    aps.getAccessPoint.mockResolvedValue({ data: { ...DETAIL, can_be_adopted: false } } as never);
    open('config');
    expect(await screen.findByRole('button', { name: 'Reboot' })).toBeInTheDocument();
    await waitFor(() => expect(aps.getAccessPoint).toHaveBeenCalled());
    expect(button()).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /re-adopt/i })).not.toBeInTheDocument();
  });

  it('is sent, and the access point is read again', async () => {
    const user = userEvent.setup();
    aps.getAccessPoint.mockResolvedValue({ data: { ...DETAIL, can_be_adopted: true } } as never);
    aps.adopt.mockImplementation(async () => {
      aps.getAccessPoint.mockResolvedValue({ data: { ...DETAIL, can_be_adopted: false } } as never);
      return { data: { success: true } } as never;
    });
    open('config');
    await user.click(await screen.findByRole('button', { name: 'Adopt' }));
    await waitFor(() => expect(button()).not.toBeInTheDocument());
    expect(aps.adopt.mock.calls).toEqual([['1']]);
  });
});

describe('access point: channel values', { timeout: 20_000 }, () => {
  const row = (ap: string, utilization: number | null, clients: number | null) => ({
    ap_mac: ap, ap_name: ap, band: '5g', channel: 36, channel_width: 80, noise_floor_dbm: null,
    utilization_percent: utilization, interference_percent: null, client_count: clients,
  });

  it('shows a dash for a value the controller did not report, and leaves it out of the mean', async () => {
    vi.mocked(controllersApi.getChannelUtilization).mockResolvedValue({ data: [row('Hall', 60, 4), row('Yard', null, null)] } as never);
    open('rf-health');
    const cells = async (name: string) => within((await screen.findByRole('cell', { name })).closest('tr')!).getAllByRole('cell').map((c) => c.textContent);
    expect(await cells('Yard')).toEqual(['Yard', '5 GHz', '36', '80 MHz', '-', '-', '-', '-']);
    expect((await cells('Hall')).slice(4)).toEqual(['60%', '-', '-', '4']);
    // The card of the band: 60 % is the mean of what was reported (30 % with the missing one as 0), and no channel is idle.
    expect(screen.queryByText('30%')).toBeNull();
    expect(screen.queryByText('0%')).toBeNull();
  });
});

describe('access point: what its controller does not offer', { timeout: 20_000 }, () => {
  const reads = [
    ['rf-health', 'getChannelUtilization'], ['rogue-aps', 'getRogueAps'], ['radio-settings', 'getRadioSettings'],
  ] as const;
  const refused = (status: number, detail: string) => Object.assign(new Error(String(status)), { isAxiosError: true, response: { status, data: { detail } } });

  it.each(reads)('says so on the tab %s, with no error and no retry', async (tab, read) => {
    vi.mocked(controllersApi[read]).mockRejectedValue(refused(501, 'Operation not supported by omada controller'));
    open(tab);
    expect(await screen.findByText('FreeSDN cannot read this from this controller.')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).toBeNull();
    expect(screen.queryByRole('button', { name: /try again|retry/i })).toBeNull();
  });

  it('says so for the clients too', async () => {
    aps.getClients.mockRejectedValue(refused(501, 'This controller does not list the clients of an access point'));
    open('clients');
    expect(await screen.findByText('FreeSDN cannot read this from this controller.')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).toBeNull();
    expect(screen.queryByRole('button', { name: /try again|retry/i })).toBeNull();
    expect(screen.queryByText(/No clients/)).toBeNull();
  });

  it.each(reads)('keeps the error and the retry on the tab %s when the read failed', async (tab, read) => {
    vi.mocked(controllersApi[read]).mockRejectedValue(refused(502, 'Controller communication error'));
    open(tab);
    expect(await screen.findByRole('alert')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /try again|retry/i })).toBeInTheDocument();
    expect(screen.queryByText('FreeSDN cannot read this from this controller.')).toBeNull();
  });

  it.each(reads)('shows nothing of another access point’s controller on the tab %s when it has none', async (tab, read) => {
    const alone = { ...AP, id: '2', name: 'Annex', controller_id: null };
    aps.listAccessPoints.mockResolvedValue({ data: { items: [AP, alone] } } as never);
    aps.getAccessPoint.mockResolvedValue({ data: { ...DETAIL, ...alone } } as never);
    vi.mocked(controllersApi[read]).mockResolvedValue({ data: [] } as never);
    renderWithProviders(<AccessPointsPage />, { initialPath: `/access-points/2/${tab}`, routePath: '/access-points/:deviceId?/:tab?' });
    expect(await screen.findByText(/^No controller available for/)).toBeInTheDocument();
    expect(controllersApi[read]).not.toHaveBeenCalled();
  });
});

describe('access point: security of an SSID override', { timeout: 20_000 }, () => {
  it('is named in the reader’s language', async () => {
    const ssid = { index: 1, ssid: 'Lobby-guest', globalSsid: 'Guest', ssidEnable: true, supportBands: [0], vlanEnable: false };
    aps.getAccessPoint.mockResolvedValue({ data: { ...DETAIL, ssid_overrides: [{ ...ssid, security: 0 }, { ...ssid, index: 2, ssid: 'Lab', security: 99 }] } } as never);
    i18n.addResourceBundle('es', 'accessPoints', es);
    await i18n.changeLanguage('es');
    try {
      renderWithProviders(<I18nextProvider i18n={i18n}><AccessPointsPage /></I18nextProvider>, { initialPath: '/access-points/1/ssids', routePath: '/access-points/:deviceId?/:tab?' });
      expect((await screen.findByText('Lobby-guest')).closest('tr')).toHaveTextContent('Abierta');
      expect(screen.getByText('Lab').closest('tr')).toHaveTextContent('Desconocido');
    } finally {
      await i18n.changeLanguage('en');
    }
  });
});
