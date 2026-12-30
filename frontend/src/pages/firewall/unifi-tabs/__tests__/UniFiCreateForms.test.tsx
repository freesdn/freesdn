// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * UniFi creates the controller cannot take from a name alone (lab Network 11.1.61) are refused when staged (422).
 * The tabs offered them anyway: firewall policies, NAT and legacy rules, traffic rules and routes, dynamic DNS and
 * VPNs (with a type list the controller does not have). Those now say to create them on the UniFi console; a
 * firewall group sends the type it needs; zones, QoS rules and static DNS keep their create.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import { UniFiFirewallTab } from '../UniFiFirewallTab';
import { UniFiTrafficTab } from '../UniFiTrafficTab';
import { UniFiDnsTab } from '../UniFiDnsTab';
import { UniFiRoutingTab } from '../UniFiRoutingTab';
import { UniFiVpnTab } from '../UniFiVpnTab';
import { UniFiClientsTab } from '../UniFiClientsTab';
import { UniFiDevicesTab } from '../UniFiDevicesTab';
import { UniFiRadiosTab } from '../UniFiRadiosTab';
import { UniFiSwitchTab } from '../UniFiSwitchTab';
import { UniFiWlansTab } from '../UniFiWlansTab';
import { UniFiWlanGroupsTab } from '../UniFiWlanGroupsTab';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api/client', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api/client')>('@/lib/api/client');
  return { ...actual, api: { ...actual.api, get: vi.fn(), post: vi.fn() } };
});

const CID = '5b6c7d8e-9f0a-4b1c-8d2e-3f4a5b6c7d8e';
const props = { controllerId: CID, site: 'default', isActive: true };

beforeEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  sessionStorage.clear();
  vi.mocked(api.get).mockResolvedValue({ data: { items: [], total: 0 } } as never);
  vi.mocked(api.post).mockResolvedValue({ data: { staged: true } } as never);
});

async function pick(user: ReturnType<typeof userEvent.setup>, select: string, option: string) {
  await user.click(screen.getByRole('combobox', { name: select }));
  await user.click(await screen.findByRole('option', { name: option }));
}

describe('UniFi radios tab', () => {
  it('stages the channel and power that were typed, not the number a text begins with', async () => {
    const user = userEvent.setup();
    renderWithProviders(<UniFiRadiosTab {...props} />);
    await user.click(await screen.findByLabelText('AP MAC'));
    await user.paste('02:00:00:00:00:01');
    const channel = screen.getByLabelText('Channel');
    await user.type(channel, '36abc');
    expect(screen.getByText(/Enter auto or a channel number/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Stage update' })).toBeDisabled();
    await user.clear(channel);
    await user.type(channel, 'Auto');
    await user.type(screen.getByLabelText('TX power (dBm)'), '20');
    await user.click(screen.getByRole('button', { name: 'Stage update' }));
    await user.click(await screen.findByRole('button', { name: 'Stage' }));
    await waitFor(() => expect(api.post).toHaveBeenCalledTimes(1));
    expect(vi.mocked(api.post).mock.calls[0][1]).toMatchObject({ payload: { channel: 'auto', tx_power: 20 } });
  });
});

describe('the forms that change an access point, a switch or a wireless network', () => {
  const ap = (n: number, name: string) => ({ mac: `02:00:00:00:00:0${n}`, name, radio_table: [{ radio: 'ng', channel: 6, ht: 20, tx_power_mode: 'auto' }] });

  it('stages no radio change that changes nothing', async () => {
    const user = userEvent.setup();
    renderWithProviders(<UniFiRadiosTab {...props} />);
    await user.click(await screen.findByLabelText('AP MAC'));
    await user.paste('02:00:00:00:00:01');
    // The server took it, and applying it reported a change that was none.
    expect(screen.getByRole('button', { name: 'Stage update' })).toBeDisabled();
    await user.type(screen.getByLabelText('Channel'), '11');
    expect(screen.getByRole('button', { name: 'Stage update' })).toBeEnabled();
  });

  it('Select names its access point and goes to the form, which stands above the list', async () => {
    vi.mocked(api.get).mockResolvedValue({ data: { items: [ap(1, 'Lobby'), ap(2, 'Kitchen')], total: 2 } } as never);
    const user = userEvent.setup();
    renderWithProviders(<UniFiRadiosTab {...props} />);
    await user.click(await screen.findByRole('button', { name: 'Select: Kitchen' }));
    expect(screen.getByLabelText('AP MAC')).toHaveValue('02:00:00:00:00:02');
    expect(screen.getByLabelText('Channel')).toHaveFocus();
    expect(screen.getAllByText('2.4 GHz (ng) · ch 6 · 20 MHz · auto')).toHaveLength(2);
  });

  it('a switch: Select names it, a port says that it is up, and a pasted MAC is staged without its spaces', async () => {
    vi.mocked(api.get).mockResolvedValue({ data: { items: [{ mac: '02:00:00:00:00:03', name: 'Rack', port_table: [{ port_idx: 1, up: true }, { port_idx: 2, up: false }] }], total: 1 } } as never);
    const user = userEvent.setup();
    renderWithProviders(<UniFiSwitchTab {...props} />);
    await user.click(await screen.findByRole('button', { name: 'Select: Rack' }));
    expect(screen.getByLabelText('Port')).toHaveFocus();
    // Green or grey was the only sign.
    expect(screen.getByTitle('Up')).toHaveTextContent('1');
    expect(screen.getByTitle('Down')).toHaveTextContent('2');
    const mac = screen.getByLabelText('Switch MAC');
    await user.clear(mac);
    await user.type(mac, ' 02:00:00:00:00:03 ');
    await user.click(screen.getByRole('button', { name: 'Stage PoE' }));
    await user.click(await screen.findByRole('button', { name: 'Stage' }));
    await waitFor(() => expect(api.post).toHaveBeenCalledTimes(1));
    expect(vi.mocked(api.post).mock.calls[0][1]).toMatchObject({ target_id: '02:00:00:00:00:03', payload: { mac: '02:00:00:00:00:03' } });
  });

  it('a device: the PoE question names the port, a pasted MAC is staged without its spaces, and the row buttons name their row', async () => {
    vi.mocked(api.get).mockResolvedValue({ data: { items: [{ mac: '02:00:00:00:00:04', name: 'Attic AP' }, { mac: '02:00:00:00:00:05', name: 'Rack', disabled: true }], total: 2 } } as never);
    const user = userEvent.setup();
    renderWithProviders(<UniFiDevicesTab {...props} />);
    for (const name of ['Restart: Attic AP', 'Disable: Attic AP', 'Restart: Rack', 'Enable: Rack']) expect(await screen.findByRole('button', { name })).toBeInTheDocument();
    await user.type(screen.getByRole('textbox', { name: /MAC/ }), ' 02:00:00:00:00:05 ');
    await user.click(screen.getByRole('combobox', { name: 'PoE mode' }));
    await user.click(await screen.findByRole('option', { name: 'off' }));
    await user.click(screen.getByRole('button', { name: 'Stage PoE' }));
    expect(await screen.findByRole('alertdialog')).toHaveTextContent('the change for port 1 of 02:00:00:00:00:05 to Pending changes');
    await user.click(screen.getByRole('button', { name: 'Stage' }));
    await waitFor(() => expect(api.post).toHaveBeenCalledTimes(1));
    expect(vi.mocked(api.post).mock.calls[0][1]).toMatchObject({ target_id: '02:00:00:00:00:05', payload: { port_idx: 1, mode: 'off' } });
  }, 20_000);

  it('a client: the buttons of a row name it', async () => {
    vi.mocked(api.get).mockResolvedValue({ data: { items: [{ mac: '02:00:00:00:00:06', name: 'Till' }, { mac: '02:00:00:00:00:07', hostname: 'camera', blocked: true }], total: 2 } } as never);
    renderWithProviders(<UniFiClientsTab {...props} />);
    for (const name of ['Block: Till', 'Reconnect: Till', 'Forget: Till', 'Unblock: camera', 'Forget: camera']) expect(await screen.findByRole('button', { name })).toBeInTheDocument();
  });

  it('a wireless network: the switch in a row names it, and a pasted ID is staged without its spaces', async () => {
    vi.mocked(api.get).mockResolvedValue({ data: { items: [{ _id: 'w1', name: 'Guests', enabled: true }, { _id: 'w2', name: 'Staff', enabled: false }], total: 2 } } as never);
    const user = userEvent.setup();
    renderWithProviders(<UniFiWlansTab {...props} />);
    expect(await screen.findByRole('button', { name: 'Disable: Guests' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Enable: Staff' })).toBeInTheDocument();
    await user.type(screen.getByRole('textbox'), ' w9 ');
    await user.click(screen.getByRole('button', { name: 'Stage disable' }));
    await user.click(await screen.findByRole('button', { name: 'Stage' }));
    await waitFor(() => expect(api.post).toHaveBeenCalledTimes(1));
    expect(vi.mocked(api.post).mock.calls[0][1]).toMatchObject({ target_id: 'w9' });
  });
});

describe('UniFi firewall tab', () => {
  it('offers no policy create and says where to make one', async () => {
    renderWithProviders(<UniFiFirewallTab {...props} />);
    expect(await screen.findByRole('note')).toHaveTextContent(/A policy needs settings .* UniFi console/);
    expect(screen.queryByRole('button', { name: /Stage create/ })).toBeNull();
  });

  it('stages a group with its type', async () => {
    const user = userEvent.setup();
    renderWithProviders(<UniFiFirewallTab {...props} />);
    await pick(user, 'View', 'Groups');
    await user.type(await screen.findByLabelText('Name'), 'Branch printers');
    await pick(user, 'Group type', 'Ports');
    await user.click(screen.getByRole('button', { name: /Stage create/ }));
    await user.click(await screen.findByRole('button', { name: 'Stage' }));
    await waitFor(() => expect(api.post).toHaveBeenCalledTimes(1));
    const [url, body] = vi.mocked(api.post).mock.calls[0];
    expect(url).toContain('/changes/unifi.firewall.create_group');
    expect(body).toEqual({ payload: { site: 'default', name: 'Branch printers', group_type: 'port-group' } });
  });

  // The names in the reply are those of the lab controller (Network 11.1.61); the page expected others, so it showed
  // every zone as "(unnamed)" and no pair at all.
  it('shows the zone matrix by the names the controller uses, and calls a pair denied only when it says so', async () => {
    vi.mocked(api.get).mockResolvedValue({ data: { items: [
      { _id: 'z1', name: 'Internal', zone_key: 'internal', data: [
        { _id: 'z1', action: 'ALLOW', policy_count: 0 }, { _id: 'z2', action: 'block', policy_count: 1 },
        { _id: 'z3', action: 'custom_rules', policy_count: 4 }, { _id: 'z9', action: 'BLOCK' },
      ] },
      { _id: 'z2', name: 'Guest', zone_key: 'guest', data: [] },
      { _id: 'z3', zone_key: 'hotspot' },
    ] } } as never);
    const user = userEvent.setup();
    renderWithProviders(<UniFiFirewallTab {...props} />);
    await pick(user, 'View', 'Zone matrix (read-only)');
    expect(await screen.findByText('Internal: allow')).toBeInTheDocument();
    expect(screen.getByText('Guest: deny · 1 policy')).toBeInTheDocument();
    expect(screen.getByText('hotspot: Custom rules · 4 policies')).toBeInTheDocument();
    // A zone that is not in the list keeps its ID.
    expect(screen.getByText('z9: deny')).toBeInTheDocument();
    expect(screen.getByText('Guest')).toBeInTheDocument();
    expect(screen.queryByText('(unnamed)')).toBeNull();
  });
});

describe('UniFi lists', () => {
  it('say where a static route goes, by the names the controller uses', async () => {
    vi.mocked(api.get).mockResolvedValue({ data: { items: [{
      _id: 'r1', name: 'to-branch', type: 'static-route', 'static-route_type': 'nexthop-route',
      'static-route_network': '198.51.100.0/24', 'static-route_nexthop': '192.0.2.1', enabled: true,
    }] } } as never);
    renderWithProviders(<UniFiRoutingTab {...props} />);
    expect(await screen.findByText(/198\.51\.100\.0\/24 → 192\.0\.2\.1/)).toBeInTheDocument();
  });

  it('do not say that no SSID uses a WLAN group when the controller did not tell', async () => {
    vi.mocked(api.get).mockResolvedValue({ data: { items: [{ _id: 'g1', name: 'Default' }, { _id: 'g2', name: 'Branch', wlan_ids: ['w1'] }] } } as never);
    renderWithProviders(<UniFiWlanGroupsTab {...props} />);
    expect(await screen.findByText(/1 SSID/)).toBeInTheDocument();
    expect(screen.queryByText(/0 SSIDs/)).toBeNull();
  });
});

describe('UniFi traffic tab', () => {
  it('offers no traffic rule create', async () => {
    renderWithProviders(<UniFiTrafficTab {...props} />);
    expect(await screen.findByRole('note')).toHaveTextContent(/UniFi console/);
    expect(screen.queryByRole('button', { name: /Stage create/ })).toBeNull();
  });
});

describe('UniFi DNS tab', () => {
  it('keeps the static create and offers no dynamic DNS create', async () => {
    const user = userEvent.setup();
    renderWithProviders(<UniFiDnsTab {...props} />);
    expect(await screen.findByRole('button', { name: /Stage create/ })).toBeInTheDocument();
    await pick(user, 'Kind', 'Dynamic DNS');
    expect(screen.getByRole('note')).toHaveTextContent(/login and password/);
    expect(screen.queryByRole('button', { name: /Stage create/ })).toBeNull();
  });
});

describe('UniFi VPN tab', () => {
  it('offers no VPN create', async () => {
    renderWithProviders(<UniFiVpnTab {...props} />);
    expect(await screen.findByRole('note')).toHaveTextContent(/Create VPNs on the UniFi console/);
    expect(screen.queryByRole('button', { name: /Stage create/ })).toBeNull();
    expect(screen.queryByRole('combobox', { name: 'VPN type' })).toBeNull();
  });
});
