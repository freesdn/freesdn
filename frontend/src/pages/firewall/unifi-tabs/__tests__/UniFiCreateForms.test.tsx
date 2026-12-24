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
import { UniFiRadiosTab } from '../UniFiRadiosTab';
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
    await user.type(await screen.findByLabelText('AP MAC'), '02:00:00:00:00:01');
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

  it('calls a pair of zones denied only when the controller says so', async () => {
    vi.mocked(api.get).mockResolvedValue({ data: { items: [{
      zone: 'Internal', zone_id: 'z1', cells: [
        { to_zone: 'External', action: 'ALLOW' }, { to_zone: 'Guest', action: 'block' },
        { to_zone: 'Hotspot', action: 'custom_rules' }, { to_zone: 'VPN', allowed: false },
      ],
    }] } } as never);
    const user = userEvent.setup();
    renderWithProviders(<UniFiFirewallTab {...props} />);
    await pick(user, 'View', 'Zone matrix (read-only)');
    expect(await screen.findByText('External: allow')).toBeInTheDocument();
    expect(screen.getByText('Guest: deny')).toBeInTheDocument();
    expect(screen.getByText('Hotspot: Custom rules')).toBeInTheDocument();
    expect(screen.getByText('VPN: deny')).toBeInTheDocument();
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
