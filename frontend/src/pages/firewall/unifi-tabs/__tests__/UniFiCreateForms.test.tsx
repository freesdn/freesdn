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
import { UniFiVpnTab } from '../UniFiVpnTab';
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
