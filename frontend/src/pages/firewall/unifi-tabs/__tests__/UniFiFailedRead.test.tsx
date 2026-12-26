// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A UniFi tab whose list could not be read said so, and right under it "No …" with a 0 beside the title; while the
 * list was on its way the title said 0 too. A count and "none" are for an answer the controller gave.
 */
import type { ComponentType } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';

import { UniFiClientsTab } from '../UniFiClientsTab';
import { UniFiDevicesTab } from '../UniFiDevicesTab';
import { UniFiDnsTab } from '../UniFiDnsTab';
import { UniFiFirewallTab } from '../UniFiFirewallTab';
import { UniFiHotspotTab } from '../UniFiHotspotTab';
import { UniFiNetworksTab } from '../UniFiNetworksTab';
import { UniFiPortProfilesTab } from '../UniFiPortProfilesTab';
import { UniFiRadiosTab } from '../UniFiRadiosTab';
import { UniFiRadiusTab } from '../UniFiRadiusTab';
import { UniFiRoutingTab } from '../UniFiRoutingTab';
import { UniFiSwitchTab } from '../UniFiSwitchTab';
import { UniFiTrafficTab } from '../UniFiTrafficTab';
import { UniFiVpnTab } from '../UniFiVpnTab';
import { UniFiWlanGroupsTab } from '../UniFiWlanGroupsTab';
import { UniFiWlansTab } from '../UniFiWlansTab';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api/client', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api/client')>('@/lib/api/client');
  return { ...actual, api: { ...actual.api, get: vi.fn(), post: vi.fn() } };
});

type TabProps = { controllerId: string; site: string; isActive: boolean };
const props: TabProps = { controllerId: '5b6c7d8e-9f0a-4b1c-8d2e-3f4a5b6c7d8e', site: 'default', isActive: true };

const TABS: [string, ComponentType<TabProps>][] = [
  ['clients', UniFiClientsTab], ['devices', UniFiDevicesTab], ['dns', UniFiDnsTab], ['firewall', UniFiFirewallTab],
  ['hotspot', UniFiHotspotTab], ['networks', UniFiNetworksTab], ['port profiles', UniFiPortProfilesTab],
  ['radios', UniFiRadiosTab], ['radius', UniFiRadiusTab], ['routing', UniFiRoutingTab], ['switch', UniFiSwitchTab],
  ['traffic', UniFiTrafficTab], ['vpn', UniFiVpnTab], ['wlan groups', UniFiWlanGroupsTab], ['wlans', UniFiWlansTab],
];

const title = () => screen.getByRole('button', { name: 'Refresh' }).previousElementSibling as HTMLElement;

beforeEach(() => { vi.clearAllMocks(); });

describe.each(TABS)('UniFi %s tab', (_name, Tab) => {
  it('after a failed read names the failure, and neither "none" nor 0', async () => {
    vi.mocked(api.get).mockRejectedValue(new Error('The controller did not answer'));
    renderWithProviders(<Tab {...props} />);
    expect(await screen.findByText(/The controller did not answer/)).toBeInTheDocument();
    expect(within(title()).queryByText('0')).toBeNull();
    expect(screen.queryByText(/^(No|Nothing) /)).toBeNull();
  });

  it('counts nothing while the list is on its way, and 0 once the controller said so', async () => {
    let arrive: (v: never) => void = () => {};
    vi.mocked(api.get).mockReturnValue(new Promise((r) => { arrive = r; }) as never);
    renderWithProviders(<Tab {...props} />);
    expect(within(title()).queryByText('0')).toBeNull();
    arrive({ data: { items: [], total: 0 } } as never);
    expect(await within(title()).findByText('0')).toBeInTheDocument();
  });
});
