// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The Kea cards read keys the OPNsense adapter never sends: the lease MAC (`hwaddr`, read as `hw_address` / `mac`)
 * was "-" on every row, a lease in Kea's state 0 (active) read "-", and the subnet table's Interface, Gateway and
 * DNS columns were "-" on every row (the adapter sends subnet, description and pools). Static reservations had a
 * read and no card.
 */
import { render, screen, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { GatewayDhcpTab, type GatewayDhcpTabProps } from '../GatewayDhcpTab';

vi.mock('react-i18next', () => ({ useTranslation: () => ({ t: (key: string) => key }) }));
const failed = vi.hoisted(() => new Set<string>());
vi.mock('../useGatewayNotSupported', () => ({
  useGatewayNotSupported: () => () => undefined,
  useGatewayReadNotice: () => (r: string) => (failed.has(r) ? <p>read notice {r}</p> : undefined),
  useGatewayTableEmpty: () => () => <p>none</p>,
}));

const props = {
  dhcpLeases: [], dhcpLoading: false, dhcpStatic: [], dhcpStaticLoading: false,
  keaSubnetsData: { data: { kea_dhcpv4_subnets: [
    { uuid: 'u-10', subnet: '10.10.10.0/24', description: 'Corporate', pools: '10.10.10.50-10.10.10.250', next_server: '', option_data_autocollect: '1' },
  ] } },
  keaSubnetsLoading: false,
  keaLeasesData: { data: { kea_leases: [
    { address: '10.10.10.61', hwaddr: '02:00:00:10:0a:3d', hostname: 'lt-04', state: 0, subnet_id: 1, expire: '' },
    { address: '10.10.10.88', hwaddr: '02:00:00:10:0a:58', hostname: '', state: '2', subnet_id: 1, expire: '' },
    { address: '10.10.10.99', hwaddr: '', hostname: '', state: 7, subnet_id: 1, expire: '' },
  ] } },
  keaLeasesLoading: false,
  dhcpRelayData: undefined, dhcpRelayLoading: false,
  onAddStatic: vi.fn(), onEditStatic: vi.fn(), onDeleteStatic: vi.fn(),
} as GatewayDhcpTabProps;
const row = (text: string) => within(screen.getByText(text).closest('tr')!);

describe('Kea DHCP cards', () => {
  it('lease rows show the MAC the adapter sends and name the Kea state', () => {
    render(<GatewayDhcpTab {...props} />);
    expect(row('10.10.10.61').getByText('02:00:00:10:0a:3d')).toBeInTheDocument();
    expect(row('10.10.10.61').getByText('GatewayDhcpTab.keaLeases.states.active')).toBeInTheDocument();
    expect(row('10.10.10.88').getByText('GatewayDhcpTab.keaLeases.states.expired')).toBeInTheDocument();
    expect(row('10.10.10.99').getByText('7')).toBeInTheDocument();
  });

  it('subnet columns the adapter does not send are left out', () => {
    render(<GatewayDhcpTab {...props} />);
    expect(screen.getByText('GatewayDhcpTab.keaSubnets.columns.pools')).toBeInTheDocument();
    expect(screen.queryByText('GatewayDhcpTab.keaSubnets.columns.interface')).toBeNull();
    expect(screen.queryByText('GatewayDhcpTab.keaSubnets.columns.gateway')).toBeNull();
    expect(screen.queryByText('GatewayDhcpTab.keaSubnets.columns.dnsServers')).toBeNull();
  });

  it('lists static reservations with the subnet named by its address', () => {
    render(
      <GatewayDhcpTab
        {...props}
        keaReservationsData={{ data: { kea_reservations: [
          { uuid: 'r1', subnet: 'u-10', ip_address: '10.10.10.20', hw_address: '02:00:00:10:0a:14', hostname: 'printer-2f', description: '' },
          { uuid: 'r2', subnet: '10.10.30.0/24', ip_address: '10.10.30.10', hw_address: '02:00:00:10:1e:0a', hostname: 'pbx', description: '' },
        ] } }}
      />,
    );
    expect(screen.getByText('GatewayDhcpTab.keaReservations.title')).toBeInTheDocument();
    expect(row('10.10.10.20').getByText('10.10.10.0/24')).toBeInTheDocument();
    expect(row('10.10.10.20').getByText('02:00:00:10:0a:14')).toBeInTheDocument();
    expect(row('10.10.30.10').getByText('10.10.30.0/24')).toBeInTheDocument();
    expect(screen.queryByText('GatewayDhcpTab.keaReservations.columns.description')).toBeNull();
  });

  it('lists DHCPv6 subnets, prefix delegation only when a subnet has it', () => {
    const v6 = (pd: string) => ({ data: { kea_dhcpv6_subnets: [
      { uuid: 'v6', subnet: '2001:db8:10:10::/64', description: 'Corporate v6', interface: 'lan', pools: '2001:db8:10:10::1000-2001:db8:10:10::1fff', pd_pools: pd },
    ] } });
    const { unmount } = render(<GatewayDhcpTab {...props} keaV6SubnetsData={v6('')} />);
    expect(screen.getByText('GatewayDhcpTab.keaV6Subnets.title')).toBeInTheDocument();
    expect(row('2001:db8:10:10::/64').getByText('Corporate v6')).toBeInTheDocument();
    expect(screen.queryByText('GatewayDhcpTab.keaV6Subnets.columns.pdPools')).toBeNull();
    unmount();
    render(<GatewayDhcpTab {...props} keaV6SubnetsData={v6('2001:db8:20::/48')} />);
    expect(row('2001:db8:10:10::/64').getByText('2001:db8:20::/48')).toBeInTheDocument();
  });

  it('a failed DHCPv6 subnets read says so instead of "none"', () => {
    failed.add('kea-dhcpv6-subnets');
    render(<GatewayDhcpTab {...props} />);
    expect(screen.getByText('read notice kea-dhcpv6-subnets')).toBeInTheDocument();
    failed.clear();
  });

  it('a failed reservations read says so instead of "none"', () => {
    failed.add('kea-dhcpv4-reservations');
    render(<GatewayDhcpTab {...props} keaReservationsData={undefined} />);
    expect(screen.getByText('read notice kea-dhcpv4-reservations')).toBeInTheDocument();
    failed.clear();
  });
});
