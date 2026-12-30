// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Every row had a button "Edit" and one "Delete": in a list of seven rules a screen reader read "Delete, Delete,
 * Delete ..." and voice control could not pick one. The columns "Enabled", "Active" and "Log" were an icon with no
 * word at all, so their cells read as empty.
 */
import { describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import { GatewayAliasesTab } from '../GatewayAliasesTab';
import { GatewayDhcpTab } from '../GatewayDhcpTab';
import { GatewayDnsTab } from '../GatewayDnsTab';
import { GatewayNatTab } from '../GatewayNatTab';
import { GatewayRoutingTab } from '../GatewayRoutingTab';
import { GatewayRulesTab } from '../GatewayRulesTab';
import { GatewayServicesTab } from '../GatewayServicesTab';
import { GatewayShaperTab } from '../GatewayShaperTab';
import { GatewayVpnTab } from '../GatewayVpnTab';
import { renderWithProviders } from '@/test-utils';

const no = vi.fn();
const row = (text: string) => screen.getAllByText(text).map((el) => el.closest('tr')).find(Boolean) as HTMLElement;
const names = (el: HTMLElement) => within(el).getAllByRole('button').map((b) => b.getAttribute('aria-label') ?? b.textContent);
const word = (el: HTMLElement) => within(el).getAllByRole('img').map((i) => i.getAttribute('aria-label'));

describe('a row names itself on its buttons and says its state', () => {
  it('NAT rules and port forwards', () => {
    renderWithProviders(
      <GatewayNatTab
        natRules={[{ uuid: 'n-1', description: 'Office out' }]} natLoading={false}
        portForwards={[{ uuid: 'p-1', description: 'Web server', enabled: '1' }, { uuid: 'p-2', description: 'Old game', enabled: '0' }]} portFwdLoading={false}
        oneToOneNatData={null} oneToOneNatLoading={false}
        onAddSourceNat={no} onAddPortForward={no} onEditPortForward={no} onDeletePortForward={no} onEditNatRule={no} onDeleteNatRule={no}
      />,
    );
    expect(names(row('Office out'))).toEqual(['Edit Office out', 'Delete Office out']);
    expect(names(row('Web server'))).toEqual(['Edit Web server', 'Delete Web server']);
    expect(word(row('Web server'))).toEqual(['Yes']);
    expect(word(row('Old game'))).toEqual(['No']);
  });

  it('firewall rules: enabled and logged', () => {
    renderWithProviders(
      <GatewayRulesTab
        rules={[{ uuid: 'r-1', description: 'Allow web', enabled: '1', log: false }]} rulesLoading={false} vendor="opnsense" vendorLabel="OPNsense"
        onAddRule={no} onEditRule={no} onDeleteRule={no}
      />,
    );
    expect(word(row('Allow web'))).toEqual(['Yes', 'No']);
  });

  it('aliases, routes, DHCP and DNS entries', () => {
    renderWithProviders(
      <>
        <GatewayAliasesTab aliases={[{ uuid: 'a-1', name: 'web_servers', enabled: '0', content: ['192.0.2.10'] }]} aliasesLoading={false} onAddAlias={no} onEditAlias={no} onDeleteAlias={no} />
        <GatewayRoutingTab staticRoutes={[{ uuid: 's-1', network: '10.9.0.0/16', gateway: 'WAN_GW' }]} routesLoading={false} routingTable={[]} rtLoading={false} arpEntries={[]} arpLoading={false} onAddRoute={no} onEditRoute={no} onDeleteRoute={no} />
        <GatewayDhcpTab
          dhcpLeases={[]} dhcpLoading={false} dhcpStatic={[{ uuid: 'd-1', mac: '02:00:00:00:00:01', ip: '192.0.2.21' }]} dhcpStaticLoading={false}
          keaSubnetsData={null} keaSubnetsLoading={false} keaLeasesData={null} keaLeasesLoading={false} dhcpRelayData={null} dhcpRelayLoading={false}
          onAddStatic={no} onEditStatic={no} onDeleteStatic={no}
        />
        <GatewayDnsTab
          unboundStatusData={null} dnsOverrides={[{ uuid: 'o-1', hostname: 'nas', domain: 'example.test', server: '192.0.2.30' }]} dnsOvLoading={false}
          dnsDomainOverrides={[{ uuid: 'f-1', domain: 'corp.example.test', server: '192.0.2.53' }]} dnsDomLoading={false} dyndnsData={null} dyndnsLoading={false}
          onAddOverride={no} onEditOverride={no} onDeleteOverride={no} onAddDomain={no} onEditDomain={no} onDeleteDomain={no}
        />
      </>,
    );
    expect(names(row('web_servers'))).toEqual(['Edit web_servers', 'Delete web_servers']);
    expect(word(row('web_servers'))).toEqual(['No']);
    expect(names(row('10.9.0.0/16'))).toEqual(['Edit 10.9.0.0/16', 'Delete 10.9.0.0/16']);
    expect(word(row('10.9.0.0/16'))).toEqual(['Yes']);
    expect(names(row('02:00:00:00:00:01'))).toEqual(['Edit 02:00:00:00:00:01 → 192.0.2.21', 'Delete 02:00:00:00:00:01 → 192.0.2.21']);
    expect(names(row('nas'))).toEqual(['Edit nas.example.test', 'Delete nas.example.test']);
    expect(names(row('corp.example.test'))).toEqual(['Edit corp.example.test', 'Delete corp.example.test']);
  });

  it('shaper pipes, queues and rules, their buttons under the header at the right', () => {
    renderWithProviders(
      <GatewayShaperTab
        shaperPipes={[{ uuid: 'i-1', description: 'Line', bandwidth: '100', bandwidthMetric: 'Mbit', enabled: '1' }]} shaperLoading={false}
        shaperQueues={[{ uuid: 'q-1', description: 'Voice' }]} shaperRules={[{ uuid: 'u-1', description: 'Voice to queue' }]}
        onAddPipe={no} onEditPipe={no} onDeletePipe={no} onAddQueue={no} onEditQueue={no} onDeleteQueue={no} onAddRule={no} onEditRule={no} onDeleteRule={no}
      />,
    );
    expect(names(row('Line'))).toContain('Delete Line');
    expect(word(row('Line'))).toEqual(['Yes']);
    expect(names(row('Voice'))).toEqual(['Edit Voice', 'Delete Voice']);
    expect(names(row('Voice to queue'))).toEqual(['Edit Voice to queue', 'Delete Voice to queue']);
    for (const text of ['Voice', 'Voice to queue']) {
      expect(within(row(text)).getAllByRole('button')[0].parentElement).toHaveClass('justify-end');
    }
  });

  it('services: start, stop and restart name the service and still begin with the word on the button', () => {
    renderWithProviders(
      <GatewayServicesTab
        vendorLabel="OPNsense" haproxyData={null} haproxyLoading={false} captivePortalData={null} captivePortalLoading={false}
        services={[{ name: 'unbound', running: 1 }, { name: 'squid', running: 0 }]} servicesLoading={false} onServiceAction={no} serviceActionPending={false}
        proxyData={null} proxyLoading={false} proxyBlacklistsData={null} proxyBlacklistsLoading={false}
      />,
    );
    expect(screen.getByRole('button', { name: 'Stop: unbound' })).toHaveTextContent('Stop');
    expect(screen.getByRole('button', { name: 'Restart: unbound' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Start: squid' })).toBeInTheDocument();
  });

  it('VPN servers, peers, instances, sessions and tunnels', () => {
    renderWithProviders(
      <GatewayVpnTab
        wgServers={[{ uuid: 'w-1', name: 'wg-office', enabled: '1', public_key: 'c2VydmVyLWtleQ==' }]} wgPeers={[{ uuid: 'w-2', name: 'laptop', public_key: 'cGVlci1rZXk=' }]}
        wgLoading={false} wgHandshakesData={{ data: { handshakes: [{ peer: 'phone', latest_handshake: null, status: 'offline' }] } }}
        onAddWgServer={no} onAddWgPeer={no} onEditWgServer={no} onEditWgPeer={no} onDeleteWgServer={no} onDeleteWgPeer={no}
        ovpnInstances={[{ uuid: 'v-1', description: 'Road warriors' }]} ovpnSessions={[{ id: 's-1', common_name: 'alice', real_address: '198.51.100.8' }]} ovpnLoading={false}
        onAddOvpn={no} onEditOvpnInstance={no} onDeleteOvpnInstance={no} onKillOvpnSession={no}
        ipsecPhase1={[{ uuid: 'x-1', description: 'to-hq', connected: true }, { uuid: 'x-2', description: 'to-lab', connected: false }]} ipsecPhase2={[]} ipsecLoading={false} ipsecStatusData={null}
        onConnectIpsec={no} onDisconnectIpsec={no}
        tailscaleData={null} tailscaleLoading={false} vpn={null} vpnLoading={false} sections={['wireguard', 'openvpn', 'ipsec']}
      />,
    );
    expect(names(row('wg-office'))).toEqual(['Copy the public key of wg-office', 'Edit wg-office', 'Delete wg-office']);
    expect(word(row('wg-office'))).toEqual(['Yes']);
    expect(names(row('laptop'))).toEqual(['Copy the public key of laptop', 'Edit laptop', 'Delete laptop']);
    // A peer without an address said nothing in its column.
    expect(within(row('phone')).getAllByRole('cell')[1]).toHaveTextContent('-');
    expect(screen.getByRole('button', { name: 'Edit Road warriors' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Delete Road warriors' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Kill: alice' })).toHaveTextContent('Kill');
    expect(screen.getByRole('button', { name: 'Disconnect: to-hq' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Connect: to-lab' })).toBeInTheDocument();
  });
});
