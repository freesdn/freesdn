// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The gateway tabs read the rows as the API sends them for pfSense and OPNsense (2026-12-22): a pfSense service has a
 * boolean `status` and its list position as `id`; a pfSense interface comes from the configuration (no state, `if` and
 * `subnet`); OPNsense counts traffic as `bytes_received` / `bytes_sent`, keeps the DNS record type in `raw.rr` and joins
 * a forwarding port into the server. Addresses are documentation ranges.
 */
import { describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { renderWithProviders } from '@/test-utils';
import { GatewayDhcpTab, type GatewayDhcpTabProps } from '../GatewayDhcpTab';
import { GatewayDiagnosticsTab } from '../GatewayDiagnosticsTab';
import { GatewayDnsTab, type GatewayDnsTabProps } from '../GatewayDnsTab';
import { GatewayIdsTab, type GatewayIdsTabProps } from '../GatewayIdsTab';
import { GatewayInterfacesTab, type GatewayInterfacesTabProps } from '../GatewayInterfacesTab';
import { GatewayServicesTab, type GatewayServicesTabProps } from '../GatewayServicesTab';

const row = (text: string | RegExp) => within(screen.getAllByText(text)[0].closest('tr')!);

describe('services', () => {
  const PF = [
    { id: 0, name: 'dhcpd', description: 'DHCP Service', enabled: true, status: true },
    { id: 1, name: 'openvpn', description: 'OpenVPN server: Office', enabled: true, status: true },
    { id: 3, name: 'unbound', description: 'DNS Resolver', enabled: true, status: false },
  ];
  const service = (text: string) => within(screen.getByText(text).closest('.rounded-lg') as HTMLElement);
  function show(services: unknown[], onServiceAction = vi.fn()) {
    renderWithProviders(
      <GatewayServicesTab
        {...({ vendorLabel: 'pfSense', haproxyData: { data: {} }, captivePortalData: { data: {} }, proxyData: { data: {} }, proxyBlacklistsData: { data: {} } } as unknown as GatewayServicesTabProps)}
        services={services}
        servicesLoading={false}
        serviceActionPending={false}
        onServiceAction={onServiceAction}
      />,
    );
    return onServiceAction;
  }

  it('shows a running pfSense service as running', () => {
    show(PF);
    expect(service('dhcpd').getByText('Running')).toBeInTheDocument();
    expect(service('unbound').getByText('Stopped')).toBeInTheDocument();
  });

  it('acts on the service by its name, not by its place in the list', async () => {
    const onServiceAction = show(PF);
    await userEvent.click(service('unbound').getByRole('button', { name: /^Start/ }));
    expect(onServiceAction).toHaveBeenCalledWith('unbound', 'start');
  });

  it('asks before it stops one', async () => {
    const onServiceAction = show(PF);
    await userEvent.click(service('dhcpd').getByRole('button', { name: /^Stop/ }));
    expect(onServiceAction).not.toHaveBeenCalled();
    const dialog = within(screen.getByRole('alertdialog'));
    expect(dialog.queryByText(/FreeSDN/)).toBeNull();
    await userEvent.click(dialog.getByRole('button', { name: 'Stop' }));
    expect(onServiceAction).toHaveBeenCalledWith('dhcpd', 'stop');
  });

  it.each(['openvpn', 'wireguard', 'ipsec', 'strongswan', 'tailscale'])('says FreeSDN may be reached through the VPN when %s is stopped or restarted', async (name) => {
    show([{ id: 4, name, status: true }]);
    for (const action of ['Stop', 'Restart']) {
      await userEvent.click(service(name).getByRole('button', { name: `${action}: ${name}` }));
      expect(within(screen.getByRole('alertdialog')).getByText(/FreeSDN itself may reach this gateway through this VPN/)).toBeInTheDocument();
      await userEvent.click(within(screen.getByRole('alertdialog')).getByRole('button', { name: 'Cancel' }));
    }
  });

  // As the OpenWrt adapter answers (live_reads.services): `firewall` loads its rules and ends, so it keeps no process.
  const OWRT = [
    { name: 'dnsmasq', status: 'running', running: true, instances: 1 },
    { name: 'firewall', status: 'loaded', running: false, instances: 0 },
    { name: 'sqm', status: 'stopped', running: false, instances: 0 },
  ];

  it('shows a service that did its work and keeps no process as loaded, not as stopped', () => {
    show(OWRT);
    expect(service('firewall').getByText('Loaded')).toBeInTheDocument();
    expect(service('firewall').queryByText('Stopped')).toBeNull();
    expect(service('sqm').getByText('Stopped')).toBeInTheDocument();
  });

  it('offers what the router can do: start a stopped one, stop or restart one that is running or loaded', () => {
    show(OWRT);
    const offered = (name: string) => service(name).getAllByRole('button').map((b) => b.getAttribute('aria-label'));
    expect(offered('sqm')).toEqual(['Start: sqm', 'Restart: sqm']);
    expect(offered('firewall')).toEqual(['Stop: firewall', 'Restart: firewall']);
    expect(offered('dnsmasq')).toEqual(['Stop: dnsmasq', 'Restart: dnsmasq']);
  });

  it('says what a stopped firewall leaves open', async () => {
    show(OWRT);
    await userEvent.click(service('firewall').getByRole('button', { name: 'Stop: firewall' }));
    expect(within(screen.getByRole('alertdialog')).getByText(/nothing is filtered/)).toBeInTheDocument();
  });

  it('does not call a service stopped when the gateway sent no state', () => {
    show([{ id: 5, name: 'ntpd', status: null }]);
    expect(service('ntpd').queryByText('Stopped')).toBeNull();
    expect(service('ntpd').getByText('Unknown')).toBeInTheDocument();
  });

  it('reads an OPNsense row as before', () => {
    show([{ name: 'unbound', status: 'running', running: true }, { name: 'dhcpd', status: 'stopped', running: false }]);
    expect(service('unbound').getByText('Running')).toBeInTheDocument();
    expect(service('dhcpd').getByText('Stopped')).toBeInTheDocument();
  });
});

describe('interfaces', () => {
  function show(interfaces: unknown[], onFlushArp?: () => void) {
    renderWithProviders(<GatewayInterfacesTab {...({ onFlushArp } as unknown as GatewayInterfacesTabProps)} interfaces={interfaces} interfacesLoading={false} />);
  }

  it('shows the device and prefix of a pfSense interface, and no state it was not told', () => {
    show([
      { id: 'lan', if: 'igb1', enable: true, descr: 'LAN', ipaddr: '192.0.2.1', subnet: 24, mtu: 1500 },
      { id: 'wan', if: 'igb0', enable: true, descr: 'WAN', ipaddr: 'dhcp', subnet: null },
      { id: 'opt1', if: 'igb2', enable: false, descr: 'LAB', ipaddr: '', subnet: null },
    ]);
    expect(row('LAN').getByText('192.0.2.1/24')).toBeInTheDocument();
    expect(row('LAN').getByText('igb1')).toBeInTheDocument();
    expect(screen.queryByText('Down')).toBeNull();
    expect(row('LAN').getByText('Unknown')).toBeInTheDocument();
    expect(row('LAB').getByText('Disabled')).toBeInTheDocument();
    expect(row('WAN').getByText('DHCP')).toBeInTheDocument();
  });

  it('shows OPNsense traffic', () => {
    show([{ name: 'lan', status: 'up', device: 'igc1', ipv4_address: '192.0.2.1', ipv4_subnet: '24', bytes_received: 1048576, bytes_sent: 2097152 }]);
    expect(screen.getByRole('columnheader', { name: 'Traffic in / out' })).toBeInTheDocument();
    expect(row('lan').getByText('1 MB / 2 MB')).toBeInTheDocument();
  });

  it('offers no ARP flush where the gateway has none', () => {
    show([{ name: 'lan', status: 'up' }]);
    expect(screen.queryByRole('button', { name: 'Flush ARP' })).toBeNull();
  });
});

describe('diagnostics', () => {
  const idle = { isPending: false, mutate: vi.fn() };
  it('shows only the probes the gateway has', () => {
    const { unmount } = renderWithProviders(<GatewayDiagnosticsTab ping={idle} />);
    expect(screen.getByRole('button', { name: 'Ping' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Traceroute' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'DNS lookup' })).toBeNull();
    unmount();
    renderWithProviders(<GatewayDiagnosticsTab ping={idle} traceroute={idle} dnsLookup={idle} />);
    expect(screen.getByRole('button', { name: 'Traceroute' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'DNS lookup' })).toBeInTheDocument();
  });
});

describe('DNS', () => {
  function show(props: Partial<GatewayDnsTabProps>) {
    renderWithProviders(
      <GatewayDnsTab
        {...({ onAddOverride: vi.fn(), onEditOverride: vi.fn(), onDeleteOverride: vi.fn(), onAddDomain: vi.fn(), onEditDomain: vi.fn(), onDeleteDomain: vi.fn(), dnsDomainOverrides: [], dnsOverrides: [] } as unknown as GatewayDnsTabProps)}
        {...props}
      />,
    );
  }

  it('shows a pfSense host override as on: pfSense sends no flag for one', () => {
    show({ dnsOverrides: [
      { uuid: 'a', host: 'nas', domain: 'lab.invalid', ip: ['192.0.2.30', '192.0.2.31'], description: 'NAS' },
      { uuid: 'b', hostname: 'off', domain: 'lab.invalid', server: '192.0.2.32', enabled: false, description: 'Paused' },
    ] });
    expect(row('NAS').getByRole('img', { name: 'Enabled' })).toBeInTheDocument();
    expect(row('NAS').getByText('192.0.2.30, 192.0.2.31')).toBeInTheDocument();
    expect(row('Paused').getByRole('img', { name: 'Disabled' })).toBeInTheDocument();
  });

  it('names the OPNsense record type and offers Edit only for an address record', () => {
    show({ dnsOverrides: [
      { uuid: 'a', hostname: 'v6', domain: 'lab.invalid', server: '2001:db8::30', record_type: 'A', enabled: true, description: 'IPv6 host', raw: { rr: 'AAAA (IPv6 address)' } },
      { uuid: 'b', hostname: '', domain: 'lab.invalid', server: '', record_type: 'A', enabled: true, description: 'Mail', raw: { rr: 'MX', mx: 'mail.lab.invalid', mxprio: '10' } },
    ] });
    expect(row('IPv6 host').getByText('AAAA')).toBeInTheDocument();
    expect(row('IPv6 host').getByRole('button', { name: /^Edit / })).toBeInTheDocument();
    expect(row('Mail').getByText('MX')).toBeInTheDocument();
    expect(row('Mail').getByText('mail.lab.invalid')).toBeInTheDocument();
    expect(row('Mail').queryByRole('button', { name: /^Edit / })).toBeNull();
    expect(row('Mail').getByRole('button', { name: /^Delete / })).toBeInTheDocument();
  });

  it('splits the port from the server of a domain override, on both vendors', () => {
    show({ dnsDomainOverrides: [
      { uuid: 'a', domain: 'corp.invalid', ip: '192.0.2.53@5353', description: 'pf' },
      { uuid: 'b', domain: 'branch.invalid', server: '192.0.2.54@8053', description: 'opn' },
      { uuid: 'c', domain: 'plain.invalid', server: '192.0.2.55', description: 'plain' },
    ] });
    expect(row('pf').getByText('192.0.2.53')).toBeInTheDocument();
    expect(row('pf').getByText('5353')).toBeInTheDocument();
    expect(row('opn').getByText('192.0.2.54')).toBeInTheDocument();
    expect(row('opn').getByText('8053')).toBeInTheDocument();
    expect(row('plain').getByText('53')).toBeInTheDocument();
  });
});

describe('IDS lists that stop at the read limit', () => {
  const show = (props: Record<string, unknown>) => renderWithProviders(
    <GatewayIdsTab
      {...({ idsStatusData: null, idsSettings: {}, idsAlerts: [], idsRulesetsData: undefined, crowdsecData: null, crowdsecLoading: false } as unknown as GatewayIdsTabProps)}
      {...props}
    />,
  );
  const rules = (n: number) => ({ data: { count: n, rules: Array.from({ length: n }, (_, i) => ({ sid: String(i), msg: `rule ${i}`, enabled: '1' })) } });

  it('does not give the 1,000 rules it received as the number of rules', () => {
    show({ idsRulesData: rules(1000) });
    expect(screen.queryByText('IDS rules (1,000)')).toBeNull();
    expect(screen.getByText('IDS rules (first 1,000)')).toBeInTheDocument();
    expect(screen.getByText(/there may be more on the firewall/)).toBeInTheDocument();
  });

  it('counts a shorter list as it is', () => {
    show({ idsRulesData: rules(3) });
    expect(screen.getByText('IDS rules (3)')).toBeInTheDocument();
  });

  it('says the same of 500 alerts', () => {
    show({ idsAlerts: Array.from({ length: 500 }, (_, i) => ({ uuid: String(i), severity: 'low', alert_msg: `alert ${i}` })) });
    expect(screen.getByText('IDS alerts (first 500)')).toBeInTheDocument();
  });
});

describe('words the gateway sends', () => {
  it('reads a lease state in the reader’s words, and an unknown one as sent', () => {
    renderWithProviders(
      <GatewayDhcpTab
        {...({ dhcpStatic: [], onAddStatic: vi.fn(), onEditStatic: vi.fn(), onDeleteStatic: vi.fn() } as unknown as GatewayDhcpTabProps)}
        dhcpLeases={[
          { ip_address: '192.0.2.61', status: 'active' }, { ip_address: '192.0.2.62', status: 'expired' },
          { ip_address: '192.0.2.63', status: 'static' }, { ip_address: '192.0.2.64', status: 'backup' }, { ip_address: '192.0.2.65' },
        ]}
      />,
    );
    expect(row('192.0.2.61').getByText('Active')).toBeInTheDocument();
    expect(row('192.0.2.62').getByText('Expired')).toBeInTheDocument();
    expect(row('192.0.2.63').getByText('Static')).toBeInTheDocument();
    expect(row('192.0.2.64').getByText('backup')).toBeInTheDocument();
    expect(row('192.0.2.65').getByText('Unknown')).toBeInTheDocument();
  });
});
